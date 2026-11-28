"""SQLite persistence: analyses, findings, per-source intel results, triage
status, a threat-intel response cache, and user-configured settings (API
keys entered via the Settings page)."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path

DEFAULT_DB_PATH = Path(os.environ.get("PLAGUARDSV2_DB", "data/plaguardsv2.db"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS analyses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at REAL NOT NULL,
    filename TEXT,
    source_kind TEXT NOT NULL DEFAULT 'pasted',
    original_text TEXT NOT NULL,
    deobfuscated_text TEXT NOT NULL,
    pass_log TEXT NOT NULL,
    resolved_vars TEXT NOT NULL DEFAULT '{}',
    truncated INTEGER NOT NULL DEFAULT 0,
    batch_id INTEGER REFERENCES batches(id) ON DELETE SET NULL,
    started_at REAL,
    completed_at REAL,
    duration_ms REAL,
    status TEXT NOT NULL DEFAULT 'completed'
);

-- One row per batch (zip or multi-file) upload. A single-file upload never
-- gets one of these - analyses.batch_id stays NULL and it's just a normal
-- row, exactly as before this feature existed.
CREATE TABLE IF NOT EXISTS batches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_filename TEXT,
    started_at REAL NOT NULL,
    completed_at REAL,
    duration_ms REAL,
    total_files INTEGER NOT NULL DEFAULT 0,
    successful_files INTEGER NOT NULL DEFAULT 0,
    failed_files INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'completed'
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    analysis_id INTEGER NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
    type TEXT NOT NULL,
    value TEXT NOT NULL,
    context TEXT,
    mitre TEXT,
    severity TEXT,
    description TEXT,
    defanged INTEGER NOT NULL DEFAULT 0,
    triage_status TEXT NOT NULL DEFAULT 'unreviewed',
    triage_note TEXT
);

CREATE TABLE IF NOT EXISTS finding_intel (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    source TEXT NOT NULL,
    verdict TEXT NOT NULL,
    detail TEXT,
    UNIQUE (finding_id, source)
);

CREATE TABLE IF NOT EXISTS intel_cache (
    source TEXT NOT NULL,
    ioc_type TEXT NOT NULL,
    value TEXT NOT NULL,
    verdict TEXT NOT NULL,
    detail TEXT,
    fetched_at REAL NOT NULL,
    PRIMARY KEY (source, ioc_type, value)
);

-- Where an address was when the analysis ran: reports and exports print this, they never ask again.
CREATE TABLE IF NOT EXISTS finding_geo (
    analysis_id INTEGER NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
    ip TEXT NOT NULL,
    record TEXT NOT NULL,
    located_at REAL NOT NULL,
    PRIMARY KEY (analysis_id, ip)
);

-- Work done after an analysis is stored (threat-intel lookups). One row per request; a worker claims a
-- row, keeps its heartbeat fresh while it works, and a row whose heartbeat stopped is taken up again.
CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    analysis_id INTEGER NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'queued',
    options TEXT NOT NULL DEFAULT '{}',
    owner TEXT NOT NULL DEFAULT '',
    attempts INTEGER NOT NULL DEFAULT 0,
    error TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    started_at REAL,
    heartbeat_at REAL,
    finished_at REAL
);

-- The text of each layer of a layered analysis, as the engine ended with it, so a stage can be read, exported
-- and compared later. Bounded: see LAYER_TEXT_CAP.
CREATE TABLE IF NOT EXISTS layer_texts (
    analysis_id INTEGER NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
    layer_path TEXT NOT NULL,
    language TEXT NOT NULL DEFAULT '',
    text TEXT NOT NULL DEFAULT '',
    truncated INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (analysis_id, layer_path)
);

-- The encoded runs found in the deobfuscated text of an analysis, with the recipe that opens each. They depend
-- on that text only, so they are found once and kept under the digest of the text they were found in.
CREATE TABLE IF NOT EXISTS survey (
    analysis_id INTEGER PRIMARY KEY REFERENCES analyses(id) ON DELETE CASCADE,
    digest TEXT NOT NULL,
    runs TEXT NOT NULL
);

-- A finished render of a report (PDF), keyed by everything that goes into it. It goes with its analysis.
CREATE TABLE IF NOT EXISTS report_cache (
    key TEXT PRIMARY KEY,
    analysis_id INTEGER NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
    kind TEXT NOT NULL DEFAULT 'pdf',
    created_at REAL NOT NULL,
    content BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_report_cache_analysis ON report_cache (analysis_id);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT
);
"""

# The most characters kept of one layer, and of all the layers of one analysis. A layer that is cut says so.
LAYER_TEXT_CAP = 2_000_000
LAYER_TEXT_TOTAL_CAP = 20_000_000

# How many finished renders are kept, oldest dropped first. A report is a few hundred kilobytes to a few
# megabytes; the cache is a convenience, not an archive.
REPORT_CACHE_KEEP = 24


EVIDENCE_COLUMNS = (
    ("sha256", "TEXT NOT NULL DEFAULT ''"), ("sha1", "TEXT NOT NULL DEFAULT ''"), ("md5", "TEXT NOT NULL DEFAULT ''"),
    ("size_bytes", "INTEGER"), ("encoding", "TEXT NOT NULL DEFAULT ''"), ("evidence_basis", "TEXT NOT NULL DEFAULT ''"),
    ("tool_version", "TEXT NOT NULL DEFAULT ''"), ("rules_version", "TEXT NOT NULL DEFAULT ''"),
    ("intel_mode", "TEXT NOT NULL DEFAULT ''"),
)
# analysis["evidence"] key -> column
_EVIDENCE_KEYS = {"sha256": "sha256", "sha1": "sha1", "md5": "md5", "size_bytes": "size_bytes",
                  "encoding": "encoding", "basis": "evidence_basis", "tool_version": "tool_version",
                  "rules_version": "rules_version", "intel_mode": "intel_mode"}


def _ensure_column(conn: sqlite3.Connection, table: str, column: str, ddl: str) -> None:
    """Add a column to an existing table if it isn't there yet. SCHEMA uses
    CREATE TABLE IF NOT EXISTS, so databases created by an earlier version
    keep their old shape and need this to pick up new columns."""
    existing = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}
    if column in existing:
        return
    try:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")
    except sqlite3.OperationalError as exc:
        # Another connection (a second worker, the dashboard's job thread) added it between the check and here.
        if "duplicate column name" not in str(exc).lower():
            raise


# One thread at a time sets a new database up. Several processes starting together (gunicorn workers) cannot
# share this lock, so the steps below also wait for each other with a retry.
_INIT_LOCK = threading.Lock()
_BUSY_RETRIES = 60
_BUSY_WAIT_SECONDS = 0.05


def _is_busy(exc: sqlite3.OperationalError) -> bool:
    text = str(exc).lower()
    return "locked" in text or "busy" in text


def _use_wal(conn: sqlite3.Connection) -> None:
    """Switch the database to write-ahead logging, which lets a report render while a batch is writing.

    The mode is stored in the file, so only the first connection ever switches. Switching needs the file to
    itself, and SQLite refuses at once (it does not wait for the busy timeout) when another connection has it
    open: that is retried. A file system that cannot do WAL, or a file that stays busy, keeps the mode it has."""
    for _ in range(_BUSY_RETRIES):
        try:
            if str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower() == "wal":
                return
            conn.execute("PRAGMA journal_mode = WAL")
            return
        except sqlite3.OperationalError as exc:
            if not _is_busy(exc):
                raise
        time.sleep(_BUSY_WAIT_SECONDS)


def _create_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    _ensure_column(conn, "analyses", "source_kind", "TEXT NOT NULL DEFAULT 'pasted'")
    _ensure_column(conn, "analyses", "resolved_vars", "TEXT NOT NULL DEFAULT '{}'")
    _ensure_column(conn, "analyses", "deobfuscated_raw", "TEXT NOT NULL DEFAULT ''")
    _ensure_column(conn, "analyses", "batch_id", "INTEGER REFERENCES batches(id) ON DELETE SET NULL")
    _ensure_column(conn, "analyses", "started_at", "REAL")
    _ensure_column(conn, "analyses", "completed_at", "REAL")
    _ensure_column(conn, "analyses", "duration_ms", "REAL")
    _ensure_column(conn, "analyses", "status", "TEXT NOT NULL DEFAULT 'completed'")
    # The layered pipeline: which pipeline produced the row, its layer tree as
    # JSON, and the layer each finding came from. Empty for legacy rows.
    _ensure_column(conn, "analyses", "pipeline", "TEXT NOT NULL DEFAULT 'legacy'")
    _ensure_column(conn, "analyses", "layers_json", "TEXT NOT NULL DEFAULT ''")
    _ensure_column(conn, "findings", "layer", "TEXT NOT NULL DEFAULT ''")
    # When each provider answered: a verdict is true as of a time, and a report says which.
    _ensure_column(conn, "finding_intel", "checked_at", "REAL")
    # What the scanner knows about a finding beside its value (round 4). The lookups that run after the
    # analysis is stored read `confidence` and `partial` from here: a doubted or unfinished value is never sent.
    _ensure_column(conn, "findings", "confidence", "TEXT NOT NULL DEFAULT 'medium'")
    _ensure_column(conn, "findings", "partial", "INTEGER NOT NULL DEFAULT 0")
    _ensure_column(conn, "findings", "role", "TEXT NOT NULL DEFAULT ''")
    _ensure_column(conn, "findings", "line", "INTEGER NOT NULL DEFAULT 0")
    _ensure_column(conn, "findings", "occurrences", "INTEGER NOT NULL DEFAULT 1")
    _ensure_column(conn, "findings", "conditional", "INTEGER NOT NULL DEFAULT 0")
    _ensure_column(conn, "findings", "sources", "TEXT NOT NULL DEFAULT '[]'")
    _ensure_column(conn, "findings", "how", "TEXT NOT NULL DEFAULT ''")
    # Who last decided on a finding and when, and the analyst's conclusion about the whole analysis (R9).
    _ensure_column(conn, "findings", "triage_by", "TEXT NOT NULL DEFAULT ''")
    _ensure_column(conn, "findings", "triage_at", "REAL")
    _ensure_column(conn, "analyses", "note", "TEXT NOT NULL DEFAULT ''")
    _ensure_column(conn, "analyses", "note_by", "TEXT NOT NULL DEFAULT ''")
    _ensure_column(conn, "analyses", "note_at", "REAL")
    # Where the lookups of an analysis stand: '' (ran with the analysis, or a row older than this column),
    # skipped, queued, running, done, partial (the budget ended first) or failed.
    _ensure_column(conn, "analyses", "enrich_status", "TEXT NOT NULL DEFAULT ''")
    # Evidence (round 4, D7): the hashes of the bytes that arrived, what they were, and what produced the
    # analysis. Rows from before have none, and a report says it only has the hash of the decoded text.
    for column, ddl in EVIDENCE_COLUMNS:
        _ensure_column(conn, "analyses", column, ddl)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_analyses_sha256 ON analyses (sha256)")
    conn.commit()


def get_conn(db_path: Path | str | None = None) -> sqlite3.Connection:
    path = Path(db_path) if db_path else DEFAULT_DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    # Waits up to 5s on a locked database instead of failing at once, so ordinary
    # contention from a concurrent batch doesn't become per-file failures.
    conn.execute("PRAGMA busy_timeout = 5000")
    # Deleted samples are overwritten with zeros, not left in free pages: History holds scripts the
    # analyst believes hostile, and "clear history" should mean it. WAL lets a report render while a
    # batch is writing; an in-memory database and a file system without it keep their own mode.
    conn.execute("PRAGMA secure_delete = ON")
    try:
        with _INIT_LOCK:
            if str(path) != ":memory:":
                _use_wal(conn)
                conn.execute("PRAGMA synchronous = NORMAL")
            for attempt in range(_BUSY_RETRIES):
                try:
                    _create_schema(conn)
                    break
                except sqlite3.OperationalError as exc:
                    # Every step is idempotent, so a step that met another process's write is simply run again.
                    if not _is_busy(exc) or attempt == _BUSY_RETRIES - 1:
                        raise
                    time.sleep(_BUSY_WAIT_SECONDS)
    except BaseException:
        conn.close()
        raise
    return conn


@contextmanager
def connect(db_path: Path | str | None = None):
    conn = get_conn(db_path)
    try:
        yield conn
    finally:
        conn.close()


def save_analysis(conn: sqlite3.Connection, filename: str, original_text: str,
                   deobfuscated_text: str, pass_log: list[str], truncated: bool,
                   findings: list, source_kind: str = "pasted",
                   resolved_vars: dict | None = None,
                   deobfuscated_raw: str = "",
                   batch_id: int | None = None, status: str = "completed",
                   started_at: float | None = None, completed_at: float | None = None,
                   duration_ms: float | None = None, pipeline: str = "legacy",
                   layers_json: str = "", enrich_status: str = "", evidence: dict | None = None) -> int:
    now = time.time()
    evidence = evidence or {}
    columns = list(_EVIDENCE_KEYS.values())
    cur = conn.execute(
        "INSERT INTO analyses (created_at, filename, source_kind, original_text, "
        "deobfuscated_text, deobfuscated_raw, pass_log, resolved_vars, truncated, "
        "batch_id, status, started_at, completed_at, duration_ms, pipeline, layers_json, enrich_status, "
        + ", ".join(columns) + ") VALUES (" + ", ".join(["?"] * (17 + len(columns))) + ")",
        (now, filename, source_kind, original_text, deobfuscated_text,
         deobfuscated_raw or deobfuscated_text, json.dumps(pass_log),
         json.dumps(resolved_vars or {}), int(truncated),
         batch_id, status,
         started_at if started_at is not None else now,
         completed_at if completed_at is not None else now,
         duration_ms, pipeline, layers_json or "", enrich_status,
         *[evidence.get(key) if key == "size_bytes" else (evidence.get(key) or "") for key in _EVIDENCE_KEYS]),
    )
    analysis_id = cur.lastrowid
    for f in findings:
        fcur = conn.execute(
            "INSERT INTO findings (analysis_id, type, value, context, mitre, severity, "
            "description, defanged, layer, confidence, partial, role, line, occurrences, sources, how, conditional) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (analysis_id, f.type, f.value, f.context, json.dumps(f.mitre), f.severity,
             f.description, int(f.defanged), getattr(f, "layer", "") or "",
             getattr(f, "confidence", "medium") or "medium", int(bool(getattr(f, "partial", False))),
             getattr(f, "role", "") or "", int(getattr(f, "line", 0) or 0),
             int(getattr(f, "occurrences", 1) or 1), json.dumps(list(getattr(f, "sources", ()) or ())),
             getattr(f, "how", "") or "", int(bool(getattr(f, "conditional", False)))),
        )
        finding_id = fcur.lastrowid
        for source, result in getattr(f, "intel", {}).items():
            conn.execute(
                "INSERT INTO finding_intel (finding_id, source, verdict, detail, checked_at) VALUES (?, ?, ?, ?, ?)",
                (finding_id, source, result.get("verdict", "unknown"), result.get("detail", ""),
                 result.get("checked_at")),
            )
    conn.commit()
    return analysis_id


def save_failed_analysis(conn: sqlite3.Connection, filename: str, error: str,
                          source_kind: str = "file", batch_id: int | None = None,
                          started_at: float | None = None,
                          completed_at: float | None = None,
                          duration_ms: float | None = None, evidence: dict | None = None,
                          original_text: str = "") -> int:
    """Persist a placeholder row for a file that raised during analysis.

    Reuses save_analysis's own INSERT rather than a parallel one, so a failed
    file still gets a normal analyses row - findings-less, with the error as
    its only pass_log entry - and shows up in History with accurate timing
    instead of silently vanishing from the batch. The text that was sent is
    kept, so the analyst can see what failed and send it again.
    """
    return save_analysis(
        conn, filename, original_text=original_text, deobfuscated_text="",
        pass_log=[f"Analysis failed: {error}"], truncated=False, findings=[],
        source_kind=source_kind, batch_id=batch_id, status="failed",
        started_at=started_at, completed_at=completed_at, duration_ms=duration_ms, evidence=evidence,
    )


def save_skipped_analysis(conn: sqlite3.Connection, filename: str, reason: str,
                          source_kind: str = "file", batch_id: int | None = None,
                          started_at: float | None = None,
                          evidence: dict | None = None) -> int:
    """Persist a placeholder row for a file a batch never started, so History
    lists it with its reason instead of silently dropping it."""
    return save_analysis(
        conn, filename, original_text="", deobfuscated_text="",
        pass_log=[f"Skipped: {reason}"], truncated=False, findings=[],
        source_kind=source_kind, batch_id=batch_id, status="skipped",
        started_at=started_at, completed_at=started_at, duration_ms=0.0, evidence=evidence,
    )


def get_analysis(conn: sqlite3.Connection, analysis_id: int) -> dict | None:
    row = conn.execute("SELECT * FROM analyses WHERE id = ?", (analysis_id,)).fetchone()
    if row is None:
        return None
    analysis = dict(row)
    analysis["pass_log"] = json.loads(analysis["pass_log"])
    analysis["truncated"] = bool(analysis["truncated"])
    # Aliases so a stored analysis has the same shape as a fresh one; the templates
    # read `original`/`deobfuscated` and would render empty bodies otherwise.
    analysis["original"] = analysis["original_text"]
    analysis["deobfuscated"] = analysis["deobfuscated_text"]
    analysis["evidence"] = ({key: analysis.get(column) for key, column in _EVIDENCE_KEYS.items()}
                            if analysis.get("sha256") else None)
    # Rows written before this column existed only have the formatted text.
    analysis["deobfuscated_raw"] = (
        analysis.get("deobfuscated_raw") or analysis["deobfuscated_text"]
    )
    analysis["resolved_vars"] = json.loads(analysis.get("resolved_vars") or "{}")
    analysis["pipeline"] = analysis.get("pipeline") or "legacy"
    analysis["layers"] = json.loads(analysis["layers_json"]) if analysis.get("layers_json") else None
    if analysis.get("batch_id") is not None:
        brow = conn.execute("SELECT * FROM batches WHERE id = ?", (analysis["batch_id"],)).fetchone()
        analysis["batch"] = dict(brow) if brow else None
    else:
        analysis["batch"] = None
    findings = conn.execute(
        "SELECT * FROM findings WHERE analysis_id = ? ORDER BY "
        "CASE severity WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, type, value",
        (analysis_id,),
    ).fetchall()
    analysis["findings"] = []
    for f in findings:
        fd = dict(f)
        fd["mitre"] = json.loads(fd["mitre"]) if fd["mitre"] else []
        fd["defanged"] = bool(fd["defanged"])
        fd["partial"] = bool(fd.get("partial"))
        fd["conditional"] = bool(fd.get("conditional"))
        fd["sources"] = json.loads(fd.get("sources") or "[]")
        intel_rows = conn.execute(
            "SELECT source, verdict, detail, checked_at FROM finding_intel WHERE finding_id = ? ORDER BY source",
            (fd["id"],),
        ).fetchall()
        fd["intel"] = {r["source"]: {"verdict": r["verdict"], "detail": r["detail"],
                                     **({"checked_at": r["checked_at"]} if r["checked_at"] else {})}
                       for r in intel_rows}
        analysis["findings"].append(fd)
    return analysis


def list_analyses(conn: sqlite3.Connection, limit: int = 50) -> list[dict]:
    rows = conn.execute(
        "SELECT a.id, a.created_at, a.filename, "
        "COUNT(f.id) AS finding_count, "
        "SUM(CASE WHEN f.severity = 'high' THEN 1 ELSE 0 END) AS high_count "
        "FROM analyses a LEFT JOIN findings f ON f.analysis_id = a.id "
        "GROUP BY a.id ORDER BY a.created_at DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return [dict(r) for r in rows]


def prune_old_analyses(conn: sqlite3.Connection, keep: int) -> int:
    """Delete the oldest analyses beyond `keep`, most-recent-first. Findings
    and their intel results cascade-delete automatically. Returns the number
    of analyses removed."""
    rows = conn.execute(
        "SELECT id FROM analyses ORDER BY created_at DESC LIMIT -1 OFFSET ?", (keep,)
    ).fetchall()
    ids = [r["id"] for r in rows]
    if ids:
        conn.executemany("DELETE FROM analyses WHERE id = ?", [(i,) for i in ids])
        conn.commit()
    return len(ids)


# Batches: a zip or multi-file upload is one row, so History shows "one entry,
# 50 files". list_analyses() stays flat because the CLI has no batch concept.

def create_batch(conn: sqlite3.Connection, batch_filename: str, started_at: float) -> int:
    cur = conn.execute(
        "INSERT INTO batches (batch_filename, started_at) VALUES (?, ?)",
        (batch_filename, started_at),
    )
    conn.commit()
    return cur.lastrowid


def finish_batch(conn: sqlite3.Connection, batch_id: int, completed_at: float,
                  duration_ms: float, total_files: int, successful_files: int,
                  failed_files: int, status: str = "completed") -> None:
    conn.execute(
        "UPDATE batches SET completed_at = ?, duration_ms = ?, total_files = ?, "
        "successful_files = ?, failed_files = ?, status = ? WHERE id = ?",
        (completed_at, duration_ms, total_files, successful_files, failed_files,
         status, batch_id),
    )
    conn.commit()


def list_history(conn: sqlite3.Connection, limit: int = 50, only_ids: set[int] | None = None) -> list[dict]:
    """Top-level History rows: every standalone analysis (batch_id IS NULL)
    plus every batch as one entry carrying its member analyses, newest first.

    A batch counts as a single slot against `limit`, the same as one
    standalone analysis - a 50-file batch does not cost 50 slots, because
    what an analyst reads History by is "how many rows do I see", and that is
    exactly what a batch upload is meant to collapse into one of.

    `only_ids` narrows History to those analyses (a search): a batch is listed when any of its files is one of them,
    with only those files.
    """
    singles = conn.execute(
        "SELECT a.id, a.created_at, a.filename, a.status, a.started_at, "
        "a.completed_at, a.duration_ms, "
        "COUNT(f.id) AS finding_count, "
        "SUM(CASE WHEN f.severity = 'high' THEN 1 ELSE 0 END) AS high_count "
        "FROM analyses a LEFT JOIN findings f ON f.analysis_id = a.id "
        "WHERE a.batch_id IS NULL GROUP BY a.id"
    ).fetchall()
    rows: list[dict] = [dict(r, kind="single") for r in singles if only_ids is None or r["id"] in only_ids]

    for brow in conn.execute("SELECT * FROM batches").fetchall():
        b = dict(brow)
        files = conn.execute(
            "SELECT a.id, a.filename, a.status, a.started_at, a.completed_at, "
            "a.duration_ms, "
            "COUNT(f.id) AS finding_count, "
            "SUM(CASE WHEN f.severity = 'high' THEN 1 ELSE 0 END) AS high_count "
            "FROM analyses a LEFT JOIN findings f ON f.analysis_id = a.id "
            "WHERE a.batch_id = ? GROUP BY a.id ORDER BY a.id",
            (b["id"],),
        ).fetchall()
        b["files"] = [dict(f) for f in files if only_ids is None or f["id"] in only_ids]
        if only_ids is not None and not b["files"]:
            continue
        b["kind"] = "batch"
        b["finding_count"] = sum(f["finding_count"] or 0 for f in b["files"])
        b["high_count"] = sum(f["high_count"] or 0 for f in b["files"])
        # Sorts with standalone analyses' created_at. completed_at is NULL while a
        # batch is still running, so started_at stands in until then.
        b["created_at"] = b["completed_at"] if b["completed_at"] is not None else b["started_at"]
        rows.append(b)

    rows.sort(key=lambda r: r["created_at"] or 0, reverse=True)
    return rows[:limit]


def prune_old_history(conn: sqlite3.Connection, keep: int) -> int:
    """Batch-aware prune_old_analyses(): deletes the oldest top-level History
    records (standalone analyses, or whole batches) beyond `keep`. Deleting a
    pruned batch also deletes its member analyses - analyses.batch_id itself
    only SETs NULL on delete, so that has to happen explicitly here."""
    rows = list_history(conn, limit=10_000_000)
    removed = 0
    for row in rows[keep:]:
        if row["kind"] == "single":
            conn.execute("DELETE FROM analyses WHERE id = ?", (row["id"],))
        else:
            conn.execute("DELETE FROM analyses WHERE batch_id = ?", (row["id"],))
            conn.execute("DELETE FROM batches WHERE id = ?", (row["id"],))
        removed += 1
    if removed:
        conn.commit()
    return removed


def delete_analyses(conn: sqlite3.Connection, analysis_ids: list[int]) -> int:
    if not analysis_ids:
        return 0
    placeholders = ",".join("?" * len(analysis_ids))
    # Batches these belonged to, so one left with no files afterwards doesn't
    # linger in History as an entry with nothing to expand.
    touched_batches = [
        r["batch_id"] for r in conn.execute(
            f"SELECT DISTINCT batch_id FROM analyses "
            f"WHERE id IN ({placeholders}) AND batch_id IS NOT NULL",
            analysis_ids,
        ).fetchall()
    ]
    conn.executemany("DELETE FROM analyses WHERE id = ?", [(i,) for i in analysis_ids])
    for batch_id in touched_batches:
        remaining = conn.execute(
            "SELECT COUNT(*) AS n FROM analyses WHERE batch_id = ?", (batch_id,)
        ).fetchone()["n"]
        if remaining == 0:
            conn.execute("DELETE FROM batches WHERE id = ?", (batch_id,))
    conn.commit()
    return len(analysis_ids)


def delete_all_analyses(conn: sqlite3.Connection) -> None:
    conn.execute("DELETE FROM analyses")
    conn.execute("DELETE FROM batches")
    conn.commit()


def get_finding(conn: sqlite3.Connection, finding_id: int) -> dict | None:
    """One finding's id, analysis and current triage, or None."""
    row = conn.execute(
        "SELECT id, analysis_id, triage_status, triage_note, triage_by, triage_at FROM findings WHERE id = ?",
        (finding_id,)
    ).fetchone()
    return dict(row) if row else None


def analysis_exists(conn: sqlite3.Connection, analysis_id: int) -> bool:
    return conn.execute("SELECT 1 FROM analyses WHERE id = ?", (analysis_id,)).fetchone() is not None


# One statement for a single finding and for a whole type, so a verdict on 1,500 findings is one write. A finding
# that goes back to "unreviewed" with no note has had nothing decided about it: who and when are cleared.
_TRIAGE_SQL = (
    "UPDATE findings SET triage_status = :status, triage_note = COALESCE(:note, triage_note, ''), "
    "triage_by = CASE WHEN :status != 'unreviewed' OR COALESCE(:note, triage_note, '') != '' "
    "THEN :by ELSE '' END, "
    "triage_at = CASE WHEN :status != 'unreviewed' OR COALESCE(:note, triage_note, '') != '' "
    "THEN :at ELSE NULL END WHERE "
)


def update_triage(conn: sqlite3.Connection, finding_id: int, status: str, note: str | None = None,
                  by: str = "", at: float | None = None) -> None:
    """Set a finding's verdict, with who set it and when.

    `note=None` keeps the note the finding has; a string (even an empty one) replaces it."""
    conn.execute(_TRIAGE_SQL + "id = :id", {"status": status, "note": note, "by": by,
                                            "at": at if at is not None else time.time(), "id": finding_id})
    conn.commit()


def update_triage_by_type(conn: sqlite3.Connection, analysis_id: int, status: str, finding_type: str | None = None,
                          note: str | None = None, by: str = "", at: float | None = None) -> int:
    """The same verdict for every finding of an analysis, or only those of one type. Returns how many it reached."""
    cursor = conn.execute(
        _TRIAGE_SQL + "analysis_id = :analysis AND (:type IS NULL OR type = :type)",
        {"status": status, "note": note, "by": by, "at": at if at is not None else time.time(),
         "analysis": analysis_id, "type": finding_type or None})
    conn.commit()
    return cursor.rowcount


def set_analysis_note(conn: sqlite3.Connection, analysis_id: int, note: str, by: str = "",
                      at: float | None = None) -> bool:
    """The analyst's conclusion about the whole analysis. An empty note clears it, and who wrote it with it.
    False when there is no such analysis."""
    cursor = conn.execute(
        "UPDATE analyses SET note = ?, note_by = ?, note_at = ? WHERE id = ?",
        (note, by if note else "", (at if at is not None else time.time()) if note else None, analysis_id))
    conn.commit()
    return cursor.rowcount > 0


def save_layer_texts(conn: sqlite3.Connection, analysis_id: int, layers: list[tuple[str, str, str]]) -> None:
    """Keep the text of each layer, (layer_path, language, text). A layer is cut at LAYER_TEXT_CAP characters, and the
    layers of one analysis together at LAYER_TEXT_TOTAL_CAP; whatever is cut is marked."""
    budget = LAYER_TEXT_TOTAL_CAP
    rows = []
    for path, language, text in layers:
        kept = text[:min(LAYER_TEXT_CAP, max(budget, 0))]
        budget -= len(kept)
        rows.append((analysis_id, path, language, kept, int(len(kept) < len(text))))
    conn.execute("DELETE FROM layer_texts WHERE analysis_id = ?", (analysis_id,))
    conn.executemany("INSERT INTO layer_texts (analysis_id, layer_path, language, text, truncated) VALUES (?, ?, ?, ?, ?)", rows)
    conn.commit()


def get_layer_texts(conn: sqlite3.Connection, analysis_id: int) -> dict[str, dict]:
    """{layer_path: {"language", "text", "truncated"}} in layer order; empty for an analysis from before they were kept."""
    rows = conn.execute("SELECT layer_path, language, text, truncated FROM layer_texts WHERE analysis_id = ?",
                        (analysis_id,)).fetchall()
    ordered = sorted(rows, key=lambda r: [int(part) if part.isdigit() else 0 for part in r["layer_path"].split("/")])
    return {r["layer_path"]: {"language": r["language"], "text": r["text"], "truncated": bool(r["truncated"])}
            for r in ordered}


def _like_pattern(needle: str) -> str:
    """`needle` as a LIKE pattern that matches it literally: % and _ are text here, not wildcards."""
    return "%" + needle.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


SEARCH_CHARS = 200
SEARCH_LIMIT = 500


def search_history(conn: sqlite3.Connection, query: str, limit: int = SEARCH_LIMIT) -> list[dict]:
    """The analyses that match a search by file name, indicator or hash, newest first, each with why it matched:
    [{"id", "matched": ["file name" | "indicator" | "hash", ...]}].

    A value pasted from a report matches: it is refanged first (hxxp, [.]). A hash matches whole or by its first
    characters. Nothing in the query is a wildcard."""
    from . import PlagGrep

    needle = "".join(ch for ch in str(query or "") if ch >= " " and ch != "\x7f").strip()[:SEARCH_CHARS]
    needle = PlagGrep.refang(needle).strip()
    if not needle:
        return []
    like = _like_pattern(needle)
    reasons: dict[int, list[str]] = {}

    def note(reason: str, rows) -> None:
        for row in rows:
            reasons.setdefault(row[0], [])
            if reason not in reasons[row[0]]:
                reasons[row[0]].append(reason)

    note("file name", conn.execute("SELECT id FROM analyses WHERE filename LIKE ? ESCAPE '\\' LIMIT ?", (like, limit)))
    note("indicator", conn.execute(
        "SELECT DISTINCT analysis_id FROM findings WHERE value LIKE ? ESCAPE '\\' AND type NOT IN ('signature', 'sample_hash') LIMIT ?",
        (like, limit)))
    digits = needle.lower()
    if 6 <= len(digits) <= 64 and all(ch in "0123456789abcdef" for ch in digits):
        note("hash", conn.execute(
            "SELECT id FROM analyses WHERE sha256 LIKE ? OR sha1 LIKE ? OR md5 LIKE ? LIMIT ?",
            (digits + "%", digits + "%", digits + "%", limit)))
    return [{"id": analysis_id, "matched": why} for analysis_id, why in sorted(reasons.items(), reverse=True)[:limit]]


def save_survey(conn: sqlite3.Connection, analysis_id: int, digest: str, runs: list[dict]) -> None:
    """Keep the encoded runs found in a text, under the digest of that text."""
    conn.execute("INSERT OR REPLACE INTO survey (analysis_id, digest, runs) VALUES (?, ?, ?)",
                 (analysis_id, digest, json.dumps(runs)))
    conn.commit()


def get_survey(conn: sqlite3.Connection, analysis_id: int, digest: str) -> list[dict] | None:
    """The runs kept for this text, or None when none were kept or they were found in another text."""
    row = conn.execute("SELECT runs FROM survey WHERE analysis_id = ? AND digest = ?", (analysis_id, digest)).fetchone()
    return json.loads(row["runs"]) if row else None


def get_cached_report(conn: sqlite3.Connection, key: str) -> bytes | None:
    row = conn.execute("SELECT content FROM report_cache WHERE key = ?", (key,)).fetchone()
    return bytes(row["content"]) if row else None


def put_cached_report(conn: sqlite3.Connection, key: str, analysis_id: int, content: bytes, kind: str = "pdf") -> None:
    """Keep a finished render, and drop the oldest ones beyond REPORT_CACHE_KEEP."""
    conn.execute(
        "INSERT OR REPLACE INTO report_cache (key, analysis_id, kind, created_at, content) VALUES (?, ?, ?, ?, ?)",
        (key, analysis_id, kind, time.time(), content))
    conn.execute(
        "DELETE FROM report_cache WHERE key NOT IN "
        "(SELECT key FROM report_cache ORDER BY created_at DESC, rowid DESC LIMIT ?)", (REPORT_CACHE_KEEP,))
    conn.commit()


def cache_key(ioc_type: str, value: str) -> str:
    """How a value is spelled in the cache. Hosts, hashes and addresses compare without case; the path
    and query of a URL do not: /AbC and /abc are two pages, and one must not answer for the other."""
    if ioc_type != "url" or "://" not in value:
        return value.lower()
    scheme, rest = value.split("://", 1)
    cut = min((at for at in (rest.find(c) for c in "/?#") if at >= 0), default=len(rest))
    return f"{scheme.lower()}://{rest[:cut].lower()}{rest[cut:]}"


def cache_get(conn: sqlite3.Connection, source: str, ioc_type: str, value: str, max_age_seconds: float = 86400) -> dict | None:
    row = conn.execute(
        "SELECT verdict, detail, fetched_at FROM intel_cache WHERE source = ? AND ioc_type = ? AND value = ?",
        (source, ioc_type, cache_key(ioc_type, value)),
    ).fetchone()
    if row is None:
        return None
    if time.time() - row["fetched_at"] > max_age_seconds:
        return None
    return {"verdict": row["verdict"], "detail": row["detail"], "checked_at": row["fetched_at"]}


def cache_set(conn: sqlite3.Connection, source: str, ioc_type: str, value: str, verdict: str, detail: str) -> None:
    conn.execute(
        "INSERT INTO intel_cache (source, ioc_type, value, verdict, detail, fetched_at) "
        "VALUES (?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(source, ioc_type, value) DO UPDATE SET verdict=excluded.verdict, "
        "detail=excluded.detail, fetched_at=excluded.fetched_at",
        (source, ioc_type, cache_key(ioc_type, value), verdict, detail, time.time()),
    )
    conn.commit()


def save_intel(conn: sqlite3.Connection, finding_id: int, intel: dict) -> None:
    """Write a finding's provider answers, replacing the answer each source gave before."""
    for source, result in (intel or {}).items():
        conn.execute(
            "INSERT INTO finding_intel (finding_id, source, verdict, detail, checked_at) VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(finding_id, source) DO UPDATE SET verdict = excluded.verdict, detail = excluded.detail, "
            "checked_at = excluded.checked_at",
            (finding_id, source, result.get("verdict", "unknown"), result.get("detail", ""), result.get("checked_at")),
        )
    conn.commit()


def clear_intel(conn: sqlite3.Connection, analysis_id: int) -> None:
    """Forget every provider answer of an analysis (before its lookups are run again from scratch)."""
    conn.execute("DELETE FROM finding_intel WHERE finding_id IN (SELECT id FROM findings WHERE analysis_id = ?)",
                 (analysis_id,))
    conn.commit()


def set_enrich_status(conn: sqlite3.Connection, analysis_id: int, status: str, notes: list[str] | None = None,
                      replace_prefixes: tuple = ()) -> None:
    """Record where the lookups of an analysis stand and add `notes` to its run notes. A note that starts
    with one of `replace_prefixes` replaces the earlier note with that start, so a second run of the
    lookups does not leave two "IOC check" lines."""
    row = conn.execute("SELECT pass_log FROM analyses WHERE id = ?", (analysis_id,)).fetchone()
    if row is None:
        return
    log = json.loads(row["pass_log"] or "[]")
    if notes:
        log = [line for line in log if not str(line).startswith(tuple(replace_prefixes))] if replace_prefixes else log
        log += notes
    conn.execute("UPDATE analyses SET enrich_status = ?, pass_log = ? WHERE id = ?",
                 (status, json.dumps(log), analysis_id))
    conn.commit()


def save_geo(conn: sqlite3.Connection, analysis_id: int, records: dict) -> None:
    """Store `{address: location record}` for an analysis, replacing what was stored for those addresses."""
    now = time.time()
    for ip, record in (records or {}).items():
        conn.execute(
            "INSERT INTO finding_geo (analysis_id, ip, record, located_at) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(analysis_id, ip) DO UPDATE SET record = excluded.record, located_at = excluded.located_at",
            (analysis_id, ip, json.dumps(record), now),
        )
    conn.commit()


def get_geo(conn: sqlite3.Connection, analysis_id: int) -> dict:
    """`{address: location record}` as stored when the analysis was enriched; empty when it never was."""
    rows = conn.execute("SELECT ip, record FROM finding_geo WHERE analysis_id = ?", (analysis_id,)).fetchall()
    return {r["ip"]: json.loads(r["record"]) for r in rows}


def get_setting(conn: sqlite3.Connection, key: str) -> str | None:
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else None


def set_setting(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, value),
    )
    conn.commit()


def get_all_settings(conn: sqlite3.Connection) -> dict:
    rows = conn.execute("SELECT key, value FROM settings").fetchall()
    return {r["key"]: r["value"] for r in rows}
