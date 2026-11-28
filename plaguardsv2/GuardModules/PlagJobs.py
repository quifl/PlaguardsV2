"""Lookups that run after an analysis is stored.

The dashboard used to look every indicator up inside the request that
uploaded the script. At VirusTotal's free 4 requests a minute, some twenty
indicators outlast the web server's worker timeout: the worker was killed
and the analysis, which had not been saved yet, was gone.

Now the analysis is stored first and a job is queued for its lookups:

* `enqueue()` adds a row to the `jobs` table.
* One worker thread per process (`start_worker`) claims jobs. A claim is one
  transaction, and it is refused while another job is running anywhere: one
  enrichment at a time across every process that shares the database, which
  is also what keeps a provider's rate limit one limit.
* A running job keeps a heartbeat. A job whose heartbeat stopped (the
  process died) is queued again, at start and whenever a worker looks.
* The answers are written to the stored findings as they are; the result
  page asks `/analysis/<id>/status` until the job is done.

Nothing here executes anything from a sample: a job is a list of values to
ask providers about.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
import uuid
from types import SimpleNamespace

from . import PlagEnrich, PlagStore
from .PlagProviders import REGISTRY

ENRICH = "enrich"
# A job with no heartbeat for this long belongs to a process that died.
STALE_SECONDS = 90.0
HEARTBEAT_SECONDS = 10.0
IDLE_SECONDS = 3.0
MAX_ATTEMPTS = 3
ACTIVE = ("queued", "running")
_RATE_KEY = "rate_window:"

_owner = f"{os.getpid()}-{uuid.uuid4().hex[:8]}"
_workers: dict[str, threading.Thread] = {}
_wake = threading.Event()
_lock = threading.Lock()


def mode() -> str:
    """How jobs run (PLAGUARDSV2_JOBS): "thread" (a worker in this process, the default), "inline" (at
    once, in the caller: tests and one-shot scripts) or "manual" (only when `drain` is called)."""
    value = (os.environ.get("PLAGUARDSV2_JOBS") or "thread").strip().lower()
    return value if value in ("thread", "inline", "manual") else "thread"


def enqueue(conn: sqlite3.Connection, analysis_id: int, options: dict | None = None) -> int | None:
    """Queue the lookups of an analysis. Returns the job id, or None when one is already waiting or
    running for it (asking twice changes nothing)."""
    busy = conn.execute(
        "SELECT id FROM jobs WHERE analysis_id = ? AND kind = ? AND status IN ('queued', 'running')",
        (analysis_id, ENRICH)).fetchone()
    if busy:
        return None
    cur = conn.execute(
        "INSERT INTO jobs (kind, analysis_id, status, options, created_at) VALUES (?, ?, 'queued', ?, ?)",
        (ENRICH, analysis_id, json.dumps(options or {}), time.time()))
    conn.execute("UPDATE analyses SET enrich_status = 'queued' WHERE id = ?", (analysis_id,))
    conn.commit()
    _wake.set()
    return cur.lastrowid


def requeue_stale(conn: sqlite3.Connection, now: float | None = None) -> int:
    """Queue again every running job whose heartbeat stopped; one that has been tried MAX_ATTEMPTS times
    is marked failed instead, so a job that kills its worker cannot do so for ever."""
    now = time.time() if now is None else now
    cutoff = now - STALE_SECONDS
    stale = conn.execute(
        "SELECT id, analysis_id, attempts FROM jobs WHERE status = 'running' AND COALESCE(heartbeat_at, started_at, 0) < ?",
        (cutoff,)).fetchall()
    changed = 0
    for row in stale:
        # Another worker may have taken the job over since the list was read: each update repeats the test,
        # and only a job that is still running and still stale is touched.
        if row["attempts"] >= MAX_ATTEMPTS:
            done = conn.execute(
                "UPDATE jobs SET status = 'failed', finished_at = ?, error = ? WHERE id = ? AND status = 'running' "
                "AND COALESCE(heartbeat_at, started_at, 0) < ?",
                (now, "stopped responding three times", row["id"], cutoff)).rowcount
            if done:
                PlagStore.set_enrich_status(conn, row["analysis_id"], "failed",
                                            ["Threat-intel lookups failed: the job stopped responding three times"],
                                            PlagEnrich.NOTE_PREFIXES)
        else:
            done = conn.execute(
                "UPDATE jobs SET status = 'queued', owner = '' WHERE id = ? AND status = 'running' "
                "AND COALESCE(heartbeat_at, started_at, 0) < ?", (row["id"], cutoff)).rowcount
            if done:
                conn.execute("UPDATE analyses SET enrich_status = 'queued' WHERE id = ?", (row["analysis_id"],))
        changed += bool(done)
    conn.commit()
    return changed


def claim(conn: sqlite3.Connection, owner: str | None = None) -> dict | None:
    """Take the oldest waiting job, or None when there is none or another job is running. One transaction:
    two workers that ask at the same moment cannot both get the job."""
    owner = owner or _owner
    now = time.time()
    # Looking costs a read; only a queue with something in it is worth the write lock.
    if conn.execute("SELECT 1 FROM jobs WHERE status = 'queued' LIMIT 1").fetchone() is None:
        return None
    if conn.in_transaction:
        conn.commit()
    try:
        conn.execute("BEGIN IMMEDIATE")
    except sqlite3.OperationalError:
        return None                               # another process holds the write lock: it is claiming
    try:
        running = conn.execute(
            "SELECT 1 FROM jobs WHERE status = 'running' AND COALESCE(heartbeat_at, started_at, 0) >= ?",
            (now - STALE_SECONDS,)).fetchone()
        row = None if running else conn.execute(
            "SELECT * FROM jobs WHERE status = 'queued' ORDER BY id LIMIT 1").fetchone()
        if row is None:
            conn.execute("COMMIT")
            return None
        conn.execute(
            "UPDATE jobs SET status = 'running', owner = ?, started_at = ?, heartbeat_at = ?, attempts = attempts + 1 "
            "WHERE id = ? AND status = 'queued'", (owner, now, now, row["id"]))
        conn.execute("UPDATE analyses SET enrich_status = 'running' WHERE id = ?", (row["analysis_id"],))
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    return dict(row)


def _finding(row: dict) -> SimpleNamespace:
    """A stored finding as the lookups read one."""
    return SimpleNamespace(id=row["id"], type=row["type"], value=row["value"], intel={},
                           confidence=row.get("confidence") or "medium", partial=bool(row.get("partial")),
                           role=row.get("role") or "")


def _share_rate_windows(conn: sqlite3.Connection, save: bool) -> None:
    """A provider's rate limit is one limit however many processes work: the calls of the current window
    are handed on through the database, taken over before a job and written back after it."""
    now = time.time()
    for provider_id, module in REGISTRY.items():
        limiter = getattr(module, "_limiter", None)
        if limiter is None:
            continue
        key = _RATE_KEY + provider_id
        if save:
            PlagStore.set_setting(conn, key, json.dumps([now - age for age in limiter.snapshot()]))
        else:
            try:
                stamps = json.loads(PlagStore.get_setting(conn, key) or "[]")
                limiter.restore([now - float(stamp) for stamp in stamps])
            except (TypeError, ValueError):
                continue


def run_job(conn: sqlite3.Connection, job: dict, db_path=None, heartbeat: bool = True) -> str:
    """Do one claimed job and record how it ended. Returns the analysis's new enrich status. While it
    works, a second thread with its own connection to `db_path` keeps the job's heartbeat fresh."""
    analysis_id = job["analysis_id"]
    options = json.loads(job.get("options") or "{}")
    stop = threading.Event()

    def beat():
        # Its own connection: this thread must not share the worker's.
        with PlagStore.connect(db_path) as own:
            while not stop.wait(HEARTBEAT_SECONDS):
                own.execute("UPDATE jobs SET heartbeat_at = ? WHERE id = ?", (time.time(), job["id"]))
                own.commit()

    pulse = threading.Thread(target=beat, name="plaguards-job-heartbeat", daemon=True) if heartbeat else None
    if pulse:
        pulse.start()
    try:
        analysis = PlagStore.get_analysis(conn, analysis_id)
        if analysis is None:
            status = "failed"
        else:
            findings = [_finding(row) for row in analysis["findings"]]
            if options.get("refresh"):
                PlagStore.clear_intel(conn, analysis_id)
            _share_rate_windows(conn, save=False)
            outcome = PlagEnrich.run(findings, conn, use_cache=not options.get("refresh"),
                                     budget_seconds=PlagEnrich.web_budget_seconds(),
                                     max_per_provider=PlagEnrich.web_max_per_provider())
            _share_rate_windows(conn, save=True)
            for finding in findings:
                PlagStore.save_intel(conn, finding.id, finding.intel)
            PlagStore.save_geo(conn, analysis_id, outcome.geo)
            status = outcome.status
            PlagStore.set_enrich_status(conn, analysis_id, status, outcome.notes, PlagEnrich.NOTE_PREFIXES)
        conn.execute("UPDATE jobs SET status = ?, finished_at = ? WHERE id = ?",
                     ("failed" if status == "failed" else "done", time.time(), job["id"]))
        conn.commit()
        return status
    except Exception as exc:                      # noqa: BLE001 - a failed job must be recorded, not lost
        conn.rollback()
        conn.execute("UPDATE jobs SET status = 'failed', finished_at = ?, error = ? WHERE id = ?",
                     (time.time(), type(exc).__name__, job["id"]))
        note = f"Threat-intel lookups failed ({type(exc).__name__}). Run them again from the result page."
        PlagStore.set_enrich_status(conn, analysis_id, "failed", [note], PlagEnrich.NOTE_PREFIXES)
        return "failed"
    finally:
        stop.set()
        if pulse:
            pulse.join(timeout=HEARTBEAT_SECONDS + 1)


def _run_waiting(conn: sqlite3.Connection, db_path, limit: int = 10_000) -> int:
    requeue_stale(conn)
    done = 0
    while done < limit:
        job = claim(conn)
        if job is None:
            break
        run_job(conn, job, db_path)
        done += 1
    return done


def drain(db_path=None, limit: int = 10_000) -> int:
    """Run every waiting job now, in the caller. Returns how many ran."""
    with PlagStore.connect(db_path) as conn:
        return _run_waiting(conn, db_path, limit)


def _work(db_path) -> None:
    """The worker: one connection for its whole life, the queue looked at whenever something was queued
    here and every few seconds for what another process queued."""
    conn = None
    while True:
        try:
            if conn is None:
                conn = PlagStore.get_conn(db_path)
            ran = _run_waiting(conn, db_path)
        except Exception:                         # noqa: BLE001 - the worker outlives a bad pass over the queue
            ran = 0
            try:
                if conn is not None:
                    conn.close()
            except sqlite3.Error:
                pass
            conn = None
        if not ran:
            _wake.wait(IDLE_SECONDS)
            _wake.clear()


def start_worker(db_path=None) -> None:
    """Start this process's worker for a database, once."""
    key = str(db_path or PlagStore.DEFAULT_DB_PATH)
    with _lock:
        thread = _workers.get(key)
        if thread is None or not thread.is_alive():
            thread = threading.Thread(target=_work, args=(db_path,), name="plaguards-jobs", daemon=True)
            _workers[key] = thread
            thread.start()
    _wake.set()


def kick(db_path=None) -> None:
    """Called after a job was queued: run it as this process is configured to."""
    how = mode()
    if how == "inline":
        drain(db_path)
    elif how == "thread":
        start_worker(db_path)


def status(conn: sqlite3.Connection, analysis_id: int) -> dict | None:
    """Where the lookups of an analysis stand, for the result page."""
    row = conn.execute("SELECT enrich_status FROM analyses WHERE id = ?", (analysis_id,)).fetchone()
    if row is None:
        return None
    counts = conn.execute(
        "SELECT COUNT(DISTINCT f.id) AS total, COUNT(DISTINCT i.finding_id) AS answered "
        "FROM findings f LEFT JOIN finding_intel i ON i.finding_id = f.id AND i.source != 'scope' "
        "AND i.verdict != 'not_checked' WHERE f.analysis_id = ?", (analysis_id,)).fetchone()
    state = row["enrich_status"] or ""
    return {"status": state, "active": state in ACTIVE, "findings": counts["total"], "answered": counts["answered"]}
