"""The answers a model gave about an analysis, kept with it (AI-4).

A note is a question and its answer, with who answered (the profile's name and model, never its key), where the question
went, how much analysis text was sent, and how it ended. It is kept so that an answer paid for is not paid for again, and
so a report can say what was asked and of whom. It is labelled as not verified wherever it is shown, it is not part of the
findings, the score or the canonical export, and it goes with its analysis when that is deleted.

A note starts as `running` when the request is made and ends as `done` or `error`. One that stayed `running` past the
longest a request can take (the worker died with its process) is read as an error.
"""
from __future__ import annotations

import sqlite3
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS ai_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    analysis_id INTEGER NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
    created_at REAL NOT NULL,
    finished_at REAL,
    status TEXT NOT NULL DEFAULT 'running',
    profile_id TEXT NOT NULL DEFAULT '',
    profile_label TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    destination TEXT NOT NULL DEFAULT '',
    mode TEXT NOT NULL DEFAULT 'explain',
    share TEXT NOT NULL DEFAULT '',
    question TEXT NOT NULL DEFAULT '',
    sent_chars INTEGER NOT NULL DEFAULT 0,
    answer TEXT NOT NULL DEFAULT '',
    error_kind TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT '',
    prompt_tokens INTEGER,
    completion_tokens INTEGER,
    seconds REAL
);
CREATE INDEX IF NOT EXISTS idx_ai_notes_analysis ON ai_notes (analysis_id);
"""
MAX_ANSWER = 60_000
MAX_ERROR = 600
MAX_NOTES_PER_ANALYSIS = 40
STALE_SECONDS = 20 * 60
INTERRUPTED = "The request was interrupted before the model answered. Ask again."


def ensure(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)


def create(conn: sqlite3.Connection, analysis_id: int, profile, prompt, question: str = "") -> int:
    """A note for a request that is about to be made. Returns its id."""
    ensure(conn)
    kept = conn.execute("SELECT COUNT(*) FROM ai_notes WHERE analysis_id = ?", (analysis_id,)).fetchone()[0]
    if kept >= MAX_NOTES_PER_ANALYSIS:                      # the oldest go: a conversation is not an archive
        conn.execute("DELETE FROM ai_notes WHERE id IN (SELECT id FROM ai_notes WHERE analysis_id = ? "
                     "ORDER BY created_at LIMIT ?)", (analysis_id, kept - MAX_NOTES_PER_ANALYSIS + 1))
    cursor = conn.execute(
        "INSERT INTO ai_notes (analysis_id, created_at, status, profile_id, profile_label, model, destination, mode, share, "
        "question, sent_chars) VALUES (?, ?, 'running', ?, ?, ?, ?, ?, ?, ?, ?)",
        (analysis_id, time.time(), profile.id, profile.label, profile.model, prompt.destination, prompt.mode, prompt.share,
         (question or "")[:2000], prompt.sent_chars))
    conn.commit()
    return int(cursor.lastrowid)


def finish(conn: sqlite3.Connection, note_id: int, reply) -> None:
    conn.execute("UPDATE ai_notes SET status = 'done', finished_at = ?, answer = ?, model = COALESCE(NULLIF(?, ''), model), "
                 "prompt_tokens = ?, completion_tokens = ?, seconds = ? WHERE id = ?",
                 (time.time(), reply.text[:MAX_ANSWER], reply.model, reply.prompt_tokens, reply.completion_tokens, reply.seconds,
                  note_id))
    conn.commit()


def fail(conn: sqlite3.Connection, note_id: int, kind: str, message: str) -> None:
    conn.execute("UPDATE ai_notes SET status = 'error', finished_at = ?, error_kind = ?, error = ? WHERE id = ?",
                 (time.time(), kind, message[:MAX_ERROR], note_id))
    conn.commit()


def _row(row: sqlite3.Row, now: float) -> dict:
    note = dict(row)
    if note["status"] == "running" and now - note["created_at"] > STALE_SECONDS:
        note.update(status="error", error_kind="interrupted", error=INTERRUPTED)
    return note


def get(conn: sqlite3.Connection, analysis_id: int, note_id: int) -> dict | None:
    ensure(conn)
    row = conn.execute("SELECT * FROM ai_notes WHERE id = ? AND analysis_id = ?", (note_id, analysis_id)).fetchone()
    return _row(row, time.time()) if row else None


def for_analysis(conn: sqlite3.Connection, analysis_id: int) -> list[dict]:
    """The notes of an analysis, oldest first."""
    ensure(conn)
    now = time.time()
    return [_row(r, now) for r in conn.execute("SELECT * FROM ai_notes WHERE analysis_id = ? ORDER BY created_at, id", (analysis_id,))]


def history(conn: sqlite3.Connection, analysis_id: int) -> list[dict]:
    """The answered questions of an analysis as {"question", "answer", "mode"}, for a follow-up to build on."""
    return [{"question": n["question"], "answer": n["answer"], "mode": n["mode"]}
            for n in for_analysis(conn, analysis_id) if n["status"] == "done" and n["answer"]]


def delete(conn: sqlite3.Connection, analysis_id: int, note_id: int) -> bool:
    ensure(conn)
    cursor = conn.execute("DELETE FROM ai_notes WHERE id = ? AND analysis_id = ?", (note_id, analysis_id))
    conn.commit()
    return cursor.rowcount > 0


def running(conn: sqlite3.Connection, analysis_id: int) -> int:
    return sum(1 for n in for_analysis(conn, analysis_id) if n["status"] == "running")
