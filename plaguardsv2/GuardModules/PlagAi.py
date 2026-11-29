"""The AI assistant (AI-5): one place that turns "ask this model about that analysis" into a note with an answer.

`prepare` checks the request and builds the prompt, `start` makes the note and asks in a worker thread (the dashboard),
`ask` asks and waits (the command line). Both end the same way: a note that is `done` with the model's text, or `error`
with what to do about it.

A model on the internet is asked only when the request says it was confirmed (the dashboard shows what would be sent and
where first); a model on this computer or network needs no confirmation. Nothing is sent when a profile does not check
out, and the answer is only ever stored and shown: nothing in the analysis reads it.
"""
from __future__ import annotations

import logging
import sqlite3
from concurrent.futures import ThreadPoolExecutor

from . import PlagAiClient, PlagAiNotes, PlagAiProfiles, PlagAiPrompt, PlagStore

log = logging.getLogger(__name__)
_POOL = ThreadPoolExecutor(max_workers=2, thread_name_prefix="plag-ai")


class RequestError(Exception):
    """A request that is refused before anything is sent. `message` says why, in words."""

    def __init__(self, message: str, needs_confirmation: bool = False):
        super().__init__(message)
        self.message, self.needs_confirmation = message, needs_confirmation


def prepare(conn: sqlite3.Connection, analysis_id: int, profile_id: str | None, mode: str, question: str = "",
            confirmed: bool = False):
    """(profile, key, prompt) for a request, or a RequestError. Nothing is sent."""
    if mode not in PlagAiPrompt.MODES:
        raise RequestError("Unknown kind of question.")
    if mode == "ask" and not (question or "").strip():
        raise RequestError("Type a question first.")
    profile = PlagAiProfiles.get(conn, profile_id or PlagAiProfiles.default_id(conn) or "")
    if profile is None:
        raise RequestError("No AI profile is set up. Add one in Settings, under AI assistant.")
    found = PlagAiProfiles.problems(profile)
    if found:
        raise RequestError("The profile is not usable: " + " ".join(found))
    analysis = PlagStore.get_analysis(conn, analysis_id)
    if analysis is None:
        raise RequestError("That analysis does not exist.")
    history = PlagAiNotes.history(conn, analysis_id) if mode == "ask" else []
    prompt = PlagAiPrompt.build(analysis, profile, mode, question, history)
    if not prompt.local and not confirmed:
        raise RequestError(f"This would send {prompt.sent_chars:,} characters of the analysis to {prompt.destination}. "
                           "Confirm to send it.", needs_confirmation=True)
    return profile, PlagAiProfiles.api_key(conn, profile), prompt


def _work(db_path, analysis_id: int, note_id: int, profile, key, prompt) -> None:
    conn = PlagStore.get_conn(db_path)
    try:
        try:
            reply = PlagAiClient.chat(profile, key, prompt.messages)
        except PlagAiClient.AiError as exc:
            PlagAiNotes.fail(conn, note_id, exc.kind, exc.message)
            log.info("ai request failed: profile=%s kind=%s", profile.id, exc.kind)
            return
        except Exception as exc:                                              # a worker must always end its note
            PlagAiNotes.fail(conn, note_id, "internal", f"The request failed ({type(exc).__name__}).")
            log.exception("ai request crashed: profile=%s", profile.id)
            return
        PlagAiNotes.finish(conn, note_id, reply)
        log.info("ai request done: profile=%s model=%s sent=%d chars", profile.id, reply.model, prompt.sent_chars)
    finally:
        conn.close()


def start(conn: sqlite3.Connection, db_path, analysis_id: int, profile_id: str | None, mode: str, question: str = "",
          confirmed: bool = False) -> int:
    """Make the note and ask in the background. Returns the note's id; the answer arrives in the note."""
    profile, key, prompt = prepare(conn, analysis_id, profile_id, mode, question, confirmed)
    note_id = PlagAiNotes.create(conn, analysis_id, profile, prompt, question)
    _POOL.submit(_work, db_path, analysis_id, note_id, profile, key, prompt)
    return note_id


def ask(conn: sqlite3.Connection, analysis_id: int, profile_id: str | None, mode: str, question: str = "",
        confirmed: bool = False) -> PlagAiClient.Reply:
    """Ask and wait. The note is kept like any other. Raises RequestError or PlagAiClient.AiError."""
    profile, key, prompt = prepare(conn, analysis_id, profile_id, mode, question, confirmed)
    note_id = PlagAiNotes.create(conn, analysis_id, profile, prompt, question)
    try:
        reply = PlagAiClient.chat(profile, key, prompt.messages)
    except PlagAiClient.AiError as exc:
        PlagAiNotes.fail(conn, note_id, exc.kind, exc.message)
        raise
    PlagAiNotes.finish(conn, note_id, reply)
    return reply
