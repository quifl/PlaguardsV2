"""The dashboard's defences: who may talk to it, and what a page may do.

Everything that decides whether a request is served lives here and is wired in once, from
create_app: the session secret, the request limits, and (as the round-4 fixes land) the host
allow-list, the access token, CSRF and the response headers.
"""
from __future__ import annotations

import os
import secrets
from pathlib import Path

from flask import Flask, jsonify, render_template, request, url_for

from ..GuardModules import PlagBatch, PlagStore

# Values that were once shipped as the secret. Never used, whatever the environment says.
PLACEHOLDER_KEYS = {"", "change-me", "dev-only-change-me"}
MIN_KEY_CHARS = 32
KEY_FILE = "secret.key"
# Multipart framing and the small form fields that travel with the files.
REQUEST_SLACK_BYTES = 128 * 1024


def secret_key(db_path: str | None, configured: str | None) -> str:
    """The key that signs the session cookie.

    A value set in the environment is used when it is a real secret. Otherwise 32 random bytes are
    written next to the database on the first start and read back on every later one, so the key
    is unique to this install, survives a restart, and never comes from the source tree.
    """
    configured = (configured or "").strip()
    if configured not in PLACEHOLDER_KEYS and len(configured) >= MIN_KEY_CHARS // 2:
        return configured
    if db_path == ":memory:":
        return secrets.token_hex(32)
    folder = Path(db_path).parent if db_path else Path(PlagStore.DEFAULT_DB_PATH).parent
    path = folder / KEY_FILE
    try:
        existing = path.read_text(encoding="ascii").strip()
        if len(existing) >= MIN_KEY_CHARS:
            return existing
    except (OSError, UnicodeDecodeError):
        pass
    key = secrets.token_hex(32)
    try:
        folder.mkdir(parents=True, exist_ok=True)
        # "x": two workers starting together cannot overwrite each other's key.
        with open(path, "x", encoding="ascii") as handle:
            handle.write(key)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    except FileExistsError:
        try:
            return path.read_text(encoding="ascii").strip() or key
        except OSError:
            return key
    except OSError:
        pass            # a read-only folder: the key lasts for this process only
    return key


def refuse(status: int, heading: str, message: str, next_step: str = ""):
    """The answer to a request this server will not serve: a small page, or JSON for a script that asked for JSON."""
    if request.is_json or request.accept_mimetypes.best == "application/json":
        return jsonify({"error": message}), status
    return render_template("refused.html", heading=heading, message=message, next_step=next_step,
                           back=url_for("index")), status


def _too_large(_error):
    limits = PlagBatch.limits()
    return refuse(
        413, "Upload too large",
        f"The request is larger than PlaguardsV2 accepts. One file or a pasted script is limited to "
        f"{limits['entry_mb']} MB, and a whole upload to {limits['total_mb']} MB and {limits['entries']} files. "
        f"Nothing was analyzed or stored.",
        "Split the files into smaller batches, or analyze the largest one on its own.")


def init_app(app: Flask, db_path: str | None) -> None:
    app.config["SECRET_KEY"] = secret_key(db_path, os.environ.get("SECRET_KEY"))
    # Strict: a link from another site never carries the session, so it cannot ride it.
    app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict")
    # The body is cut off at the submission limit, not read whole and judged afterwards. A pasted
    # script is a form field, so its limit is the one-file limit (Flask's default is 500 kB).
    app.config["MAX_CONTENT_LENGTH"] = max(PlagBatch.MAX_TOTAL_BYTES, PlagBatch.MAX_ENTRY_BYTES) + REQUEST_SLACK_BYTES
    app.config["MAX_FORM_MEMORY_SIZE"] = PlagBatch.MAX_ENTRY_BYTES + REQUEST_SLACK_BYTES
    app.register_error_handler(413, _too_large)
