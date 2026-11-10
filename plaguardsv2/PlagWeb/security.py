"""The dashboard's defences: who may talk to it, and what a page may do.

Everything that decides whether a request is served lives here and is wired in once, from
create_app: the session secret, the request limits, and (as the round-4 fixes land) the host
allow-list, the access token, CSRF and the response headers.
"""
from __future__ import annotations

import hmac
import ipaddress
import os
import secrets
from pathlib import Path
from urllib.parse import urlsplit

from flask import Flask, jsonify, render_template, request, session, url_for

from ..GuardModules import PlagBatch, PlagStore

# Values that were once shipped as the secret. Never used, whatever the environment says.
PLACEHOLDER_KEYS = {"", "change-me", "dev-only-change-me"}
MIN_KEY_CHARS = 32
KEY_FILE = "secret.key"
# Multipart framing and the small form fields that travel with the files.
REQUEST_SLACK_BYTES = 128 * 1024
LOOPBACK_NAMES = frozenset({"127.0.0.1", "localhost", "[::1]", "::1"})
UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

# What a dashboard page may load and do: its own files and data: images, and nothing inline, no framing,
# no form that posts elsewhere. The PDF a report page frames may be framed by that page only.
PAGE_CSP = "; ".join((
    "default-src 'self'",
    "img-src 'self' data:",
    "object-src 'self'",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'",
))
PDF_CSP = "frame-ancestors 'self'"


def host_name(value: str) -> str:
    """The host of a Host header or a list entry, lowercased and without its port: `[::1]:8000` is `[::1]`."""
    value = (value or "").strip().lower()
    if value.startswith("["):
        end = value.find("]")
        return value[:end + 1] if end != -1 else value
    return value.split(":", 1)[0]


def is_loopback(name: str) -> bool:
    name = host_name(name)
    if name in LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(name.strip("[]")).is_loopback
    except ValueError:
        return False


def allowed_hosts(env=None) -> frozenset:
    """Host names this server answers to: the loopback names, and PLAGUARDSV2_ALLOWED_HOSTS (comma separated)."""
    env = os.environ if env is None else env
    extra = {host_name(h) for h in (env.get("PLAGUARDSV2_ALLOWED_HOSTS") or "").split(",") if h.strip()}
    return frozenset(extra)


def csrf_token() -> str:
    """The session's CSRF token, made on first use. Pages carry it in a meta tag and in every form."""
    token = session.get("csrf")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf"] = token
    return token


def _same_origin(value: str) -> bool:
    try:
        netloc = urlsplit(value).netloc
    except ValueError:
        return False
    return bool(netloc) and netloc.lower() == request.host.lower()


def csrf_problem() -> str | None:
    """Why a state-changing request must be refused, or None. A browser sends Fetch Metadata and Origin on
    its own: a request that says it came from another site or origin is refused before its token is read.
    The token then has to match the session's, whoever sent the request."""
    site = request.headers.get("Sec-Fetch-Site")
    if site and site not in ("same-origin", "none"):
        return "The request came from another site."
    origin = request.headers.get("Origin")
    if origin is not None:
        if not _same_origin(origin):          # includes the literal "null" of sandboxed and file: pages
            return "The request came from another origin."
    else:
        referer = request.headers.get("Referer")
        if referer and not _same_origin(referer):
            return "The request came from another site."
    sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token") or ""
    expected = session.get("csrf") or ""
    if not sent or not expected or not hmac.compare_digest(str(sent), str(expected)):
        return "The page's security token is missing or has expired."
    return None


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

    extra_hosts = allowed_hosts()

    @app.before_request
    def guard():
        # A name this server was never given is a page on another site talking to it through the
        # browser (DNS rebinding): the browser sends the attacker's name as Host.
        name = host_name(request.host)
        if not is_loopback(name) and name not in extra_hosts:
            return refuse(400, "Unknown host name",
                          "This server answers only to the names it was configured with, and the request used another.",
                          "To serve another name, add it to PLAGUARDSV2_ALLOWED_HOSTS and set PLAGUARDSV2_ACCESS_TOKEN.")
        if request.method in UNSAFE_METHODS:
            problem = csrf_problem()
            if problem:
                return refuse(403, "Request refused", problem, "Reload the page and try again.")
        return None

    app.add_template_global(csrf_token, "csrf_token")

    @app.after_request
    def secure_headers(response):
        # setdefault: a route that sets its own (the offline CyberChef needs a looser policy) keeps it.
        headers = response.headers
        headers.setdefault("X-Content-Type-Options", "nosniff")
        headers.setdefault("Referrer-Policy", "no-referrer")
        headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        if response.mimetype == "text/html":
            headers.setdefault("Content-Security-Policy", PAGE_CSP)
        elif response.mimetype == "application/pdf":
            headers.setdefault("Content-Security-Policy", PDF_CSP)
        # Analyses, reports and exports are the analyst's, not a cache's.
        if request.endpoint != "static":
            headers.setdefault("Cache-Control", "no-store")
        return response
