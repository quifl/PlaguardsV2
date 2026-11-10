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
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, urlsplit

from flask import Flask, current_app, has_request_context, jsonify, redirect, render_template, request, session, url_for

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

DEFAULT_BIND = "127.0.0.1:8000"
MIN_TOKEN_CHARS = 16
LOGIN_ATTEMPTS, LOGIN_WINDOW_SECONDS = 5, 60

# CyberChef runs script from its recipes and needs 'unsafe-eval', so it must not share an origin with the
# dashboard: a page running there could read the dashboard's pages and post to its forms. This computer's
# two loopback names are two origins (their cookies, storage and requests are separate). CyberChef answers
# on CHEF_HOST only, the dashboard on every other name, and each redirects the other's paths.
CHEF_HOST = "127.0.0.1"
DASHBOARD_HOST = "localhost"
CHEF_ENDPOINTS = frozenset({"cyberchef_index", "cyberchef_asset"})
# Answered the same on every name: it is a machine that asks (the container's health check), and the answer is constant.
EITHER_NAME_ENDPOINTS = frozenset({"health"})
# Reachable without signing in: the sign-in page itself, the files it needs, the health check, and the CyberChef
# files on their own name (static, and the sample travels in the URL fragment, which no server receives).
OPEN_ENDPOINTS = frozenset({"login", "static", "health"}) | CHEF_ENDPOINTS


@dataclass(frozen=True)
class Access:
    """Where this server listens and who may use it, as the environment says."""
    bind_host: str
    bind_port: int
    token: str
    # The container's bind is 0.0.0.0 inside it; the compose file publishes that port on loopback only.
    published_on_loopback: bool


def parse_bind(value: str | None) -> tuple[str, int]:
    """`host:port`, `[::1]:8000` or a bare host, with 127.0.0.1:8000 when nothing is set."""
    text = (value or "").strip() or DEFAULT_BIND
    if text.startswith("["):
        end = text.find("]")
        host, rest = text[:end + 1], text[end + 1:]
        port = rest[1:] if rest.startswith(":") else "8000"
    elif text.count(":") == 1:
        host, port = text.split(":")
    else:
        host, port = text, "8000"
    try:
        return host, int(port)
    except ValueError:
        return host, 8000


def access_from_env(env=None) -> Access:
    env = os.environ if env is None else env
    host, port = parse_bind(env.get("PLAGUARDSV2_BIND"))
    return Access(host, port, (env.get("PLAGUARDSV2_ACCESS_TOKEN") or "").strip(),
                  (env.get("PLAGUARDSV2_PUBLISHED_ON_LOOPBACK") or "") == "1")


def check_exposure(access: Access, extra_hosts: frozenset) -> None:
    """Refuse to start a server that is reachable beyond this computer without a token.

    Nothing in the dashboard distinguishes one visitor from another, and what it holds (samples,
    findings, the provider keys' effects) is the analyst's. Beyond loopback, a token is the rule.
    """
    if access.token and len(access.token) < MIN_TOKEN_CHARS:
        raise RuntimeError(f"PLAGUARDSV2_ACCESS_TOKEN is shorter than {MIN_TOKEN_CHARS} characters.")
    wide_bind = not is_loopback(access.bind_host) and not access.published_on_loopback
    wide_hosts = any(not is_loopback(host) for host in extra_hosts)
    if (wide_bind or wide_hosts) and not access.token:
        raise RuntimeError(
            "PlaguardsV2 would be reachable beyond this computer without an access token. Set "
            "PLAGUARDSV2_ACCESS_TOKEN (16 characters or more), or listen on 127.0.0.1 "
            "(PLAGUARDSV2_BIND, the default) and remove non-loopback names from PLAGUARDSV2_ALLOWED_HOSTS.")


def _safe_next(value: str | None) -> str:
    """Where to go after signing in: a path on this server, never another site."""
    if value and value.startswith("/") and not value.startswith(("//", "/\\")):
        return value
    return "/"


def host_name(value: str) -> str:
    """The host of a Host header or a list entry, lowercased and without its port: `[::1]:8000` is `[::1]`."""
    value = (value or "").strip().lower()
    if value.startswith("["):
        end = value.find("]")
        return value[:end + 1] if end != -1 else value
    return value.split(":", 1)[0]


def is_loopback(name: str) -> bool:
    text = (name or "").strip().lower()
    # A bare IPv6 address (`::1`) has colons of its own and no port to cut off.
    name = text if text.count(":") > 1 and not text.startswith("[") else host_name(text)
    if name in LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(name.strip("[]")).is_loopback
    except ValueError:
        return False


def _port() -> int | None:
    try:
        return urlsplit("//" + request.host).port
    except ValueError:
        return None


def _url_on(name: str) -> str:
    """This request's address on another host name: same scheme, port, path and query."""
    port = _port()
    query = request.query_string.decode("latin-1")
    return (f"{request.scheme}://{name}" + (f":{port}" if port else "") + quote(request.path, safe="/")
            + (f"?{query}" if query else ""))


def chef_origin() -> str | None:
    """Where CyberChef opens for the page being served: this computer's other loopback name, or None when
    this address has no such name (a configured host name, or a server that listens on ::1 only)."""
    if not has_request_context():
        return None
    name = host_name(request.host)
    access = current_app.extensions["plaguards_access"]
    if name == CHEF_HOST or not is_loopback(name) or access.bind_host.strip("[]") == "::1":
        return None
    port = _port()
    return f"{request.scheme}://{CHEF_HOST}" + (f":{port}" if port else "")


def _wrong_name(name: str):
    """The answer to a request that reached the wrong one of the two origins, or None when it is on the right one."""
    if request.endpoint in EITHER_NAME_ENDPOINTS or (name == CHEF_HOST) == (request.endpoint in CHEF_ENDPOINTS):
        return None
    if name == CHEF_HOST:                           # a dashboard page, asked for on CyberChef's name
        if request.method in ("GET", "HEAD"):
            return redirect(_url_on(DASHBOARD_HOST))
        return refuse(400, "Wrong address", f"{CHEF_HOST} opens CyberChef only; the dashboard is at {DASHBOARD_HOST}.",
                      "Open the dashboard at its own address and try again.")
    if is_loopback(name) and chef_origin():         # CyberChef, asked for on the dashboard's name
        return redirect(_url_on(CHEF_HOST))
    return refuse(404, "CyberChef is not offered here",
                  "CyberChef needs an address of its own, and this one has no second name for it.",
                  f"Open the dashboard on the computer it runs on, using the name {DASHBOARD_HOST}.")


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


def refuse(status: int, heading: str, message: str, next_step: str = "", back: bool = True):
    """The answer to a request this server will not serve: a small page, or JSON for a script that asked for JSON.
    `back` adds a link to the dashboard's start page, which is no use on a name the server does not answer to."""
    if request.is_json or request.accept_mimetypes.best == "application/json":
        return jsonify({"error": message}), status
    return render_template("refused.html", heading=heading, message=message, next_step=next_step,
                           back=url_for("index") if back else ""), status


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

    access = access_from_env()
    extra_hosts = allowed_hosts()
    check_exposure(access, extra_hosts)
    app.extensions["plaguards_access"] = access
    attempts: dict[str, list[float]] = {}

    @app.before_request
    def guard():
        # A name this server was never given is a page on another site talking to it through the
        # browser (DNS rebinding): the browser sends the attacker's name as Host.
        name = host_name(request.host)
        if not is_loopback(name) and name not in extra_hosts:
            if request.endpoint == "static":
                return None             # the shipped files hold nothing private; the page below needs its style
            return refuse(400, "Unknown host name",
                          "This server answers only to the names it was configured with, and the request used another.",
                          "To serve another name, add it to PLAGUARDSV2_ALLOWED_HOSTS and set PLAGUARDSV2_ACCESS_TOKEN.",
                          back=False)
        wrong_name = _wrong_name(name)
        if wrong_name is not None:
            return wrong_name
        if access.token and request.endpoint not in OPEN_ENDPOINTS and not session.get("authed"):
            if request.method in ("GET", "HEAD"):
                return redirect(url_for("login", next=request.full_path.rstrip("?")))
            return refuse(401, "Sign in first",
                          "This server needs its access token before it accepts this request.", "Sign in, then try again.")
        if request.method in UNSAFE_METHODS:
            problem = csrf_problem()
            if problem:
                return refuse(403, "Request refused", problem, "Reload the page and try again.")
        return None

    app.add_template_global(csrf_token, "csrf_token")
    app.context_processor(lambda: {"access_token_required": bool(access.token)})

    def login():
        if not access.token:
            return redirect(url_for("index"))
        target = _safe_next(request.values.get("next"))
        if request.method == "POST":
            who = request.remote_addr or ""
            now = time.monotonic()
            recent = [stamp for stamp in attempts.get(who, []) if now - stamp < LOGIN_WINDOW_SECONDS]
            if len(recent) >= LOGIN_ATTEMPTS:
                attempts[who] = recent
                return refuse(429, "Too many attempts",
                              f"There were {LOGIN_ATTEMPTS} wrong tokens in the last minute.", "Wait a minute and try again.")
            if hmac.compare_digest(request.form.get("token", "").encode("utf-8"), access.token.encode("utf-8")):
                attempts.pop(who, None)
                session.clear()                    # a new session: nothing from before signing in carries over
                session["authed"] = True
                return redirect(target)
            attempts[who] = [*recent, now]
            return render_template("login.html", error="That is not the access token.", next=target), 401
        return render_template("login.html", error="", next=target)

    def logout():
        session.clear()
        return redirect(url_for("login"))

    app.add_url_rule("/login", "login", login, methods=["GET", "POST"])
    app.add_url_rule("/logout", "logout", logout, methods=["POST"])

    @app.after_request
    def secure_headers(response):
        # setdefault: a route that sets its own (the offline CyberChef needs a looser policy) keeps it.
        headers = response.headers
        headers.setdefault("X-Content-Type-Options", "nosniff")
        # same-origin, not no-referrer: under no-referrer a browser sends `Origin: null` with every form post,
        # even to the page's own origin, and the CSRF check has to refuse a null origin (sandboxed pages and an
        # attacker's own no-referrer page send it too). Nothing is sent to another site either way.
        headers.setdefault("Referrer-Policy", "same-origin")
        headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        # The other loopback name, where CyberChef runs, cannot embed or read anything from this one.
        headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        if response.mimetype == "text/html":
            headers.setdefault("Content-Security-Policy", PAGE_CSP)
        elif response.mimetype == "application/pdf":
            headers.setdefault("Content-Security-Policy", PDF_CSP)
        # Analyses, reports and exports are the analyst's, not a cache's. The static files and CyberChef's
        # (a few megabytes of script that hold no data) are fetched again only when they changed.
        if request.endpoint != "static" and request.endpoint not in CHEF_ENDPOINTS:
            headers.setdefault("Cache-Control", "no-store")
        return response
