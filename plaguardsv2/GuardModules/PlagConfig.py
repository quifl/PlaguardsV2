"""The single canonical place that lists every threat-intel provider this
app knows about (id, label, env var, docs link). Both the Settings page and
every provider client read from PROVIDERS here, so adding a new source is a
one-line addition to this list plus one small file under PlagProviders/.

Resolution order for a given key: value saved via the Settings GUI (stored
in the local database) wins; otherwise fall back to the environment / .env
file. Nothing here ever leaves this machine - it's just where keys are read
from before a lookup call is made.
"""
from __future__ import annotations

import os
import sqlite3

from dotenv import load_dotenv

# Every entry point resolves keys through this module, so loading .env here
# is what makes it work outside Docker. Never overrides the environment.
load_dotenv()

PROVIDERS = [
    dict(id="virustotal", label="VirusTotal", env_var="VT_API_KEY",
         docs_url="https://www.virustotal.com/gui/my-apikey"),
    dict(id="abusech", label="abuse.ch (MalwareBazaar / ThreatFox / URLhaus)", env_var="ABUSECH_API_KEY",
         docs_url="https://auth.abuse.ch/"),
    dict(id="abuseipdb", label="AbuseIPDB", env_var="ABUSEIPDB_API_KEY",
         docs_url="https://www.abuseipdb.com/account/api"),
    dict(id="otx", label="AlienVault OTX", env_var="OTX_API_KEY",
         docs_url="https://otx.alienvault.com/api"),
    dict(id="shodan", label="Shodan", env_var="SHODAN_API_KEY",
         docs_url="https://account.shodan.io/"),
    dict(id="greynoise", label="GreyNoise (Community)", env_var="GREYNOISE_API_KEY",
         docs_url="https://viz.greynoise.io/account/"),
    dict(id="pulsedive", label="Pulsedive", env_var="PULSEDIVE_API_KEY",
         docs_url="https://pulsedive.com/api/"),
    # Geolocation rather than reputation: where an address is and who runs it.
    dict(id="ipinfo", label="ipinfo.io (IP geolocation)", env_var="IPINFO_TOKEN",
         docs_url="https://ipinfo.io/account/token"),
]

_BY_ID = {p["id"]: p for p in PROVIDERS}


def get_provider_label(provider_id: str) -> str:
    provider = _BY_ID.get(provider_id)
    return provider["label"] if provider else provider_id


def get_api_key(conn: sqlite3.Connection | None, provider_id: str) -> str | None:
    from . import PlagStore

    provider = _BY_ID.get(provider_id)
    if provider is None:
        return None
    if conn is not None:
        stored = PlagStore.get_setting(conn, provider["env_var"])
        if stored:
            return stored
    return os.environ.get(provider["env_var"]) or None


def set_api_key(conn: sqlite3.Connection, provider_id: str, value: str) -> None:
    from . import PlagStore

    provider = _BY_ID.get(provider_id)
    if provider is None:
        raise ValueError(f"Unknown provider id: {provider_id}")
    PlagStore.set_setting(conn, provider["env_var"], value.strip())


def clear_api_key(conn: sqlite3.Connection, provider_id: str) -> None:
    """Forget the key saved in Settings. A key in .env still applies after this."""
    set_api_key(conn, provider_id, "")


def key_source(conn: sqlite3.Connection | None, provider_id: str) -> str | None:
    """Where the active key comes from: "settings", "env", or None when unset."""
    from . import PlagStore

    provider = _BY_ID.get(provider_id)
    if provider is None:
        return None
    if conn is not None and PlagStore.get_setting(conn, provider["env_var"]):
        return "settings"
    return "env" if os.environ.get(provider["env_var"]) else None


def all_keys(conn: sqlite3.Connection | None) -> dict:
    return {p["id"]: get_api_key(conn, p["id"]) for p in PROVIDERS}


# General app settings (not API keys, but stored the same way)

GEOIP_DB_KEYS = {
    "city": "GEOIP_CITY_DB_PATH",
    "country": "GEOIP_COUNTRY_DB_PATH",
    "asn": "GEOIP_ASN_DB_PATH",
}
HISTORY_LIMIT_KEY = "HISTORY_LIMIT"
ANALYST_NAME_KEY = "ANALYST_NAME"
UTC_OFFSET_KEY = "UTC_OFFSET"
DEFAULT_HISTORY_LIMIT = 10
DEFAULT_UTC_OFFSET = 7  # WIB / UTC+7


def get_history_limit(conn: sqlite3.Connection | None) -> int:
    from . import PlagStore

    if conn is None:
        return DEFAULT_HISTORY_LIMIT
    value = PlagStore.get_setting(conn, HISTORY_LIMIT_KEY)
    if not value:
        return DEFAULT_HISTORY_LIMIT
    try:
        limit = int(value)
    except ValueError:
        return DEFAULT_HISTORY_LIMIT
    return limit if limit > 0 else DEFAULT_HISTORY_LIMIT


def set_history_limit(conn: sqlite3.Connection, limit: int) -> None:
    from . import PlagStore

    PlagStore.set_setting(conn, HISTORY_LIMIT_KEY, str(max(1, int(limit))))


def get_geoip_db_path(conn: sqlite3.Connection | None, kind: str) -> str:
    """Path to one local MaxMind GeoLite2 database - `kind` is 'city',
    'country' or 'asn'. Preferred over the hosted lookup: the address never
    leaves the machine.
    """
    from . import PlagStore

    key = GEOIP_DB_KEYS[kind]
    value = ""
    if conn is not None:
        value = PlagStore.get_setting(conn, key) or ""
    value = value or os.environ.get(key, "")
    return value.strip()


def get_geoip_db_paths(conn: sqlite3.Connection | None) -> dict:
    """All three configured GeoLite2 paths at once, keyed by kind."""
    return {kind: get_geoip_db_path(conn, kind) for kind in GEOIP_DB_KEYS}


def set_geoip_db_path(conn: sqlite3.Connection, kind: str, path: str) -> None:
    from . import PlagStore

    PlagStore.set_setting(conn, GEOIP_DB_KEYS[kind], (path or "").strip())


def get_analyst_name(conn: sqlite3.Connection | None) -> str:
    from . import PlagStore

    if conn is None:
        return ""
    return PlagStore.get_setting(conn, ANALYST_NAME_KEY) or ""


def set_analyst_name(conn: sqlite3.Connection, name: str) -> None:
    from . import PlagStore

    PlagStore.set_setting(conn, ANALYST_NAME_KEY, name.strip())


def get_utc_offset(conn: sqlite3.Connection | None) -> float:
    """Hours to add to UTC when displaying timestamps."""
    from . import PlagStore

    if conn is None:
        return DEFAULT_UTC_OFFSET
    raw = PlagStore.get_setting(conn, UTC_OFFSET_KEY)
    if raw is None or raw == "":
        return DEFAULT_UTC_OFFSET
    try:
        offset = float(raw)
    except ValueError:
        return DEFAULT_UTC_OFFSET
    if not -12 <= offset <= 14:
        return DEFAULT_UTC_OFFSET
    # Whole offsets come back as int so the settings field shows "9", not "9.0".
    return int(offset) if offset == int(offset) else offset


def set_utc_offset(conn: sqlite3.Connection, offset: float) -> None:
    from . import PlagStore

    value = max(-12.0, min(14.0, float(offset)))
    formatted = str(int(value)) if value == int(value) else str(value)
    PlagStore.set_setting(conn, UTC_OFFSET_KEY, formatted)


LOOKUP_URL_POLICY_KEY = "lookup_url_policy"
NEVER_SEND_KEY = "never_send_suffixes"
# value, what the Settings page calls it
URL_POLICY_CHOICES = [
    ("stripped", "The URL without its query string and credentials"),
    ("full", "The whole URL as written"),
    ("host", "Only the host, never the URL"),
]


REVERSE_DNS_KEY = "reverse_dns"


def get_reverse_dns(conn: sqlite3.Connection | None) -> bool:
    """Whether the host name of an address is asked for (a PTR query). Off unless turned on in Settings."""
    from . import PlagStore

    return conn is not None and PlagStore.get_setting(conn, REVERSE_DNS_KEY) == "1"


def set_reverse_dns(conn: sqlite3.Connection, on: bool) -> None:
    from . import PlagStore

    PlagStore.set_setting(conn, REVERSE_DNS_KEY, "1" if on else "0")


def get_lookup_policy(conn: sqlite3.Connection | None):
    """What may be sent to providers (PlagScope.Policy); the defaults when nothing is saved."""
    from . import PlagScope, PlagStore

    if conn is None:
        return PlagScope.DEFAULT_POLICY
    url = PlagStore.get_setting(conn, LOOKUP_URL_POLICY_KEY) or "stripped"
    if url not in PlagScope.URL_POLICIES:
        url = "stripped"
    return PlagScope.Policy(url, PlagScope.parse_suffixes(PlagStore.get_setting(conn, NEVER_SEND_KEY) or ""))


def set_lookup_policy(conn: sqlite3.Connection, url: str, never_send: str) -> None:
    from . import PlagScope, PlagStore

    PlagStore.set_setting(conn, LOOKUP_URL_POLICY_KEY, url if url in PlagScope.URL_POLICIES else "stripped")
    PlagStore.set_setting(conn, NEVER_SEND_KEY, ", ".join(PlagScope.parse_suffixes(never_send)))


def format_utc_offset(offset: float) -> str:
    sign = "+" if offset >= 0 else "-"
    magnitude = abs(offset)
    if magnitude == int(magnitude):
        return f"UTC{sign}{int(magnitude)}"
    hours = int(magnitude)
    minutes = int(round((magnitude - hours) * 60))
    return f"UTC{sign}{hours}:{minutes:02d}"


# Time limits of the web app. The deobfuscation of one file gets a cooperative
# budget (PlagArtifact.Limits.max_run_seconds), one request - a batch upload -
# gets another, and gunicorn kills a worker silent for longer than the worker
# timeout, so each is shorter than the next: 120 < 240 < 300 seconds. A value
# of 0 (or less) in the environment means no limit; gunicorn.conf.py reads the
# worker timeout from the same variables.
WEB_MAX_RUN_SECONDS = 120.0
WEB_REQUEST_BUDGET_SECONDS = 240.0
WEB_WORKER_TIMEOUT_SECONDS = 300


def _env_seconds(name: str, default: float) -> float | None:
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    return value if value > 0 else None


def web_max_run_seconds() -> float | None:
    """The deobfuscation budget for one file in the web app (PLAGUARDSV2_MAX_RUN_SECONDS)."""
    return _env_seconds("PLAGUARDSV2_MAX_RUN_SECONDS", WEB_MAX_RUN_SECONDS)


def web_request_budget_seconds() -> float | None:
    """The time one upload request may spend starting files (PLAGUARDSV2_REQUEST_BUDGET_SECONDS)."""
    return _env_seconds("PLAGUARDSV2_REQUEST_BUDGET_SECONDS", WEB_REQUEST_BUDGET_SECONDS)


def worker_timeout_seconds() -> int:
    """How long gunicorn lets a worker stay silent (PLAGUARDSV2_WORKER_TIMEOUT); 0 turns the kill off."""
    value = _env_seconds("PLAGUARDSV2_WORKER_TIMEOUT", float(WEB_WORKER_TIMEOUT_SECONDS))
    return 0 if value is None else int(value)
