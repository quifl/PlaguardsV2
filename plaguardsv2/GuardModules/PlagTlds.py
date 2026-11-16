"""Top-level domains: which endings make a dotted name a possible host.

Three tiers, from the bundled IANA list (iana_tlds.txt, its version in VERSION):

* COMMON: the short list the scanner has always used. A name with one of
  these endings is a domain unless the text around it says otherwise.
* KNOWN: every other delegated TLD. Many are ordinary words (`.open`,
  `.select`, `.zone`), so a name with one of them needs evidence: it is the
  host of a URL or an email address, a quoted value on its own, or sits on a
  line with a network command.
* FILE_LIKE: delegated TLDs that are also file extensions (`.zip`, `.py`,
  `.sh`). `payload.zip` next to a download command is a file name, so these
  count only as the host of a URL or an email address, or as the name handed
  to a lookup command.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

DATA_FILE = Path(__file__).with_name("iana_tlds.txt")

COMMON = frozenset({
    "com", "net", "org", "info", "biz", "io", "co", "us", "uk", "de", "fr",
    "ru", "cn", "jp", "kr", "in", "br", "au", "ca", "nl", "se", "no", "fi",
    "dk", "pl", "es", "it", "ch", "at", "be", "cz", "gr", "pt", "ro", "hu",
    "tr", "ua", "za", "mx", "ar", "cl", "id", "my", "sg", "ph", "vn", "th",
    "nz", "ie", "il", "sa", "ae", "eg", "ng", "ke", "pk", "bd", "xyz", "top",
    "club", "online", "site", "shop", "app", "dev", "cloud", "icu", "vip",
    "pw", "tk", "ml", "ga", "cf", "gq", "cc", "tv", "me", "link", "live",
    "world", "win", "name", "mobi", "asia", "gov", "edu",
    "mil", "int", "store", "tech", "space", "website", "fun", "host",
    "press", "email", "download", "stream", "party", "science", "work",
    "monster", "rest", "sbs", "lol",
    # RFC 2606 / 6761 reserved names never resolve and fill safe samples, so
    # they are surfaced rather than dropped.
    "invalid", "example", "test", "localhost", "local", "internal",
})

FILE_LIKE = frozenset({
    "zip", "mov", "py", "sh", "rs", "md", "so", "ps", "pm", "pub", "cab", "cat", "inc", "java", "map", "data",
    "bar", "gs", "mk", "mm", "tf",
})

COMMON_TIER, KNOWN_TIER, FILE_TIER = "common", "known", "file"


@lru_cache(maxsize=1)
def _load() -> tuple[frozenset, str]:
    try:
        lines = DATA_FILE.read_text(encoding="ascii").splitlines()
    except OSError:
        return frozenset(), ""
    version = ""
    names = set()
    for line in lines:
        line = line.strip()
        if line.startswith("#"):
            version = version or line.lstrip("# ").split(",")[0].replace("Version ", "")
        elif line:
            names.add(line.lower())
    return frozenset(names), version


def iana() -> frozenset:
    return _load()[0]


def version() -> str:
    """The version line of the bundled list (IANA prints the date in it), "" if the file is missing."""
    return _load()[1]


def tier(tld: str) -> str | None:
    """COMMON_TIER, KNOWN_TIER or FILE_TIER for a top-level domain, None when it is not one."""
    tld = tld.lower()
    if tld in COMMON:
        return COMMON_TIER
    if tld not in iana():
        return None
    return FILE_TIER if tld in FILE_LIKE else KNOWN_TIER
