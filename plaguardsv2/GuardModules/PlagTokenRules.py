"""Shapes that are usually something else: `HTTP/1.1` has the shape of a
product token, a 16-digit number the shape of a truncated hash, any 32 hex
characters the shape of an MD5. These rules read the token and the line
around it and say what it may be reported as.
"""
from __future__ import annotations

import re

from .PlagHostRules import HIGH, LOW, MEDIUM

# `NAME/1.1` where NAME is a protocol or a format, not a product.
_PROTOCOLS = frozenset({
    "http", "https", "tls", "ssl", "dtls", "ftp", "ftps", "sftp", "smtp", "esmtp", "imap", "pop", "pop3", "ssh",
    "rtsp", "rtp", "sip", "icap", "spdy", "quic", "smb", "cifs", "nfs", "rpc", "soap", "xml", "json", "html", "xhtml",
    "svg", "pdf", "mime", "utf", "iso", "rfc", "ntlm", "kerberos", "tcp", "udp", "icmp", "dns", "ldap", "ldaps",
    "snmp", "ipp", "upnp", "ws", "wss", "webdav", "odata", "oauth", "saml", "jwt", "pkcs", "x509", "ascii", "unicode",
})
_HASH_WORD_RE = re.compile(
    r"hash(?!table)|md5|sha-?(?:1|224|256|384|512|2)|digest|checksum|thumbprint|fingerprint|ssdeep", re.IGNORECASE)
_KEY_WORD_RE = re.compile(r"key|\biv\b|salt|token|secret|passw|nonce|guid|uuid|clsid|seed", re.IGNORECASE)
_REACH = 120
_COMMENT_STARTS = ("#", "//", "'", "rem ", "::", "<#", "*")


def product_token(value: str) -> bool:
    """False for `HTTP/1.1`, `TLS/1.2`: a protocol version, never a User-Agent."""
    return value.split("/", 1)[0].lower() not in _PROTOCOLS


def _line(text: str, start: int, end: int) -> tuple[int, int]:
    lo = text.rfind("\n", max(0, start - _REACH), start) + 1 or max(0, start - _REACH)
    hi = text.find("\n", end, end + _REACH)
    return lo, (hi if hi >= 0 else min(len(text), end + _REACH))


def _with_comment_above(text: str, lo: int) -> int:
    """Where the comment lines right above the line that starts at `lo` begin (three lines at most): a
    comment says what the value under it is."""
    for _ in range(3):
        if lo < 2:
            break
        previous = text.rfind("\n", max(0, lo - 1 - _REACH), lo - 1) + 1
        if not text[previous:lo].lstrip().lower().startswith(_COMMENT_STARTS):
            break
        lo = previous
    return lo


def _says_hash(text: str, start: int, end: int) -> bool:
    lo, hi = _line(text, start, end)
    return _HASH_WORD_RE.search(text, _with_comment_above(text, lo), hi) is not None


def _mixed(value: str) -> bool:
    return any(c.isdigit() for c in value) and any(c.isalpha() for c in value)


def partial_hash(text: str, start: int, end: int) -> bool:
    """A hex run shorter than a digest is reported only when it has letters and digits and the line talks
    about hashes. A 16-digit number, a public key token and a piece of a GUID are not hash prefixes."""
    return _mixed(text[start:end]) and _says_hash(text, start, end)


def full_hash(text: str, start: int, end: int) -> str:
    """How sure it is that a hex run of digest length is a file hash: the line says so ("high"), nothing says
    either way ("medium"), or it is all digits, all letters, or sits next to a key, a token or a GUID ("low")."""
    if _says_hash(text, start, end):
        return HIGH
    lo, hi = _line(text, start, end)
    if not _mixed(text[start:end]) or _KEY_WORD_RE.search(text, lo, hi):
        return LOW
    return MEDIUM
