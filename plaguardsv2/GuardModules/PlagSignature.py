"""Authenticode signature blocks: found, left out of indicator scans, and described.

A signed script ends with a comment block of Base64 lines holding a PKCS#7 signature:

    # SIG # Begin signature block          (PowerShell)
    // SIG // Begin signature block        (JScript)
    '' SIG '' Begin signature block        (VBScript)
    <signature> ... ** SIG ** ... </signature>   (Windows Script File)

Every line of it looks like an encoded payload and none is one, so the block is blanked before the
scans that look for blobs and indicators, and read once for what it says about the file: who signed
it, who issued the certificate, its serial number and any time stamp. Nothing here checks the
signature or the certificate chain, and nothing here is a verdict about trust.
"""
from __future__ import annotations

import base64
import re
from functools import lru_cache

# A line of the block: the language's comment lead, SIG, the same lead again, then the text.
_BEGIN_RE = re.compile(r"(?m)^[ \t]*(?P<c>#|//|'')[ \t]*SIG[ \t]*(?P=c)[ \t]*Begin signature block[ \t]*\r?$")
# PowerShell's data lines carry only the comment lead (`# MIIC...`); the other languages repeat `SIG` on every line.
_LINE_RE_TEMPLATE = {
    "#": r"[ \t]*#[ \t]*(?:SIG[ \t]*#[ \t]*)?(?P<data>.*)",
    "//": r"[ \t]*//[ \t]*SIG[ \t]*//[ \t]*(?P<data>.*)",
    "''": r"[ \t]*''[ \t]*SIG[ \t]*''[ \t]*(?P<data>.*)",
}
_BASE64_RE = re.compile(r"[A-Za-z0-9+/=]*")
_WSF_RE = re.compile(r"(?is)<signature>(?P<body>.*?)</signature>")
_WSF_LINE_RE = re.compile(r"\*\*[ \t]*SIG[ \t]*\*\*[ \t]*(?P<data>[A-Za-z0-9+/=]*)")
VALUE = "Code signature block (not verified)"


@lru_cache(maxsize=8)
def find_blocks(text: str) -> tuple:
    """((start, end, base64 text), ...) of the signature blocks in `text`."""
    if "SIG" not in text:
        return ()
    blocks = []
    for m in _BEGIN_RE.finditer(text):
        line = re.compile(_LINE_RE_TEMPLATE[m.group("c")])
        end, data = m.end(), []
        while end < len(text):                      # `end` stands at the line break that closes the last line read
            start = end + 1
            stop = text.find("\n", start)
            stop = len(text) if stop == -1 else stop
            lm = line.fullmatch(text[start:stop].rstrip("\r"))
            if lm is None:
                break
            body = lm.group("data").strip()
            if body.lower().startswith("end signature block"):
                end = stop
                break
            if not _BASE64_RE.fullmatch(body):
                break                               # an ordinary comment after the marker: the block is over
            end = stop
            data.append(body)
        blocks.append((m.start(), end, "".join(data)))
    for m in _WSF_RE.finditer(text):
        data = "".join(lm.group("data") for lm in _WSF_LINE_RE.finditer(m.group("body")))
        blocks.append((m.start(), m.end(), data))
    return tuple(blocks)


def blank(text: str) -> str:
    """`text` with each signature block overwritten by spaces, line breaks kept, so offsets stay the same."""
    blocks = find_blocks(text)
    if not blocks:
        return text
    pieces, last = [], 0
    for start, end, _data in sorted(blocks):
        if start < last:
            continue
        pieces.append(text[last:start])
        pieces.append(re.sub(r"[^\r\n]", " ", text[start:end]))
        last = end
    pieces.append(text[last:])
    return "".join(pieces)


# ---- reading the PKCS#7 ------------------------------------------------------------------------------

_SIGNING_TIME_OID = bytes.fromhex("2a864886f70d010905")
_TST_INFO_OID = bytes.fromhex("2a864886f70d0109100104")


def _der_length(data: bytes, pos: int):
    first = data[pos]
    if first < 0x80:
        return first, pos + 1
    count = first & 0x7F
    if count == 0 or count > 4:
        raise ValueError("unsupported length")
    return int.from_bytes(data[pos + 1:pos + 1 + count], "big"), pos + 1 + count


def _tlv(data: bytes, pos: int):
    tag = data[pos]
    length, body = _der_length(data, pos + 1)
    if body + length > len(data):
        raise ValueError("truncated")
    return tag, body, body + length


def _time_after(data: bytes, oid: bytes) -> str | None:
    """The first UTCTime or GeneralizedTime that follows `oid` in `data`, as an ISO 8601 UTC string."""
    at = data.find(oid)
    if at < 0:
        return None
    window = data[at + len(oid):at + len(oid) + 600]
    for tag in (0x17, 0x18):
        i = window.find(bytes([tag]))
        while i != -1:
            try:
                _t, start, stop = _tlv(window, i)
                raw = window[start:stop].decode("ascii")
            except (ValueError, IndexError, UnicodeDecodeError):
                raw = ""
            m = re.fullmatch(r"(\d{2}|\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z", raw)
            if m:
                year = m.group(1)
                year = ("19" if int(year) >= 50 else "20") + year if len(year) == 2 else year
                return f"{year}-{m.group(2)}-{m.group(3)}T{m.group(4)}:{m.group(5)}:{m.group(6)}Z"
            i = window.find(bytes([tag]), i + 1)
    return None


def read_signature(b64: str) -> dict | None:
    """Subject, issuer, serial, validity and time stamp from the certificates in the signature, or None when it is
    not a PKCS#7 this module can read. The certificates are listed, never validated."""
    try:
        der = base64.b64decode(b64 + "=" * (-len(b64) % 4), validate=False)
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import pkcs7
        certs = pkcs7.load_der_pkcs7_certificates(der)
    except Exception:
        return None
    if not certs:
        return None
    subjects = {c.subject.rfc4514_string() for c in certs}
    leaves = [c for c in certs if not any(o.issuer.rfc4514_string() == c.subject.rfc4514_string() and o is not c for o in certs)]

    def signs_code(cert) -> bool:
        try:
            eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            return x509.ExtendedKeyUsageOID.CODE_SIGNING in eku
        except Exception:
            return False

    chosen = next((c for c in leaves if signs_code(c)), leaves[0] if leaves else certs[0])
    info = {
        "subject": chosen.subject.rfc4514_string(),
        "issuer": chosen.issuer.rfc4514_string(),
        "serial": format(chosen.serial_number, "X"),
        "not_before": chosen.not_valid_before_utc.strftime("%Y-%m-%d"),
        "not_after": chosen.not_valid_after_utc.strftime("%Y-%m-%d"),
        "certificates": len(subjects),
        "timestamp": _time_after(der, _TST_INFO_OID) or _time_after(der, _SIGNING_TIME_OID),
    }
    return info


def describe(text: str) -> list[str]:
    """One sentence per signature block of `text`: what it claims, and that nothing was verified."""
    out = []
    for _start, _end, data in find_blocks(text):
        info = read_signature(data) if data else None
        if info is None:
            out.append("The file ends with a signature block that could not be read as a PKCS#7 signature. "
                       "It was left out of the indicator scans. Nothing was verified.")
            continue
        when = f", time stamp {info['timestamp']}" if info["timestamp"] else ""
        out.append(f"Signed by {info['subject']}; certificate issued by {info['issuer']}, serial {info['serial']}, "
                   f"valid {info['not_before']} to {info['not_after']}{when}. These are the values the file states: "
                   f"the signature and the certificate chain were not verified, and this is not a statement about trust.")
    return out
