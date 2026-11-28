"""The hashes a provider can be asked about that no text holds: the analysed
file's own, and files decoded from it (finding T4).

A script that carries a program (the Base64 of an executable, a hex string, a
list of byte values) is a dropper, and the program's hash is what a provider
knows it by. A run is decoded here only to be hashed: nothing is written to
disk, loaded or run, and the bytes are never sent anywhere. Providers are
asked about the hash.

A run counts only when its bytes start with the header of a known file type.
For a Windows executable the header must also point at a "PE" signature, so
two letters at the start of random bytes do not make a payload.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
from dataclasses import dataclass

from . import PlagEncode
from .PlagGrep import Finding, _severity_rank

# Fewer bytes than this cannot be a file worth hashing.
MIN_BYTES = 128
# How much one analysis may decode looking for payloads, and how many it reports.
MAX_DECODED_BYTES = 64 * 1024 * 1024
MAX_PAYLOADS = 32
MAX_INFLATED = 16 * 1024 * 1024
MAX_INFLATE_RATIO = 100

# Each pattern starts only where a run starts (the lookbehind), so a run too short to count is read once,
# not once from every character in it.
_B64_RUN_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{172,}={0,2}")          # 172 characters: 129 bytes
_HEX_RUN_RE = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{256,}")                     # 128 bytes
_BYTE = r"(?:0[xX][0-9A-Fa-f]{1,2}|\d{1,3})"
_BYTE_LIST_RE = re.compile(rf"(?<![\w,.]){_BYTE}(?:\s*,\s*{_BYTE})+")

KINDS = {
    "pe": "Windows executable (PE)",
    "elf": "Linux executable (ELF)",
    "zip": "ZIP archive",
    "pdf": "PDF document",
    "rtf": "RTF document",
    "ole": "OLE compound file (an Office 97-2003 document or an installer)",
}
_SIGNATURES = (
    (b"\x7fELF", "elf"), (b"PK\x03\x04", "zip"), (b"%PDF-", "pdf"), (b"{\\rtf", "rtf"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),
)
SAMPLE_NOTE = ("SHA-256 of the analysed file as received ({size:,} bytes, {encoding}). Providers are asked "
               "about the hash only; the file is never sent.")
PAYLOAD_NOTE = ("SHA-256 of a {kind} of {size:,} bytes decoded from {how} in the script. It is not opened, "
                "written or run; providers are asked about the hash only.")


@dataclass
class Payload:
    sha256: str
    size: int
    kind: str
    how: str
    layer: str
    context: str
    head: str              # the first characters of the encoded run, to tie it to a residual-blob finding


def identify(raw: bytes) -> str | None:
    """The kind of file `raw` is, from its header; None when it is not one of KINDS."""
    if len(raw) < MIN_BYTES:
        return None
    if raw[:2] == b"MZ":
        offset = int.from_bytes(raw[0x3C:0x40], "little")
        return "pe" if 0x40 <= offset <= len(raw) - 4 and raw[offset:offset + 4] == b"PE\x00\x00" else None
    for magic, kind in _SIGNATURES:
        if raw.startswith(magic):
            return kind
    return None


def _b64(run: str) -> bytes | None:
    core = run.rstrip("=")
    if len(core) % 4 == 1:
        return None
    try:
        return base64.b64decode(core + "=" * (-len(core) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None


def _hex(run: str) -> bytes | None:
    try:
        return bytes.fromhex(run[: len(run) // 2 * 2])
    except ValueError:
        return None


def _byte_list(run: str) -> bytes | None:
    values = []
    for item in run.split(","):
        item = item.strip()
        value = int(item, 16) if item[:2].lower() == "0x" else int(item)
        if value > 255:
            return None
        values.append(value)
    return bytes(values)


_FORMS = (
    (_B64_RUN_RE, _b64, "Base64 text", 4 / 3),
    (_HEX_RUN_RE, _hex, "hex text", 2.0),
    (_BYTE_LIST_RE, _byte_list, "a list of byte values", None),
)


def _context(text: str, start: int, end: int) -> str:
    head = text[max(0, start - 30):start].replace("\n", " ")
    run = text[start:min(end, start + 48)]
    return f"{head}{run}" + ("..." if end - start > 48 else "")


def scan(texts: list[tuple[str, str]]) -> list[Payload]:
    """Every file a text carries, as (layer path, text) pairs are read in order; each file once."""
    found: dict[str, Payload] = {}
    budget = MAX_DECODED_BYTES
    for layer, text in texts:
        if not text or budget <= 0:
            continue
        for pattern, decode, how, ratio in _FORMS:
            if pattern is _BYTE_LIST_RE and text.count(",") < MIN_BYTES:
                continue
            for m in pattern.finditer(text):
                run = m.group(0)
                # A list has one byte per comma-separated item; an encoded run, a fixed number per byte.
                short = run.count(",") + 1 < MIN_BYTES if ratio is None else len(run) / ratio < MIN_BYTES
                if short:
                    continue
                budget -= len(run)
                if budget <= 0 or len(found) >= MAX_PAYLOADS:
                    break
                raw = decode(run)
                if not raw:
                    continue
                kind, described = identify(raw), how
                if kind is None:
                    inflated, _why = PlagEncode.bounded_decompress(raw, MAX_INFLATED, MAX_INFLATE_RATIO)
                    if inflated is None:
                        continue
                    raw, kind, described = inflated, identify(inflated), f"{how}, then decompressed"
                    if kind is None:
                        continue
                digest = hashlib.sha256(raw).hexdigest()
                if digest not in found:
                    found[digest] = Payload(digest, len(raw), kind, described, layer,
                                            _context(text, m.start(), m.end()), run[:96])
    return list(found.values())


def sample_finding(evidence: dict | None) -> list[Finding]:
    """The analysed file's own hash as a finding, so it is looked up like any other file hash. Only a real
    file has one: the hash of a paste matches no file a provider has seen."""
    if not evidence or evidence.get("basis") != "file-bytes" or not evidence.get("sha256"):
        return []
    return [Finding("sample_hash", evidence["sha256"], "", severity="info", confidence="high",
                    role="analysed sample",
                    description=SAMPLE_NOTE.format(size=evidence.get("size_bytes") or 0,
                                                   encoding=evidence.get("encoding") or "unknown encoding"))]


def payload_findings(payloads: list[Payload]) -> list[Finding]:
    return [Finding("payload_hash", p.sha256, p.context, severity="medium", mitre=["T1027.009"],
                    confidence="high", role="embedded payload", layer=p.layer,
                    description=PAYLOAD_NOTE.format(kind=KINDS[p.kind], size=p.size, how=p.how))
            for p in payloads]


def texts_of(deob, layered, variables: dict | None = None) -> list[tuple[str, str]]:
    """What to read for payloads: each layer's text as the run left it (the root's text for the legacy
    pipeline), then the traced variable values."""
    texts: list[tuple[str, str]] = []
    if layered is not None:
        for art in layered.artifacts:
            if isinstance(art.content, bytes):
                continue
            texts.append((layered.layer_path(art.id), art.final if isinstance(art.final, str) else ""))
    else:
        texts.append(("", deob.deobfuscated or ""))
    if variables:
        texts.append(("", "\n".join(str(v) for v in variables.values())))
    return texts


def binary_stages(layered) -> list[Payload]:
    """Stages the layered run kept as bytes (C7 makes these): hashed as they are."""
    out = []
    for art in (layered.artifacts if layered is not None else ()):
        if isinstance(art.content, bytes):
            kind = identify(art.content)
            if kind:
                out.append(Payload(art.sha256, len(art.content), kind, "a decoded stage",
                                   layered.layer_path(art.id), f"layer {layered.layer_path(art.id)}", ""))
    return out


def combine(findings: list, evidence: dict | None, deob, layered, variables: dict | None = None) -> list:
    """`findings` with the sample's hash and every payload's added, in the scanner's order. A residual
    Base64 finding whose run is a payload says so."""
    unique: dict[str, Payload] = {}
    for payload in binary_stages(layered) + scan(texts_of(deob, layered, variables)):
        unique.setdefault(payload.sha256, payload)
    payloads = list(unique.values())
    extra = sample_finding(evidence) + payload_findings(payloads)
    if not extra:
        return findings
    for f in findings:
        if f.type != "base64_blob":
            continue
        head = f.value.removesuffix("...")
        match = next((p for p in payloads if p.head and p.head.startswith(head[:96])), None)
        if match:
            f.description += (f" It decodes to a {KINDS[match.kind]} of {match.size:,} bytes; its SHA-256 is "
                              f"listed as a payload hash.")
    return sorted(findings + extra, key=lambda f: (_severity_rank(f.severity), f.type, f.value.lower()),
                  reverse=True)
