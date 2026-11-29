"""The hashes a provider can be asked about that no text holds: the analysed
file's own, and files decoded from it (finding T4).

A script that carries a program (the Base64 of an executable, a hex string, a
list of byte values) is a dropper, and the program's hash is what a provider
knows it by. A run is decoded here only to be hashed: nothing is written to
disk, loaded or run, and the bytes are never sent anywhere. Providers are
asked about the hash.

A run counts only when its bytes start with the header of a known file type
and the file is whole: a Windows executable's section table must lie inside
the bytes and every section's data end within them, an archive must have its
end record, and so on. A piece of a payload that a script splits over several
strings has the header and not the rest, and its hash would match no file.
Base64 wrapped over several lines of one width is read as the one run it is.
"""
from __future__ import annotations

import base64
import binascii
import bisect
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


def _int(raw: bytes, at: int, size: int) -> int:
    return int.from_bytes(raw[at:at + size], "little")


def _pe_whole(raw: bytes) -> bool:
    """The section table is inside the bytes and no section's data ends past them."""
    pe = _int(raw, 0x3C, 4)
    sections, optional = _int(raw, pe + 6, 2), _int(raw, pe + 20, 2)
    table = pe + 24 + optional
    if not 1 <= sections <= 96 or table + 40 * sections > len(raw):
        return False
    end = max((_int(raw, h + 20, 4) + _int(raw, h + 16, 4)
               for h in range(table, table + 40 * sections, 40) if _int(raw, h + 16, 4)), default=0)
    return 0 < end <= len(raw)


def _elf_whole(raw: bytes) -> bool:
    """The section header table (or, without one, the program header table) is inside the bytes."""
    if raw[4] not in (1, 2) or raw[5] != 1:             # 32 or 64 bit, little endian
        return False
    wide = raw[4] == 2
    shoff, shentsize, shnum = (_int(raw, 0x28, 8), _int(raw, 0x3A, 2), _int(raw, 0x3C, 2)) if wide else \
        (_int(raw, 0x20, 4), _int(raw, 0x2E, 2), _int(raw, 0x30, 2))
    if shoff:
        return shoff + shentsize * shnum <= len(raw)
    phoff, phentsize, phnum = (_int(raw, 0x20, 8), _int(raw, 0x36, 2), _int(raw, 0x38, 2)) if wide else \
        (_int(raw, 0x1C, 4), _int(raw, 0x2A, 2), _int(raw, 0x2C, 2))
    return 0 < phoff and phoff + phentsize * phnum <= len(raw)


def whole(raw: bytes, kind: str) -> bool:
    """Is `raw`, which starts like a file of `kind`, the whole file and not a piece of it?"""
    if kind == "pe":
        return _pe_whole(raw)
    if kind == "elf":
        return _elf_whole(raw)
    if kind == "zip":
        end = raw.rfind(b"PK\x05\x06", max(0, len(raw) - 65_557))
        return end >= 0 and end + 22 <= len(raw)
    if kind == "pdf":
        return b"%%EOF" in raw[-1024:]
    if kind == "rtf":
        return raw.rstrip().endswith(b"}")
    if kind == "ole":
        return len(raw) % 512 == 0
    return False


# Base64 wrapped over lines: each line holds one width of the alphabet, the last may be shorter.
_B64_LINE_RE = re.compile(r"[ \t]*([A-Za-z0-9+/]+={0,2})[ \t]*\r?")
_WRAPPED_PROBE_RE = re.compile(r"^[ \t]*[A-Za-z0-9+/]{32,}={0,2}[ \t]*\r?$", re.MULTILINE)
MIN_LINE = 32


def _wrapped_runs(text: str, minimum: int = 172) -> list[tuple[str, int, int]]:
    """(run, start, end) for every Base64 block wrapped over two or more lines of one width, joined into one
    run. One pass over the lines; a text with no line of the right shape is not split at all."""
    if _WRAPPED_PROBE_RE.search(text) is None:
        return []
    found: list[tuple[str, int, int]] = []
    block: list[str] = []
    width = first = offset = 0

    def close(end: int) -> None:
        nonlocal block, width
        if len(block) >= 2 and sum(len(piece) for piece in block) >= minimum:
            found.append(("".join(block), first, end))
        block, width = [], 0

    for line in text.split("\n"):
        end_of_line = offset + len(line)
        match = _B64_LINE_RE.fullmatch(line)
        token = match.group(1) if match else ""
        if not token:
            close(offset)
        elif not block:
            if len(token) >= MIN_LINE and "=" not in token:
                block, width, first = [token], len(token), offset
        elif len(token) == width and "=" not in token:
            block.append(token)
        elif len(token) <= width:                       # the last line: shorter, or padded
            block.append(token)
            close(end_of_line)
        else:
            close(offset)
            if len(token) >= MIN_LINE and "=" not in token:
                block, width, first = [token], len(token), offset
        offset = end_of_line + 1
    close(len(text))
    return found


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


# The readers the key finder shares with this scan (PlagKeyFinder).
wrapped_runs = _wrapped_runs
decode_b64 = _b64
decode_hex = _hex
decode_byte_list = _byte_list

_FORMS = (
    (_B64_RUN_RE, _b64, "Base64 text", 4 / 3),
    (_HEX_RUN_RE, _hex, "hex text", 2.0),
    (_BYTE_LIST_RE, _byte_list, "a list of byte values", None),
)


def _context(text: str, start: int, end: int) -> str:
    head = text[max(0, start - 30):start].replace("\n", " ")
    run = text[start:min(end, start + 48)]
    return f"{head}{run}" + ("..." if end - start > 48 else "")


def _runs(text: str):
    """(run, start, end, decoder, how, minimum bytes) for every candidate run of a text: Base64 wrapped over
    lines first, then the single-line forms, leaving out a single-line run inside a wrapped block (it is one
    line of a larger file)."""
    wrapped = _wrapped_runs(text)
    for run, start, end in wrapped:
        yield run, start, end, _b64, "Base64 text wrapped over lines", 4 / 3
    starts = [start for _run, start, _end in wrapped]        # in text order, disjoint: a binary search finds the block
    ends = [end for _run, _start, end in wrapped]
    for pattern, decode, how, ratio in _FORMS:
        if pattern is _BYTE_LIST_RE and text.count(",") < MIN_BYTES:
            continue
        for m in pattern.finditer(text):
            at = bisect.bisect_right(starts, m.start()) - 1
            if at >= 0 and m.start() < ends[at]:
                continue
            yield m.group(0), m.start(), m.end(), decode, how, ratio


def files_in(text: str, budget: int = MAX_DECODED_BYTES, limit: int = MAX_PAYLOADS) -> list[tuple]:
    """(start, end, raw, kind, how, run) for every whole file a text carries: decoded from a run of Base64, hex or
    byte values, and, when that is not a file as it stands, inflated once. Reads at most `budget` characters of runs."""
    found: list[tuple] = []
    for run, start, end, decode, how, ratio in _runs(text):
        # A list has one byte per comma-separated item; an encoded run, a fixed number per byte.
        short = run.count(",") + 1 < MIN_BYTES if ratio is None else len(run) / ratio < MIN_BYTES
        if short:
            continue
        budget -= len(run)
        if budget <= 0 or len(found) >= limit:
            break
        raw = decode(run)
        if not raw:
            continue
        kind, described = identify(raw), how
        if kind is None or not whole(raw, kind):
            inflated, _why = PlagEncode.bounded_decompress(raw, MAX_INFLATED, MAX_INFLATE_RATIO)
            if inflated is None:
                continue
            raw, kind, described = inflated, identify(inflated), f"{how}, then decompressed"
            if kind is None or not whole(raw, kind):
                continue
        found.append((start, end, raw, kind, described, run))
    return found


def scan(texts: list[tuple[str, str]]) -> list[Payload]:
    """Every whole file a text carries, as (layer path, text) pairs are read in order; each file once."""
    found: dict[str, Payload] = {}
    budget = MAX_DECODED_BYTES
    for layer, text in texts:
        if not text or budget <= 0:
            continue
        for start, end, raw, kind, described, run in files_in(text, budget, MAX_PAYLOADS - len(found)):
            budget -= len(run)
            digest = hashlib.sha256(raw).hexdigest()
            if digest not in found:
                found[digest] = Payload(digest, len(raw), kind, described, layer,
                                        _context(text, start, end), run[:96])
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
                out.append(Payload(art.sha256, len(art.content), kind, art.edge_detail or "a decoded stage",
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
