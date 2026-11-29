"""The keys and the encrypted data a script holds in its own text (C4).

A script that decrypts a stage carries what it decrypts with: the key as a string, as Base64 or hex, as a list of byte
values or a range (`1..16`), or as the digest of a password; and the data as a long run of Base64 or hex or a list of
bytes. This reads those out of a layer's text, bounded, and says where each came from. It reads no further than the
text: a key the script fetches or computes from something it does not hold is not here, and is not guessed.

Nothing is decoded more than a head of it until a key has opened that head (PlagDecrypt).
"""
from __future__ import annotations

import base64
import binascii
import bisect
import math
import re
from collections.abc import Callable
from dataclasses import dataclass

from . import PlagCryptoKit, PlagPayloads

MAX_LITERALS = 80              # string literals turned into keys
MAX_DISTINCT_LITERALS = 50_000  # string literals looked at to choose them from
MAX_KEYS = 240
MAX_NUMERIC_KEYS = 40           # of them, the lists of numbers, the ranges and the numbers beside an XOR
MAX_BLOBS = 8
MIN_BLOB_BYTES = 32            # two blocks of AES: one for the IV that may lead the data, one to decrypt
HEAD_BYTES = 192               # how much of a blob is decoded before a key has opened it
MAX_BLOB_BYTES = 8 * 1024 * 1024
MAX_SCAN_CHARS = 8_000_000
MIN_KEY = 3
MAX_KEY = 64

# Every quoted string is read whole, short ones too, so that the gap between two literals is never taken for one.
_LITERAL_RE = re.compile(r"'((?:[^'\r\n]|'')*)'|\"((?:[^\"\r\n\\]|\\.)*)\"")
_B64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{44,}={0,2}")
_HEX_BLOB_RE = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{64,}")
_LIST_RE = re.compile(r"(?<![\w.])(?:0[xX][0-9A-Fa-f]{1,2}|\d{1,3})(?:\s*,\s*(?:0[xX][0-9A-Fa-f]{1,2}|\d{1,3})){2,}(?![\w.])")
_RANGE_RE = re.compile(r"(?<![\w.])(\d{1,3})\s*\.\.\s*(\d{1,3})(?![\w.])")
_XOR_CONSTANT_RE = re.compile(r"(?:-bxor|\bxor|\^)\s*(0[xX][0-9A-Fa-f]{1,2}|\d{1,3})\b", re.IGNORECASE)
_BASE64_RE = re.compile(r"[A-Za-z0-9+/]{4,88}={0,2}")
_HEX_RE = re.compile(r"(?:[0-9A-Fa-f]{2}){3,64}")
_ALL_HEX_RE = re.compile(r"(?:[0-9A-Fa-f]{2}){22,}")
# What a script calls a key: the name of the variable or property just before the string.
_NAME_RE = re.compile(r"(?:\bk\b|key|secret|pass|pwd|crypt|cipher|aes|\bdes\b|rc4|xor|\biv\b|salt|token|seed)", re.IGNORECASE)


@dataclass(frozen=True)
class Key:
    data: bytes
    form: str                  # where it came from: "a string literal", "the SHA-256 of a string literal", ...


@dataclass(frozen=True)
class Blob:
    start: int
    end: int
    form: str                  # "Base64 text", "hex text", "a list of byte values"
    size: int                  # bytes it decodes to
    head: bytes                # the first HEAD_BYTES of them
    full: Callable[[], bytes | None]


def _number(token: str) -> int:
    return int(token, 16) if token[:2].lower() == "0x" else int(token)


def _entropy(value: str) -> float:
    counts = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    return -sum(n / len(value) * math.log2(n / len(value)) for n in counts.values())


def _literal_values(text: str) -> list[str]:
    """The distinct quoted strings of a text that could be a key, the likelier ones first, at most MAX_LITERALS: a
    name next to it that says key, IV, password or the like; a size a cipher takes; no spaces; a random look."""
    window = text[:MAX_SCAN_CHARS]
    seen: dict[str, bool] = {}
    for match in _LITERAL_RE.finditer(window):
        value = match.group(1) if match.group(1) is not None else match.group(2)
        if (len(value) < MIN_KEY or len(value) > 200 or "://" in value or value.startswith(("\\\\", "http", "HK"))
                or "$" in value or "`" in value or "''" in value):
            continue
        named = _NAME_RE.search(window, max(0, match.start() - 32), match.start()) is not None
        seen[value] = seen.get(value, False) or named
        if len(seen) >= MAX_DISTINCT_LITERALS:
            break

    def rank(value: str) -> tuple:
        size = len(value.encode("utf-8"))
        return (not seen[value], size not in (8, 16, 24, 32), " " in value, len(value) < 6, -_entropy(value))

    return sorted(seen, key=rank)[:MAX_LITERALS]


def keys(text: str) -> list[Key]:
    """Every key candidate a text holds, each once, at most MAX_KEYS. Lists of numbers, ranges and the numbers beside an XOR come
    first: there are few of them, they are keys more often than a string is, and a script with a hundred strings must not lose them."""
    found: dict[bytes, Key] = {}

    def add(data: bytes, form: str, limit: int = MAX_KEYS) -> None:
        if MIN_KEY <= len(data) <= MAX_KEY and data not in found and len(found) < limit:
            found[data] = Key(data, form)

    window = text[:MAX_SCAN_CHARS]
    for match in _XOR_CONSTANT_RE.finditer(window):
        value = _number(match.group(1))
        if 0 < value < 256 and bytes([value]) not in found and len(found) < MAX_NUMERIC_KEYS:
            found[bytes([value])] = Key(bytes([value]), "a number the script XORs with")
    for match in _LIST_RE.finditer(window):
        if match.end() - match.start() > 6 * MAX_KEY:
            continue                                  # too long to be a key: it is data
        values = [_number(token) for token in re.split(r"\s*,\s*", match.group(0))]
        if all(v < 256 for v in values):
            add(bytes(values), "a list of byte values", MAX_NUMERIC_KEYS)
    for match in _RANGE_RE.finditer(window):
        low, high = int(match.group(1)), int(match.group(2))
        if low < high < 256 and high - low + 1 >= MIN_KEY:
            add(bytes(range(low, high + 1)), "a range of numbers", MAX_NUMERIC_KEYS)
    for value in _literal_values(text):
        raw = value.encode("utf-8")
        add(raw, "a string literal")
        if _BASE64_RE.fullmatch(value) and len(value) % 4 == 0:
            try:
                add(base64.b64decode(value, validate=True), "Base64 text")
            except (binascii.Error, ValueError):
                pass
        if _HEX_RE.fullmatch(value):
            add(bytes.fromhex(value), "hex text")
        for name, digest in PlagCryptoKit.derived(raw).items():
            add(digest, f"the {name} of a string literal")
        if 4 <= len(value) <= 16 and value.isascii():
            add(value.encode("utf-16-le"), "a string literal read as UTF-16")
    return list(found.values())


def usable(candidates: list[Key], algorithm: str) -> list[Key]:
    """The keys whose size the block cipher takes."""
    return [key for key in candidates if len(key.data) in PlagCryptoKit.KEY_SIZES[algorithm]]


def _decoder(run: str, how) -> Callable[[], bytes | None]:
    """The run decoded in full, the first time it is asked for and no more."""
    memo: list = []

    def full() -> bytes | None:
        if not memo:
            memo.append(how(run))
        return memo[0]

    return full


def blobs(text: str) -> list[Blob]:
    """The long runs of Base64, hex or byte values a text holds that are not already plain text, the longest first."""
    found: list[Blob] = []
    window = text[:MAX_SCAN_CHARS]
    wrapped = PlagPayloads.wrapped_runs(window, 44)
    for run, start, end in wrapped:
        found.extend(_blob(run, start, end, "Base64 text wrapped over lines", "b64"))
    starts = [start for _run, start, _end in wrapped]
    ends = [end for _run, _start, end in wrapped]
    for pattern, kind, form in ((_B64_BLOB_RE, "b64", "Base64 text"), (_HEX_BLOB_RE, "hex", "hex text")):
        for match in pattern.finditer(window):
            at = bisect.bisect_right(starts, match.start()) - 1
            if at >= 0 and match.start() < ends[at]:
                continue
            if kind == "b64" and _ALL_HEX_RE.fullmatch(match.group(0)):
                continue                  # nothing but hex digits is hex: as Base64 it would be a second reading of the same run
            found.extend(_blob(match.group(0), match.start(), match.end(), form, kind))
    if window.count(",") >= MIN_BLOB_BYTES:
        for match in _LIST_RE.finditer(window):
            found.extend(_blob(match.group(0), match.start(), match.end(), "a list of byte values", "list"))
    found.sort(key=lambda blob: -blob.size)
    return found[:MAX_BLOBS]


def _blob(run: str, start: int, end: int, form: str, kind: str) -> list[Blob]:
    if kind == "b64":
        core = run.rstrip("=")
        if len(core) % 4 == 1:
            return []
        size = len(core) * 3 // 4
        decode, cut = PlagPayloads.decode_b64, HEAD_BYTES // 3 * 4
    elif kind == "hex":
        size = len(run) // 2
        decode, cut = PlagPayloads.decode_hex, HEAD_BYTES * 2
    else:
        size = run.count(",") + 1
        decode, cut = PlagPayloads.decode_byte_list, None
    if not MIN_BLOB_BYTES <= size <= MAX_BLOB_BYTES:
        return []
    if kind == "list":
        head = decode(",".join(run.split(",")[:HEAD_BYTES]))
    else:
        head = decode(run[:cut] if kind == "hex" else run[:cut].rstrip("="))
    if not head or len(head) < MIN_BLOB_BYTES:
        return []
    return [Blob(start, end, form, size, head, _decoder(run, decode))]
