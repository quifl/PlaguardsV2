"""Does what a key opened read as what a script carries? (C4)

A wrong key gives bytes that look like noise, and a key that is right gives text a script would hold or a whole file.
Trying a few hundred keys makes a lucky wrong key worth worrying about, so the test is strict and two-staged: a cheap
look at the first bytes decides whether a key is worth finishing, and the finished plaintext must read as text (UTF-8,
or UTF-16 as PowerShell writes it, nearly all of it printable) or be a whole file of a known kind, and be long enough
that chance cannot make it. A plaintext that is compressed is inflated once and judged again.

Nothing here knows a key or a cipher; it only looks at bytes.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from . import PlagEncode, PlagGates, PlagPayloads

MIN_BLOCK_PLAIN = 24        # bytes: a block cipher whose padding is right and whose text is this long was not chance
MIN_STREAM_PLAIN = 32       # a stream cipher has no padding to confirm it, so it must show more
MIN_RATIO = 0.95
HEAD_RATIO = 0.9
HEAD = 32
MAX_INFLATED = 16 * 1024 * 1024
MAX_INFLATE_RATIO = 100

_PRINTABLE = frozenset([9, 10, 13, *range(0x20, 0x7F)])
# A script holds no control characters but the tab and the line ends: one in the middle of a plaintext is a block
# that a wrong IV or key spoiled, however long the rest is.
_CONTROL_RE = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_MAGICS = (b"MZ", b"PK\x03\x04", b"\x1f\x8b", b"%PDF-", b"{\\rtf", b"\x7fELF", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")


@dataclass(frozen=True)
class Plain:
    content: str | bytes
    kind: str                # "text" or the kind of file
    encoding: str            # "utf-8", "utf-16" or ""
    then: str = ""           # "decompressed" when the plaintext was inflated


def _is_zlib(head: bytes) -> bool:
    return len(head) >= 2 and head[0] & 0x0F == 8 and (head[0] * 256 + head[1]) % 31 == 0


def head_plausible(head: bytes) -> bool:
    """Do the first bytes of a plaintext look like the start of text or of a file? Cheap, and too loose to trust alone."""
    head = head[:HEAD]
    if len(head) < 8:
        return False
    if head.startswith(_MAGICS) or head[:3] == b"\xef\xbb\xbf" or head[:2] in (b"\xff\xfe", b"\xfe\xff") or _is_zlib(head):
        return True
    if sum(byte in _PRINTABLE for byte in head) >= HEAD_RATIO * len(head):
        return True
    even, odd = head[0::2], head[1::2]
    return (sum(byte == 0 for byte in odd) >= 0.8 * len(odd)
            and sum(byte in _PRINTABLE for byte in even) >= 0.8 * len(even))


def starts_a_file(block: bytes) -> bool:
    """Does a block begin with the header of a file a script carries, or with a compressed stream's?"""
    return block.startswith(_MAGICS) or _is_zlib(block)


def first_block_plausible(block: bytes) -> bool:
    """The block an IV decides, which nothing else confirms: all of it must be text (printable ASCII, or UTF-16 of it)
    or the start of a file. A wrong IV spoils exactly this block, and eight bytes are few enough for chance."""
    if block.startswith(_MAGICS) or block[:3] == b"\xef\xbb\xbf" or block[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return True
    if all(byte in _PRINTABLE for byte in block):
        return True
    return all(byte == 0 for byte in block[1::2]) and all(byte in _PRINTABLE for byte in block[0::2])


def _text(data: bytes) -> tuple[str, str] | None:
    if data[:3] == b"\xef\xbb\xbf":
        data = data[3:]
    elif data[:2] == b"\xff\xfe":
        try:
            return data[2:].decode("utf-16-le"), "utf-16"
        except UnicodeDecodeError:
            return None
    odd = data[1::2]
    if len(data) % 2 == 0 and len(data) >= 8 and sum(byte == 0 for byte in odd) >= 0.6 * len(odd):
        try:
            return data.decode("utf-16-le"), "utf-16"
        except UnicodeDecodeError:
            return None
    try:
        return data.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return None


def judge(plain: bytes, minimum: int = MIN_BLOCK_PLAIN, _inflated: bool = False) -> Plain | None:
    """What `plain` is: text, a whole file, or compressed bytes that inflate to one of those; None when it is noise."""
    if len(plain) < minimum:
        return None
    kind = PlagPayloads.identify(plain)
    if kind is not None and PlagPayloads.whole(plain, kind):
        return Plain(plain, kind, "", "decompressed" if _inflated else "")
    decoded = _text(plain)
    if decoded is not None:
        text, encoding = decoded
        if text.strip() and not _CONTROL_RE.search(text) and PlagGates.printable_ratio(text) >= MIN_RATIO:
            return Plain(text, "text", encoding, "decompressed" if _inflated else "")
        return None
    if not _inflated and (plain[:2] == b"\x1f\x8b" or _is_zlib(plain)):
        inflated, _why = PlagEncode.bounded_decompress(plain, MAX_INFLATED, MAX_INFLATE_RATIO)
        if inflated:
            return judge(inflated, minimum, _inflated=True)
    return None
