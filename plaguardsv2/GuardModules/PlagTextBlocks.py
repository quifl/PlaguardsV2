"""Encoded blocks a script carries that a plain Base64 reader does not take (C4).

Two forms, both read without running anything:

- A block between `-----BEGIN ...-----` and `-----END ...-----` lines. `certutil -decode` takes the Base64 between such
  lines, whatever the label, and a batch or PowerShell script that writes the lines to a file and decodes it is
  hiding a stage in what looks like a certificate. The block is a stage when its bytes are text or a whole file; a real
  certificate or key decodes to neither and is left alone.
- Base64 written with the script's own alphabet: a quoted string of 64 different characters that is not the standard
  alphabet is a key in itself, and a run of those characters is translated back to the standard alphabet and decoded.
  What comes out must read as text or be a whole file, or the run is left alone.
"""
from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass

from . import PlagPlain

MAX_BLOCKS = 8
MAX_ALPHABETS = 4
MIN_BLOCK_BYTES = 24
MAX_SCAN_CHARS = 8_000_000
STANDARD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
URL_SAFE = STANDARD[:62] + "-_"

_PEM_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]{3,40})-----[ \t]*\r?\n(.*?)\r?\n?[ \t]*-----END \1-----", re.DOTALL)
_ALPHABET_RE = re.compile(r"'([^'\r\n]{64})'|\"([^\"\r\n]{64})\"")


@dataclass(frozen=True)
class Block:
    start: int
    end: int
    plain: PlagPlain.Plain
    how: str                       # "certutil -decode block (BEGIN CERTIFICATE)" or "Base64 with the script's own alphabet"
    alphabet: str = ""


def pem_blocks(text: str) -> list[Block]:
    """The BEGIN/END blocks of a text whose Base64 decodes to text or a whole file."""
    found = []
    for match in _PEM_RE.finditer(text[:MAX_SCAN_CHARS]):
        body = "".join(match.group(2).split())
        try:
            raw = base64.b64decode(body, validate=True)
        except (binascii.Error, ValueError):
            continue
        verdict = PlagPlain.judge(raw, MIN_BLOCK_BYTES)
        if verdict is not None:
            found.append(Block(match.start(), match.end(), verdict, f"certutil -decode block (BEGIN {match.group(1)})"))
            if len(found) >= MAX_BLOCKS:
                break
    return found


def alphabets(text: str) -> list[str]:
    """Quoted strings of 64 different printable characters that are not the standard alphabet, the first few."""
    found: list[str] = []
    for match in _ALPHABET_RE.finditer(text[:MAX_SCAN_CHARS]):
        value = match.group(1) if match.group(1) is not None else match.group(2)
        if (len(set(value)) == 64 and value not in (STANDARD, URL_SAFE) and value not in found
                and all(32 < ord(c) < 127 for c in value)):
            found.append(value)
            if len(found) >= MAX_ALPHABETS:
                break
    return found


def own_alphabet_blocks(text: str) -> list[Block]:
    """The runs written with an alphabet the text holds that decode to text or a whole file."""
    found = []
    window = text[:MAX_SCAN_CHARS]
    for alphabet in alphabets(window):
        table = str.maketrans(alphabet, STANDARD)
        pattern = re.compile(r"(?<![^\s'\"(,=:])[" + re.escape(alphabet) + r"]{32,}")
        for match in pattern.finditer(window):
            if match.group(0) == alphabet:
                continue
            run = match.group(0).translate(table)
            if len(run) % 4 == 1:
                continue
            try:
                raw = base64.b64decode(run + "=" * (-len(run) % 4), validate=True)
            except (binascii.Error, ValueError):
                continue
            verdict = PlagPlain.judge(raw, MIN_BLOCK_BYTES)
            if verdict is not None:
                found.append(Block(match.start(), match.end(), verdict, "Base64 with the script's own alphabet", alphabet))
                if len(found) >= MAX_BLOCKS:
                    return found
    return found
