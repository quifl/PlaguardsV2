"""A SecureString that a script protects with a key it holds (C4).

`ConvertFrom-SecureString -Key $key` writes a fixed 32-character marker and then the Base64 of a UTF-16 text,
`2|<Base64 of the IV>|<hex of the ciphertext>`, where the ciphertext is the string encrypted with AES in CBC mode
under the key, with PKCS7 padding. A script that carries such a blob next to the key (`1..16`, a list of byte values,
a string turned into bytes) and reads the string back (`ConvertTo-SecureString -Key`, then the Marshal calls) is
hiding a stage behind a key it shows. The blob is opened with the keys the text offers; the string is the stage.

A blob protected without a key (the DPAPI form, which starts with `01000000d08c9ddf`) can be opened only on the machine
and by the user who made it, and is left as written. Nothing here is run or sent.
"""
from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass

from . import PlagCryptoKit, PlagGates, PlagKeyFinder

MARKER = "76492d1116743f0423413b16050a5345"
MAX_BLOBS = 8
MIN_CHARS = 4
_BLOB_RE = re.compile(r"(?<![0-9A-Za-z])" + MARKER + r"([A-Za-z0-9+/]{16,}={0,2})", re.IGNORECASE)


@dataclass(frozen=True)
class Blob:
    start: int
    end: int
    iv: bytes
    data: bytes


def blobs(text: str) -> list[Blob]:
    """The key-protected SecureString blobs a text holds, each parsed: the IV and the ciphertext."""
    found = []
    for match in _BLOB_RE.finditer(text):
        try:
            body = base64.b64decode(match.group(1), validate=True).decode("utf-16-le")
            version, iv_text, data_text = body.split("|")
            iv, data = base64.b64decode(iv_text, validate=True), bytes.fromhex(data_text)
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        if version == "2" and len(iv) == 16 and data and len(data) % 16 == 0:
            found.append(Blob(match.start(), match.end(), iv, data))
            if len(found) >= MAX_BLOBS:
                break
    return found


def open_blob(blob: Blob, keys: list[PlagKeyFinder.Key]) -> tuple[str, PlagKeyFinder.Key] | None:
    """The string a blob protects and the key that opens it; None when no key the text holds does."""
    for key in PlagKeyFinder.usable(keys, "AES"):
        plain = PlagCryptoKit.unpad_pkcs7(PlagCryptoKit.block_decrypt("AES", "CBC", key.data, blob.iv, blob.data) or b"", 16)
        if plain is None:
            continue
        try:
            text = plain.decode("utf-16-le")
        except UnicodeDecodeError:
            continue
        if len(text.strip()) >= MIN_CHARS and "\x00" not in text and PlagGates.printable_ratio(text) >= 0.95:
            return text, key
    return None
