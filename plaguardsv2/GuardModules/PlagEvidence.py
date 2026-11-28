"""What was analysed, as the bytes that arrived (design decision D7, finding R1).

A report's input hash has to be the file's. The decoded text re-encoded as
UTF-8 hashes to another number for every UTF-16 file and every file that
starts with a byte-order mark, so an analyst comparing the report with their
own copy finds a mismatch, and a provider never recognises the file.

The bytes are hashed where they arrive: an upload, an archive entry, a file
or stdin given to the command line. A pasted script has no file; it is hashed
as the UTF-8 bytes of the text the form sent, and the report says so. An
analysis that only ever had text (a library call) says that too.
"""
from __future__ import annotations

import hashlib

from . import PlagEncode

BASIS_FILE = "file-bytes"
BASIS_PASTE = "pasted-text"
BASIS_TEXT = "decoded-text"

# What each basis means, as a report prints it next to the hash.
BASIS_LABEL = {
    BASIS_FILE: "hash of the file as received",
    BASIS_PASTE: "hash of the pasted text as UTF-8; a paste has no file, so a file will not have this hash",
    BASIS_TEXT: "hash of the decoded text; no hash of the file was recorded",
}


def of_bytes(raw: bytes, basis: str = BASIS_FILE) -> dict:
    """The hashes, size and encoding of bytes as they arrived."""
    return {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "sha1": hashlib.sha1(raw, usedforsecurity=False).hexdigest(),
        "md5": hashlib.md5(raw, usedforsecurity=False).hexdigest(),
        "size_bytes": len(raw),
        "encoding": PlagEncode.encoding_label(raw),
        "basis": basis,
    }


def of_text(text: str, basis: str = BASIS_TEXT) -> dict:
    """The same for text whose bytes are not known (a paste, a library call): its UTF-8 bytes."""
    evidence = of_bytes(text.encode("utf-8", "surrogatepass"), basis)
    evidence["encoding"] = "utf-8, as the form sent it" if basis == BASIS_PASTE else "utf-8, re-encoded from the text"
    return evidence


class Received(str):
    """Text decoded from bytes that arrived, carrying the evidence of those bytes.

    A batch travels from the upload to the engine as (name, text) pairs. The
    text is a Received, so the hashes of the original bytes go with it without
    changing that shape; in every other way it is a str."""

    evidence: dict

    def __new__(cls, text: str, evidence: dict):
        obj = super().__new__(cls, text)
        obj.evidence = evidence
        return obj


def receive(raw: bytes) -> Received:
    """A file's bytes decoded for analysis, keeping their hashes."""
    return Received(PlagEncode.decode_script(raw), of_bytes(raw))


def label(evidence: dict | None) -> str:
    """What the hash of `evidence` is a hash of; an analysis stored without evidence says so."""
    if not evidence or not evidence.get("sha256"):
        return BASIS_LABEL[BASIS_TEXT]
    return BASIS_LABEL.get(evidence.get("basis"), BASIS_LABEL[BASIS_TEXT])
