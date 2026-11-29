"""Opening an encrypted stage with a key the script holds (C4).

A script that decrypts a stage carries the key with it. This takes each long run of Base64, hex or byte values a layer
holds (PlagKeyFinder) and each key the same text offers, and tries the ciphers a script uses: AES, 3DES and DES in
CBC and ECB mode, RC4 and a repeating XOR. A key is tried on the first bytes of a run only, which is cheap, and
finished only if those bytes come out as text or a file; what comes out is then held to the strict test of PlagPlain
(padding that is whole and exact, text that is nearly all printable, long enough that chance cannot make it, or a
whole file of a known kind). A key that is not in the text, or a decryption that does not read as what a script
carries, gives nothing: the run stays as written.

CBC is read without knowing the IV: every block after the first decrypts the same whatever the IV is, so a key shows
itself on the second block, and the IV is then looked for among the places a script puts one (the front of the data,
zeros, the key, a value of its own). Nothing is run, written or sent; a key found is only data in the report.
"""
from __future__ import annotations

import time
from dataclasses import dataclass

from . import PlagCryptoKit, PlagKeyFinder, PlagPlain
from .PlagGrep import Finding

BUDGET_SECONDS = 1.0
PROBE_BLOCKS = 6                       # blocks of a run decrypted to see whether a key is the key

_NAMES = {"RC4": "RC4", "XOR": "repeating-key XOR"}


@dataclass(frozen=True)
class Opened:
    start: int
    end: int
    plain: PlagPlain.Plain
    algorithm: str                     # "AES-256-CBC", "3DES-CBC", "RC4", "XOR"
    padding: str                       # "PKCS7", "zeros", "none" or "" for a stream
    key: bytes
    key_form: str
    iv: bytes | None
    iv_form: str                       # "the first block of the data", "zeros", "the key", "a value the script holds"
    data_form: str                     # "Base64 text", ...

    @property
    def label(self) -> str:
        return _NAMES.get(self.algorithm, self.algorithm)


def open_runs(text: str, budget: float = BUDGET_SECONDS) -> list[Opened]:
    """Every run of `text` that a key the text holds opens, in text order; at most one reading of each run."""
    blobs = PlagKeyFinder.blobs(text)
    if not blobs:
        return []
    candidates = PlagKeyFinder.keys(text)
    if not candidates:
        return []
    deadline = time.monotonic() + budget
    found: list[Opened] = []
    for blob in blobs:
        if time.monotonic() > deadline:
            break
        if PlagPlain.head_plausible(blob.head):
            continue                   # text or a file already: nothing is hiding it but an encoding
        opened = _block(blob, candidates, deadline) or _stream(blob, candidates, deadline)
        if opened is not None:
            found.append(opened)
    return sorted(found, key=lambda item: item.start)


def _xor(left: bytes, right: bytes) -> bytes:
    size = min(len(left), len(right))
    return (int.from_bytes(left[:size], "big") ^ int.from_bytes(right[:size], "big")).to_bytes(size, "big") if size else b""


def _finish(plain: bytes | None, size: int) -> tuple[PlagPlain.Plain, str] | None:
    """What a full decryption comes to under each padding .NET offers, if it reads as what a script carries."""
    if plain is None:
        return None
    unpadded = PlagCryptoKit.unpad_pkcs7(plain, size)
    attempts = ([(unpadded, "PKCS7")] if unpadded is not None else []) + [(plain, "none"), (plain.rstrip(b"\x00"), "zeros")]
    for data, label in attempts:
        verdict = PlagPlain.judge(data, PlagPlain.MIN_BLOCK_PLAIN)
        if verdict is not None:
            return verdict, label
    return None


def _ivs(key: bytes, size: int, candidates: list[PlagKeyFinder.Key]):
    """Where a script puts an IV that is not in the data: zeros, the key, or a value of its own of the block's size."""
    yield bytes(size), "zeros"
    if len(key) >= size:
        yield key[:size], "the key"
    for other in candidates:
        if len(other.data) == size and other.data != key:
            yield other.data, "a value the script holds"


def _block(blob: PlagKeyFinder.Blob, candidates: list, deadline: float) -> Opened | None:
    for algorithm in ("AES", "3DES", "DES"):
        size = PlagCryptoKit.BLOCK[algorithm]
        count = min(len(blob.head) // size, PROBE_BLOCKS)
        if blob.size % size or count < 2:
            continue
        head = blob.head[:count * size]
        for key in PlagKeyFinder.usable(candidates, algorithm):
            if time.monotonic() > deadline:
                return None
            raw = PlagCryptoKit.block_decrypt(algorithm, "ECB", key.data, None, head)     # the cipher applied to each block alone
            if raw is None:
                continue
            opened = _try_ecb(blob, algorithm, key, size, raw)
            if opened is None:
                opened, ambiguous = _try_cbc(blob, algorithm, key, size, raw, head, candidates)
                if opened is None and not ambiguous:
                    opened = _try_prefixed(blob, algorithm, key, size, raw, head)
            if opened is not None:
                return opened
    return None


def _try_ecb(blob, algorithm, key, size, raw) -> Opened | None:
    if not PlagPlain.head_plausible(raw):
        return None
    done = _finish(PlagCryptoKit.block_decrypt(algorithm, "ECB", key.data, None, _whole(blob)), size)
    if done is None:
        return None
    verdict, padding = done
    return Opened(blob.start, blob.end, verdict, PlagCryptoKit.algorithm_name(algorithm, len(key.data), "ECB"), padding,
                  key.data, key.form, None, "", blob.form)


def _try_cbc(blob, algorithm, key, size, raw, head, candidates) -> tuple[Opened | None, bool]:
    """The IV is not in the data: blocks after the first show the key, and the IV is one of a few places. Returns the
    stage and whether two IVs fitted (the answer is then none, and the data is not read as if its first block were the IV)."""
    # The blocks after the first do not depend on the IV. When they read as text the key is the key, and the IV is the
    # one that makes the first block read as text too. A compressed or binary plaintext has no such blocks: then only a
    # file header in the first block shows it.
    text_after = PlagPlain.head_plausible(_xor(raw[size:], head[:-size]))
    data = None
    opened: dict = {}
    for iv, form in _ivs(key.data, size, candidates):
        first = _xor(raw[:size], iv)
        if not (PlagPlain.first_block_plausible(first) if text_after else PlagPlain.starts_a_file(first)):
            continue
        data = data if data is not None else _whole(blob)
        done = _finish(PlagCryptoKit.block_decrypt(algorithm, "CBC", key.data, iv, data), size)
        if done is not None:
            opened.setdefault(done[0].content, (iv, form, done))
    if len(opened) != 1:
        return None, len(opened) > 1   # no IV the script shows opens it, or two do and nothing says which is right
    iv, form, (verdict, padding) = next(iter(opened.values()))
    return Opened(blob.start, blob.end, verdict, PlagCryptoKit.algorithm_name(algorithm, len(key.data), "CBC"), padding,
                  key.data, key.form, iv, form, blob.form), False


def _try_prefixed(blob, algorithm, key, size, raw, head) -> Opened | None:
    """The first block of the data is the IV, as .NET code that writes it in front of the ciphertext leaves it."""
    if blob.size < 2 * size or not PlagPlain.head_plausible(_xor(raw[size:], head[:-size])):
        return None
    data = _whole(blob)
    done = _finish(PlagCryptoKit.block_decrypt(algorithm, "CBC", key.data, data[:size], data[size:]), size)
    if done is None:
        return None
    verdict, padding = done
    return Opened(blob.start, blob.end, verdict, PlagCryptoKit.algorithm_name(algorithm, len(key.data), "CBC"), padding,
                  key.data, key.form, data[:size], "the first block of the data", blob.form)


def _stream(blob: PlagKeyFinder.Blob, candidates: list, deadline: float) -> Opened | None:
    head = blob.head[:64]
    for name, cipher in (("RC4", PlagCryptoKit.rc4), ("XOR", PlagCryptoKit.xor)):
        for key in candidates:
            if time.monotonic() > deadline:
                return None
            if not PlagPlain.head_plausible(cipher(key.data, head)):
                continue
            verdict = PlagPlain.judge(cipher(key.data, _whole(blob)), PlagPlain.MIN_STREAM_PLAIN)
            if verdict is not None:
                return Opened(blob.start, blob.end, verdict, name, "", key.data, key.form, None, "", blob.form)
    return None


def _whole(blob: PlagKeyFinder.Blob) -> bytes:
    """The run decoded in full (once: the blob remembers it)."""
    data = blob.full()
    return data if data is not None else b""


KEY_NOTE = ("The {algorithm} key the script holds, found as {key_from}{iv}. It opened the stage in layer {layer}. "
            "The stage was only decrypted for reading: nothing was run, written or sent.")


def key_finding(facts: dict, layer: str) -> Finding:
    """The key a stage was opened with, as a finding for the layer that holds it. `facts` is what the pass recorded."""
    iv = f"; IV {facts['iv']} ({facts['iv_from']})" if facts.get("iv") else ""
    return Finding("embedded_key", facts["key"], f"{facts['algorithm']} key from {facts['key_from']}", severity="medium",
                   mitre=["T1027.013", "T1140"], confidence="high", role="decryption key", sources=["original"],
                   description=KEY_NOTE.format(algorithm=facts["algorithm"], key_from=facts["key_from"], iv=iv, layer=layer))
