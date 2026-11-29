"""The ciphers a script's own key can open, as plain functions (C4).

AES, DES and TripleDES in CBC and ECB mode, with the three paddings .NET offers, RC4 and a repeating-key XOR. Each
function takes the key (and IV) a script holds and the bytes it holds, and gives the bytes back: whether they are
what the script meant is for the caller to judge (PlagDecrypt). Nothing here decides a key, guesses a mode or reads
a script, and nothing leaves the process.

AES and the DES family come from the `cryptography` package, which is already needed to read who signed a script;
RC4 and XOR are written out here, because they are a few lines and a prefix of the stream is all a trial needs.
"""
from __future__ import annotations

import hashlib

BLOCK = {"AES": 16, "DES": 8, "3DES": 8}
KEY_SIZES = {"AES": (16, 24, 32), "DES": (8,), "3DES": (16, 24)}
MODES = ("CBC", "ECB")


def _three_des():
    # `cryptography` moved the DES family to its "decrepit" package in version 43 and left an alias behind.
    try:
        from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
    except ImportError:
        from cryptography.hazmat.primitives.ciphers.algorithms import TripleDES
    return TripleDES


def algorithm_name(algorithm: str, key_size: int, mode: str) -> str:
    """`AES-256-CBC`, `3DES-CBC` (a 16-byte key is two-key 3DES), `DES-ECB`."""
    return f"AES-{key_size * 8}-{mode}" if algorithm == "AES" else f"{algorithm}-{mode}"


def block_decrypt(algorithm: str, mode: str, key: bytes, iv: bytes | None, data: bytes) -> bytes | None:
    """`data` decrypted block by block, padding left on; None when the key, the IV or the length does not fit."""
    size = BLOCK[algorithm]
    if len(key) not in KEY_SIZES[algorithm] or not data or len(data) % size:
        return None
    if mode == "CBC" and (iv is None or len(iv) != size):
        return None
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    if algorithm == "AES":
        cipher = algorithms.AES(key)
    elif algorithm == "3DES":
        cipher = _three_des()(key + key[:8] if len(key) == 16 else key)         # two keys are K1, K2, K1
    else:
        cipher = _three_des()(key * 3)               # three equal keys are single DES
    chain = modes.CBC(iv) if mode == "CBC" else modes.ECB()
    try:
        decryptor = Cipher(cipher, chain).decryptor()
        return decryptor.update(data) + decryptor.finalize()
    except ValueError:
        return None


def unpad_pkcs7(plain: bytes, size: int) -> bytes | None:
    """The bytes without PKCS7 padding, or None when the padding is not whole and exact."""
    if not plain or len(plain) % size:
        return None
    count = plain[-1]
    if not 1 <= count <= size or plain[-count:] != bytes([count]) * count:
        return None
    return plain[:-count]


def rc4(key: bytes, data: bytes) -> bytes:
    """RC4 of `data` (encrypting and decrypting are one operation). Reads only as much keystream as there is data."""
    if not key:
        return b""
    state = list(range(256))
    j = 0
    for i in range(256):
        j = (j + state[i] + key[i % len(key)]) & 255
        state[i], state[j] = state[j], state[i]
    out = bytearray(len(data))
    i = j = 0
    for n, byte in enumerate(data):
        i = (i + 1) & 255
        j = (j + state[i]) & 255
        state[i], state[j] = state[j], state[i]
        out[n] = byte ^ state[(state[i] + state[j]) & 255]
    return bytes(out)


def xor(key: bytes, data: bytes) -> bytes:
    """`data` XOR the key repeated."""
    if not key:
        return b""
    repeated = (key * (len(data) // len(key) + 1))[:len(data)]
    return (int.from_bytes(data, "big") ^ int.from_bytes(repeated, "big")).to_bytes(len(data), "big") if data else b""


def derived(secret: bytes) -> dict[str, bytes]:
    """The digests a script uses to turn a password into a key: MD5 (16 bytes), SHA-1 (20) and SHA-256 (32)."""
    return {"MD5": hashlib.md5(secret, usedforsecurity=False).digest(),
            "SHA-1": hashlib.sha1(secret, usedforsecurity=False).digest(),
            "SHA-256": hashlib.sha256(secret).digest()}
