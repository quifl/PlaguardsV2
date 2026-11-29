"""The Windows Script Encoder (`.vbe`, `.jse`, `language="VBScript.Encode"`): its text is a script, and this opens it.

`#@~^` and six characters and `==`, the encoded body, six characters and `==^#~@`: that is all an encoded script is.
The encoding is a substitution, not a cipher: each character below 128 of the body is looked up in one of three
tables of 128 entries, which one depending on the character's place (a fixed pattern of 64), and five two-character
escapes stand for the characters the tables leave alone (`@&` for a newline, `@#` for a carriage return, `@*` for `>`,
`@!` for `<`, `@$` for `@`). There is no key, so decoding is never a guess, and the six characters in front and
behind (the length of the encoded body and the sum of the script's character codes, each the base 64 of a 32-bit
number) say whether it was read whole.

The tables and the pattern are the format's: they were read from the decoder that ships with Windows (vbscript.dll)
and checked by writing encoded scripts and letting cscript run them (tools/oracle/scriptenc_check.py, local). Nothing
is executed here: the text is only decoded, and the result goes through the same gates as any decoded stage.
"""
from __future__ import annotations

import base64
import re

from . import PlagRouter
from .PlagArtifact import Edge, Lang
from .PlagPassApi import Kind, Pass, PassResult, Record
from .PlagShellArgs import ShellStage, build_result

MAX_BODY = 8_000_000
MAX_BLOCKS = 64

TABLES = tuple(bytes.fromhex(rows) for rows in (
    # the character each encoded character stands for, one table per entry of the pattern
    ("000102030405060708570a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    "2e477a56426a2f26494134325b7672433839704568714f09624423753c7e3e5e"
    "ff774a615d224b6f4e3b4c50672a7d74542b2d2c306e6b66352521644d52633f"
    "7b7829287359337f6d55537c3a5f65465831696c5a48275c3d24793760512036"),
    ("0001020304050607087b0a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    "323021295b38333d583a3565395c5673664e456b6259785e7d4a6d713c603e53"
    "ff422748727531374d5222546a47642d207f2e4c5d7e6c6f797443267625242b"
    "28234134092a443f773b55696163506751494f46687c36706e7a2f5f4b5a2c57"),
    ("0001020304050607086e0a0b0c060e0f101112131415161718191a1b1c1d1e1f"
    "2d755260715e495c627d2936207c7a7f6b63332b68516676316454433c3a3e7e"
    "ff452c2a7427374479592f6f26726a397b3f387767534734785d30235a5b6c48"
    "5570692e4c21244e5009567335614b583b57226d4d2528464a32413d5f4f4265"),
))
PATTERN = bytes.fromhex(
    "00020100020102010102010200010201000102010000020101020001020101020000010201020100010000020100010200010201000002010100000201000102")
ESCAPES = (("@&", "\n"), ("@#", "\r"), ("@*", ">"), ("@!", "<"), ("@$", "@"))
UNTABLED = (60, 62, 64)                                 # < > @ are never looked up: they have their escapes

_BLOCK_RE = re.compile(r"#@~\^(?P<size>[A-Za-z0-9+/]{6})==(?P<body>.{0,%d}?)(?P<total>[A-Za-z0-9+/]{6})==\^#~@" % MAX_BODY,
                       re.DOTALL)


def decode(body: str) -> str:
    """The script an encoded body stands for."""
    for escape, plain in ESCAPES:
        body = body.replace(escape, plain)
    out, index = [], -1
    for char in body:
        code = ord(char)
        if code < 128:
            index += 1
            if (code == 9 or 31 < code < 128) and code not in UNTABLED:
                char = chr(TABLES[PATTERN[index % 64]][code])
        out.append(char)
    return "".join(out)


def _number(text: str):
    """The 32-bit number six characters of base 64 hold, or None."""
    try:
        raw = base64.b64decode(text + "==")
    except ValueError:
        return None
    return int.from_bytes(raw[:4], "little") if len(raw) >= 4 else None


def read_whole(match: re.Match, decoded: str) -> bool:
    """True when the size and the sum the block states are those of its body and of the decoded script (measured: the
    engine refuses a block when either is wrong)."""
    return (_number(match.group("size")) == len(match.group("body"))
            and _number(match.group("total")) == sum(ord(c) for c in decoded) & 0xFFFFFFFF)


def blocks(text: str) -> list:
    """(match, decoded script, whether the block says it was read whole) for each encoded script in the text."""
    found = []
    for m in _BLOCK_RE.finditer(text):
        if len(found) >= MAX_BLOCKS:
            break
        decoded = decode(m.group("body"))
        found.append((m, decoded, read_whole(m, decoded)))
    return found


class ScriptDecode(Pass):
    id = "decode.scriptenc"
    kind = Kind.DECODE
    languages = frozenset({Lang.VBSCRIPT, Lang.JAVASCRIPT, Lang.TEXT, Lang.UNKNOWN})
    label = "decoded a script written by the Windows Script Encoder"

    def apply(self, text, ctx):
        if "#@~^" not in text:
            return PassResult()
        parent = getattr(ctx.artifact, "language", Lang.TEXT)
        stages, notes = [], []
        for match, decoded, whole in blocks(text):
            language = PlagRouter.identify(decoded, prior=parent if parent in (Lang.VBSCRIPT, Lang.JAVASCRIPT) else None)
            if language in (Lang.TEXT, Lang.UNKNOWN):
                language = parent if parent in (Lang.VBSCRIPT, Lang.JAVASCRIPT) else Lang.TEXT
            stages.append(ShellStage(match.start(), match.end(), decoded, "script encoder", language))
            if not whole:
                notes.append(Record("script encoder", "the length or the sum the block states is not the decoded script's"))
        result = build_result(text, stages, self.label, edge=Edge.DECODE)
        result.notes.extend(notes)
        return result


def passes() -> list:
    return [ScriptDecode()]
