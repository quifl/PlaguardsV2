"""Text from a sample, made safe to show.

A sample's text reaches a terminal, a web page and a PDF. An escape sequence acts on the analyst's
terminal (it can recolour, move the cursor or overwrite the lines above), and a right-to-left override
or a zero-width character makes a file name, a path or a URL read as something it is not. Both are
shown as text instead: control characters as \\xNN, invisible and bidirectional ones as <U+202E>.
Line breaks and tabs stay. Nothing is removed, so what is shown still maps back to what was read.
"""
from __future__ import annotations

import re

# C0 controls except tab and line feed, DEL, and the C1 controls (0x9b is a one-character escape).
_CONTROL_RE = re.compile("[" + chr(0) + "-" + chr(8) + chr(0x0B) + "-" + chr(0x1F) + chr(0x7F) + "-" + chr(0x9F) + "]")

# Characters that change how text reads, or that read as nothing: soft hyphen, Arabic letter mark,
# Mongolian vowel separator, zero-width space to right-to-left mark, the embedding, override and isolate
# controls, word joiner and the invisible math operators, the byte-order mark, interlinear annotation
# controls and the tag characters.
_INVISIBLE_RANGES = ((0xAD, 0xAD), (0x61C, 0x61C), (0x180E, 0x180E), (0x200B, 0x200F), (0x202A, 0x202E),
                     (0x2060, 0x2064), (0x2066, 0x206F), (0xFEFF, 0xFEFF), (0xFFF9, 0xFFFB), (0xE0000, 0xE007F))
_INVISIBLE_RE = re.compile("[" + "".join(f"{chr(a)}-{chr(b)}" if a != b else chr(a) for a, b in _INVISIBLE_RANGES) + "]")


def _control(match: re.Match) -> str:
    return f"\\x{ord(match.group(0)):02x}"


def _invisible(match: re.Match) -> str:
    return f"<U+{ord(match.group(0)):04X}>"


def visible(text: str) -> str:
    """`text` with every character that acts on a terminal or hides in a page written out as text."""
    if not text:
        return text
    text = text.replace("\r\n", "\n")
    return _INVISIBLE_RE.sub(_invisible, _CONTROL_RE.sub(_control, text))
