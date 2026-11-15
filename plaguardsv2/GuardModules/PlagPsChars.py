"""[char] casts and indexed literals in PowerShell, folded only where a character and a string read the same.

`[char]104` is a Char, and so is `'abc'[1]`. Written as a string literal it would be a String, and PowerShell
treats the two differently (measured on Windows PowerShell 5.1): `[char]118 -eq 118` is True and `'v' -eq 118`
is False; `5 + [char]49` is 54 and `5 + '1'` is 6. So a cast or an indexed literal becomes a literal only

- inside a chain of `+` whose first operand is a string or a character and which nothing in front of it binds
  tighter than: every step of such a chain is string concatenation, and the result is the same String either way;
- or behind a `[string]` cast, which makes it a String wherever it stands.

Everything else is left as written for the evaluator (PlagEvalX), which keeps the type. The same care goes for
`[string]` itself: it is dropped only in front of a string literal, where it changes nothing.

Text rewriting only; nothing is executed.
"""
from __future__ import annotations

import bisect
import re
from functools import lru_cache

from . import PlagDeobfus, PlagLiteral
from .PlagArtifact import Lang
from .PlagLiteral import PS
from .PlagLiteralPasses import _literal_group, _result, in_code
from .PlagPassApi import Kind, Pass, PassResult, Record

# An index right behind a closing quote: `'abc'[1]`. Keyed by where it starts, which is where the literal ends.
_INDEX_AFTER_RE = re.compile(r"(?<=['\"])[ \t]*\[\s*(-?\d+)\s*\]")
_PLUS_RE = re.compile(r"\s*\+\s*")
_QUOTE_PLUS_RE = re.compile(r"['\"]\s*\+")
_PLUS_QUOTE_RE = re.compile(r"\+\s*['\"]")
_MEMBER_AFTER_RE = re.compile(r"[ \t]*(?:[\[.]|::)")
_STRING_CAST_RE = re.compile(r"\[(?:System\.)?String\][ \t]*$", re.IGNORECASE)
# What binds tighter than `+` in front of a chain, or makes its left operand something other than text: an
# operator of the multiplicative or comma level, a cast, a unary operator, and a `+` or `-` whose own left
# operand is not one of the chain (`5 + [char]49 + 'a'` starts with a number).
_TIGHTER_BEFORE_RE = re.compile(r"(?:[\]*/%,!.+\-]|-(?:f|join|split|c?i?split|not|bnot))[ \t]*$", re.IGNORECASE)
_CAST_KINDS = ("bxor", "paren", "single")


def _casts(text: str, found) -> list:
    """(start, end, kind, character) of every [char] cast of a number in code."""
    out = []
    for pattern, kind in ((PlagDeobfus._BXOR_RE, "bxor"), (PlagDeobfus._CHAR_PAREN_RE, "paren"),
                          (PlagDeobfus._CHAR_SINGLE_RE, "single")):
        for m in pattern.finditer(text):
            if not in_code(found, text, m.start(), m.end()):
                continue
            try:
                if kind == "bxor":
                    a, b = (int(g, 16) if g.lower().startswith("0x") else int(g) for g in m.groups())
                    char = chr(a ^ b)
                else:
                    char = PlagDeobfus._code_to_char(m.group(1))
            except (ValueError, OverflowError):
                continue
            out.append((m.start(), m.end(), kind, char))
    return out


def _chains(text: str, ops: list) -> list:
    """`ops` (sorted, disjoint) with a last field: does the operand stand in a chain of `+` that is string
    concatenation from its first operand on?"""
    out, i, n = [], 0, len(ops)
    while i < n:
        j = i
        while j + 1 < n and _PLUS_RE.fullmatch(text, ops[j][1], ops[j + 1][0]):
            j += 1
        start = ops[i][0]
        joined = j > i and _TIGHTER_BEFORE_RE.search(text, max(0, start - 16), start) is None
        out += [(*op, joined) for op in ops[i:j + 1]]
        i = j + 1
    return out


@lru_cache(maxsize=4)
def operands(text: str) -> tuple:
    """Every string-like operand of `text` as (start, end, kind, character, fold):

    kind is `lit` (a string literal), `index` (`'abc'[1]`) or a cast (`single`, `paren`, `bxor`); `character` is
    what an index or a cast yields; `fold` says the operand may be written as a string literal. A `[string]` in
    front of an index or a cast belongs to the operand. Empty when the text has no cast and no indexed literal."""
    found = PlagLiteral.scan(text, PS)
    casts = _casts(text, found) if "[char]" in text.lower() else []
    indexed = {m.start(): m for m in _INDEX_AFTER_RE.finditer(text)}
    if not casts and not indexed:
        return ()
    # A literal matters here only as a neighbour in a chain of `+`. Leaving one out can only stop a fold.
    plus_after = {m.start() + 1 for m in _QUOTE_PLUS_RE.finditer(text)}
    plus_before = {m.end() - 1 for m in _PLUS_QUOTE_RE.finditer(text)}
    top, inner = [], {}
    for start, end, kind, char in casts:
        cast = _STRING_CAST_RE.search(text, max(0, start - 24), start)
        op = (cast.start() if cast else start, end, kind, char, cast is not None)
        k = bisect.bisect_right(found.starts, start) - 1        # the literal that holds it, if one does
        holder = found.literals[k][0] if k >= 0 and found.literals[k][0] < start < found.literals[k][1] else None
        (top if holder is None else inner.setdefault(holder, [])).append(op)
    for lit in found.literals:
        start, end, kind = lit
        if kind != "str":
            continue
        m = indexed.get(end)
        if m is None:
            if end in plus_after or start in plus_before:
                top.append((start, end, "lit", None, False))
            continue
        value = PlagLiteral.value_of(text, lit, PS) if found.terminated(text, lit) else None
        index = int(m.group(1))
        if value is None or not -len(value) <= index < len(value):
            continue                                # not a character the text shows: the chain stops here
        cast = _STRING_CAST_RE.search(text, max(0, start - 24), start)
        top.append((cast.start() if cast else start, m.end(), "index", value[index], cast is not None))
    out = []
    for group in (top, *inner.values()):
        group.sort()
        for start, end, kind, char, stringed, joined in _chains(text, group):
            if kind != "lit":
                fold = stringed or (joined and _MEMBER_AFTER_RE.match(text, end) is None)
                out.append((start, end, kind, char, fold))
    return tuple(sorted(out))


def _edits(text: str, kinds) -> list:
    return [(start, end, PlagDeobfus._make_ps_literal(char))
            for start, end, kind, char, fold in operands(text) if fold and kind in kinds]


class PsCharCodes(Pass):
    """`[char]104 + [char]105`, `[string][char](72+1)`, `[char[]](104,105) -join ''` -> literals, where the cast
    is code and a string is what it amounts to. `iex 'Write-Host ([char]104)'` holds it in a string the child
    layer reads."""

    id = "ps.char_codes"
    kind = Kind.FOLD
    languages = Lang.PS_LIKE
    replaces = ("legacy.ps.resolve_char_codes",)
    label = "resolved [char] code point(s)"

    def apply(self, text, ctx):
        if "[char" not in text.lower():
            return PassResult()
        edits = _edits(text, ("single", "paren"))
        found = PlagLiteral.scan(text, PS)
        for m in PlagDeobfus._CHAR_ARRAY_RE.finditer(text):
            if not in_code(found, text, m.start(), m.end()):
                continue
            # A char array is text only once it is joined (`"$a"` puts a blank between its elements).
            joined = m.group("sep") or text[max(0, m.start() - 12):m.start()].rstrip().lower().endswith("-join")
            if not joined or (m.group("sep") and not _literal_group(found, m, "sep")):
                continue
            try:
                chars = [PlagDeobfus._code_to_char(c.strip()) for c in m.group("codes").split(",")]
            except (ValueError, OverflowError):
                continue
            sep = PlagDeobfus._unescape_ps_string(m.group("sep")) if m.group("sep") else ""
            edits.append((m.start(), m.end(), PlagDeobfus._make_ps_literal(sep.join(chars))))
        return _result(text, edits, self.label, f"{len(PlagLiteral.disjoint(edits))} value(s)")


class PsBxor(Pass):
    """`'x' + [char](104 -bxor 5)` -> a literal, where the cast is code and stands in string concatenation."""

    id = "ps.bxor"
    kind = Kind.FOLD
    languages = Lang.PS_LIKE
    replaces = ("legacy.ps.resolve_bxor",)
    label = "resolved literal -bxor char code(s)"

    def apply(self, text, ctx):
        if "bxor" not in text.lower():
            return PassResult()
        edits = _edits(text, ("bxor",))
        return _result(text, edits, self.label, f"{len(edits)} value(s)")


class PsIndex(Pass):
    """`'x' + 'abc'[1]` -> `'x' + 'b'`, and `[string]'abc'[1]` -> `'b'`."""

    id = "ps.index"
    kind = Kind.FOLD
    languages = Lang.PS_LIKE
    replaces = ("legacy.ps.resolve_string_indexing",)
    label = "resolved literal string indexing"

    def apply(self, text, ctx):
        if "[" not in text:
            return PassResult()
        edits = _edits(text, ("index",))
        return _result(text, edits, self.label, f"{len(edits)} index(es)")


class PsStringCasts(Pass):
    """`[string]'abc'` -> `'abc'`. In front of anything else the cast does something (`[string]5 + '3'` is `53`,
    `5 + '3'` is 8), so it stays."""

    id = "ps.string_casts"
    kind = Kind.NORMALIZE
    languages = Lang.PS_LIKE
    replaces = ("legacy.ps.strip_redundant_casts",)
    literals = "value"
    label = "stripped redundant [string] cast(s)"

    def apply(self, text, ctx):
        if "[" not in text or "string]" not in text.lower():
            return PassResult()
        found = PlagLiteral.scan(text, PS)
        edits = []
        for lit in found.literals:
            start, end, kind = lit
            if kind != "str" or not found.terminated(text, lit) or _MEMBER_AFTER_RE.match(text, end):
                continue
            cast = _STRING_CAST_RE.search(text, max(0, start - 24), start)
            if cast is not None and in_code(found, text, cast.start(), cast.start() + 1):
                edits.append((cast.start(), start, ""))
        if not edits:
            return PassResult()
        new = PlagLiteral.apply_edits(text, PlagLiteral.disjoint(edits))
        return PassResult(new, records=[Record(self.label, f"{len(edits)} cast(s)")]) if new != text else PassResult()


def replacements() -> dict:
    return {
        "legacy.ps.resolve_char_codes": [PsCharCodes()],
        "legacy.ps.resolve_bxor": [PsBxor()],
        "legacy.ps.resolve_string_indexing": [PsIndex()],
        "legacy.ps.strip_redundant_casts": [PsStringCasts()],
    }

