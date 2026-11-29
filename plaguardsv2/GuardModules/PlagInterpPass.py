"""ps.interpret: write the value a loop, a function or a table built where the script reads it.

The bounded interpreter (PlagInterpPs) learns what `$s` holds after `foreach ($c in $codes) { $s += ... }`; a
read of `$s` further down (`Invoke-WebRequest $s`, `iex $s`, `$wc.DownloadString($s)`) is then replaced by that
value, so the readable script shows what the script uses and a handoff (`iex 'code'`) can open the stage.

A name is replaced where it is read, never where it is written or bound: statements with a brace block, a
parameter list or an odd write are left alone, and in an assignment only the right side is read. Only a value the
interpreter set is written in; a variable the plain walk knows (one assignment, `+=` chains) keeps the passes it
already had. Text rewriting only; nothing is executed.
"""
from __future__ import annotations

import re

from . import PlagBinding, PlagFold, PlagLiteral, PlagTrace
from .PlagArtifact import Lang
from .PlagEval import Char
from .PlagLiteral import PS
from .PlagPassApi import Kind, Pass, PassResult, Record

# A script worth walking: it has a loop, a function, an if or a hashtable literal at the start of a statement.
_WORTH_RE = re.compile(r"(?im)^[ \t]*(?:foreach|for|while|do|function|filter|if)\b|@\{")
_READ_RE = re.compile(r"(?<![\w$`])\$(?:\{(?P<braced>[^}\n]*)\}|(?P<plain>\w+))(?![\w:])(?!\s*::)")
# `$name = `, `$name += `, `$name.member = `: the head of an assignment, whose right side is what is read.
_HEAD_RE = re.compile(r"\s*\$(?:\{[^}\n]*\}|\w+)(?:\[[^\]\n]*\]|\.\w+)*[ \t]*[+\-*/%]?=(?![=~])[ \t]*")
_STEP_RE = re.compile(r"\s*(?:\$(?:\{[^}\n]*\}|\w+)\s*(?:\+\+|--)|(?:\+\+|--)\s*\$(?:\{[^}\n]*\}|\w+))\s*")
# What a value may be, in characters: more where the statement runs code (Invoke-Expression), which is the point.
MAX_VALUE = 20_000
MAX_CODE_VALUE = 200_000


class PsInterpret(Pass):
    id = "ps.interpret"
    kind = Kind.SEMANTIC
    languages = frozenset(Lang.PS_LIKE)
    confidence = 0.9
    label = "wrote the value a loop, function or table builds where the script reads it"

    def apply(self, text, ctx):
        if "$" not in text or not _WORTH_RE.search(text):
            return PassResult()
        seen = ctx.state.setdefault("interpret_seen", set())
        key = hash(text)
        if key in seen:
            return PassResult()                             # this exact text gave nothing before
        rewritten, count, statements = [], 0, 0
        known: dict = {}                                    # variable -> value, as they stand before the statement
        for statement, _name, _value, state, separator in PlagTrace.walk(text):
            statements += 1
            new = statement
            if known and statement and "$" in statement:
                new, found = _substitute(statement, known)
                count += found
            rewritten.append(new + separator)
            # Only the few names the interpreter set matter: reading the whole table for each statement is quadratic.
            known = {k: state[k] for k in getattr(state, "interpreted", ()) if k in state and _fits(state[k])}
        if not count or statements >= PlagTrace.MAX_STATEMENTS:
            seen.add(key)                                   # (past the cap the walk did not see every statement)
            return PassResult()
        return PassResult("".join(rewritten), confidence=self.confidence,
                          records=[Record(self.label, f"{count} reference(s)")])


def _fits(value) -> bool:
    return isinstance(value, str) and not isinstance(value, Char) and 0 < len(value) <= MAX_CODE_VALUE


def _substitute(statement: str, known: dict) -> tuple[str, int]:
    """`statement` with each read of a name in `known` replaced by its value, and how many were."""
    writes = PlagBinding.writes_in(statement)
    if writes.block or writes.bound or writes.wild or _STEP_RE.fullmatch(statement):
        return statement, 0
    head = _HEAD_RE.match(statement)
    if writes.sites and (head is None or len(writes.sites) != 1):
        return statement, 0                                 # a write it does not know the shape of
    start = head.end() if head else 0
    skeleton = PlagLiteral.skeleton(statement, PS)
    limit = MAX_CODE_VALUE if writes.opaque else MAX_VALUE
    edits = []
    for found in _READ_RE.finditer(skeleton, start):
        value = known.get(PlagBinding.normalize(found.group("braced") if found.group("braced") is not None
                                                else found.group("plain")))
        if value is not None and len(value) <= limit:
            edits.append((found.start(), found.end(), PlagFold._as_literal(value)))
    if not edits:
        return statement, 0
    return PlagLiteral.apply_edits(statement, edits), len(edits)


def passes() -> list:
    return [PsInterpret()]
