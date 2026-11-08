"""Where the string literals are, in every language the layered passes rewrite.

A parent layer never rewrites the inside of a string literal: the text in a
literal is data, or code for a child layer, and a fold that reaches into it
breaks the outer literal and loses the child. This module gives the passes
and the scheduler one view of that: the literals of a text, its skeleton
(literal contents blanked, quotes kept), the value a literal stands for, and
the check that a rewrite left every literal it did not consume whole alone.

Reading only; nothing is executed.
"""
from __future__ import annotations

import bisect
import re
from dataclasses import dataclass
from functools import lru_cache

from . import PlagDeobfus, PlagJsLayer, PlagScan, PlagVbsLayer
from .PlagArtifact import Lang

JS, VBS, PS = "js", "vbs", "ps"

_FAMILY = {Lang.JAVASCRIPT: JS, Lang.VBSCRIPT: VBS, Lang.HTA: PS, Lang.WSF: PS,
           **{lang: PS for lang in Lang.PS_LIKE}}


def family(language: str) -> str | None:
    """The lexer family for an artifact language, None where there is no
    string-literal syntax to protect (batch, binary)."""
    return _FAMILY.get(language)


@dataclass(frozen=True)
class Scan:
    """The literals of one text, sorted and disjoint: (start, end, kind) with
    kind "str", "tpl" or "here". `opaque` holds comments and regular
    expressions, which carry no code."""
    literals: tuple
    starts: tuple
    opaque: tuple = ()

    def terminated(self, text: str, lit: tuple) -> bool:
        start, end = lit[0], lit[1]
        return lit[2] == "here" or (end - start >= 2 and text[end - 1] == text[start])


_PS_START_RE = re.compile(r"@['\"][ \t]*\r?\n|['\"]")
_PS_HERE_RE = re.compile(r"@(?P<q>['\"])[ \t]*\r?\n.*?\r?\n(?P=q)@", re.DOTALL)


def _ps_literals(text: str) -> list:
    out, i = [], 0
    while True:
        m = _PS_START_RE.search(text, i)
        if m is None:
            return out
        j = m.start()
        if text[j] == "@":
            here = _PS_HERE_RE.match(text, j)
            if here is not None:
                out.append((j, here.end(), "here"))
                i = here.end()
                continue
            j += 1
        end = PlagScan.literal_end(text, j)
        out.append((j, end, "str"))
        i = end


@lru_cache(maxsize=4)
def scan(text: str, fam: str) -> Scan:
    """The literals of `text`, memoised: a pass's output is the next pass's
    input, so each text is lexed once however many passes and gates read it."""
    if fam == JS:
        tokens = PlagJsLayer.scan(text)
        lits = [(s, e, k) for k, s, e in tokens if k in ("str", "tpl")]
        opaque = tuple((s, e) for k, s, e in tokens if k in ("regex", "comment"))
    elif fam == VBS:
        tokens = PlagVbsLayer.scan(text)
        lits = [(s, e, "str") for k, s, e in tokens if k == "str"]
        opaque = tuple((s, e) for k, s, e in tokens if k == "comment")
    else:
        lits, opaque = _ps_literals(text), ()
    return Scan(tuple(lits), tuple(lit[0] for lit in lits), opaque)


_BLANK_RE = re.compile(r"[^\n]")


@lru_cache(maxsize=4)
def skeleton(text: str, fam: str) -> str:
    """The text with literal contents blanked (quotes kept) and, for
    JavaScript and VBScript, comments and regular expressions blanked too.
    Offsets are unchanged, so a match on the skeleton is a span of the text.
    PowerShell keeps its newlines, which its statement-anchored patterns read."""
    found = scan(text, fam)
    spans = [((s + 2, e - 2) if k == "here" else (s + 1, e - 1)) for s, e, k in found.literals]
    spans += list(found.opaque)
    keep_newlines = fam == PS
    pieces, last = [], 0
    for lo, hi in sorted(spans):
        if hi <= lo or lo < last:
            continue
        pieces.append(text[last:lo])
        pieces.append(_BLANK_RE.sub(" ", text[lo:hi]) if keep_newlines else " " * (hi - lo))
        last = hi
    pieces.append(text[last:])
    return "".join(pieces)


def literal_at(found: Scan, text: str) -> dict:
    """{start: end} of every terminated literal: what a match endpoint must
    land on to count as a real literal boundary."""
    return {s: e for s, e, k in found.literals if k != "tpl" and found.terminated(text, (s, e, k))}


# What a literal stands for

_SUBEXPR_RE = re.compile(r"\$\(")


def value_of(text: str, lit: tuple, fam: str):
    """The decoded value of a literal, or None for a PowerShell double-quoted
    string that interpolates: its `$` parts are code, and code may be folded."""
    start, end, kind = lit
    raw = text[start:end]
    if fam == JS:
        if kind == "tpl":
            return raw[1:-1] if len(raw) >= 2 and raw[-1] == "`" else raw[1:]
        return PlagJsLayer.unquote(raw)
    if fam == VBS:
        body = raw[1:-1] if len(raw) >= 2 and raw[-1] == '"' else raw[1:]
        return body.replace('""', '"')
    if kind == "here":
        return raw
    quote = raw[0]
    if len(raw) < 2 or raw[-1] != quote:
        raw += quote
    if quote == '"' and "$" in raw:
        return None
    return PlagDeobfus._unescape_ps_string(raw)


# Did a rewrite touch a literal it did not consume whole?

_WORD_RE = re.compile(r"(?<![\w$])[A-Za-z_]\w*")
_POLICIES = {"fold", "concat", "value", "unquote"}


def _common_prefix(a: str, b: str) -> int:
    lo, hi = 0, min(len(a), len(b))
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if a[:mid] == b[:mid]:
            lo = mid
        else:
            hi = mid - 1
    return lo


def _common_suffix(a: str, b: str, limit: int) -> int:
    lo, hi = 0, min(len(a), len(b), limit)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if a[len(a) - mid:] == b[len(b) - mid:]:
            lo = mid
        else:
            hi = mid - 1
    return lo


def _hunks(before: str, after: str) -> list:
    """The changed regions as (before_start, before_end, after_start,
    after_end). Texts with the same number of lines are compared line by
    line, so far-apart edits stay separate; otherwise one region spans from
    the first difference to the last."""
    if before == after:
        return []
    if before.count("\n") == after.count("\n"):
        lines_b, lines_a = before.split("\n"), after.split("\n")
        out, bo, ao, i, n = [], 0, 0, 0, len(lines_b)
        while i < n:
            if lines_b[i] == lines_a[i]:
                bo += len(lines_b[i]) + 1
                ao += len(lines_a[i]) + 1
                i += 1
                continue
            bs, as_ = bo, ao
            while i < n and lines_b[i] != lines_a[i]:
                bo += len(lines_b[i]) + 1
                ao += len(lines_a[i]) + 1
                i += 1
            out.append((bs, min(bo - 1, len(before)), as_, min(ao - 1, len(after))))
        return out
    prefix = _common_prefix(before, after)
    suffix = _common_suffix(before, after, min(len(before), len(after)) - prefix)
    return [(prefix, len(before) - suffix, prefix, len(after) - suffix)]


def _widen(found: Scan, lo: int, hi: int) -> tuple[int, int]:
    """[lo, hi) grown to take in every literal it overlaps."""
    k = max(0, bisect.bisect_right(found.starts, lo) - 1)
    lits = found.literals
    while k < len(lits) and lits[k][0] < hi:
        if lits[k][1] > lo:
            lo, hi = min(lo, lits[k][0]), max(hi, lits[k][1])
        k += 1
    return lo, hi


def _expand(hunk: tuple, found_before: Scan, found_after: Scan) -> tuple:
    """A hunk grown, equally on both sides, until neither text cuts a literal."""
    bs, be, as_, ae = hunk
    left = right = 0
    while True:
        lo_b, hi_b = _widen(found_before, bs - left, be + right)
        lo_a, hi_a = _widen(found_after, as_ - left, ae + right)
        new_left = max(left, bs - lo_b, as_ - lo_a)
        new_right = max(right, hi_b - be, hi_a - ae)
        if (new_left, new_right) == (left, right):
            return bs - left, be + right, as_ - left, ae + right
        left, right = new_left, new_right


def _merge(hunks: list) -> list:
    out: list = []
    for hunk in hunks:
        if out and hunk[0] <= out[-1][1]:
            prev = out[-1]
            out[-1] = (prev[0], max(prev[1], hunk[1]), prev[2], max(prev[3], hunk[3]))
        else:
            out.append(hunk)
    return out


def _inside(found: Scan, lo: int, hi: int) -> list:
    k = bisect.bisect_left(found.starts, lo)
    out = []
    while k < len(found.literals) and found.literals[k][1] <= hi:
        out.append(found.literals[k])
        k += 1
    return out


def _wild(a: list, b: list) -> bool:
    """Equal lists, where None (an interpolating string) equals anything."""
    return len(a) == len(b) and all(x is None or y is None or x == y for x, y in zip(a, b))


def _code(text: str, lits: list, lo: int, hi: int) -> str:
    pieces, last = [], lo
    for start, end, _kind in lits:
        pieces.append(text[last:start])
        last = end
    pieces.append(text[last:hi])
    return "".join(pieces)


def _judge(policy: str, values_b: list, values_a: list, code_b: str, code_a: str) -> str | None:
    if _wild(values_b, values_a):
        return None
    if policy == "value":
        return "a string literal changed its value in a rewrite that must keep it"
    words_new = set(_WORD_RE.findall(code_a)) - set(_WORD_RE.findall(code_b))
    if policy == "unquote":
        held = {w for v in values_b if v for w in _WORD_RE.findall(v)}
        if any(v is not None and v not in values_b for v in values_a):
            return "a rewrite that turns literals into code made a new string literal"
        if words_new - held:
            return "code appeared that no consumed string literal held"
        return None
    if code_b == code_a:
        return "a string literal changed its value and no operator or call was consumed"
    if words_new:
        return "code appeared where a string literal was cut"
    if len(values_a) > len(values_b) and len(code_a) >= len(code_b):
        return "more string literals and no code removed"
    if policy == "concat" and None not in values_b and None not in values_a \
            and "".join(values_b) != "".join(values_a):
        return "a concatenation changed the text it joined"
    return None


def integrity(before: str, after: str, fam: str, policy: str = "fold") -> str | None:
    """Why a rewrite touched a literal it should have left alone, or None.

    Both texts are lexed; each changed region (a line or lines, or the span
    from the first difference to the last when the line count moved) is grown
    to whole literals, and the literals in it are compared. Policy "value":
    no literal may change its value (a representation-only rewrite). Policy
    "fold": a literal may be consumed whole by an operator or call, which
    shows as code that disappeared; a literal whose value changed while no
    code did, code left behind that was not there, or more literals without
    any code removed, is a regex that reached into a string. Policy "concat"
    is "fold" for a pass that only joins literals, whose text must be kept.
    Policy "unquote": a whole literal may become code (`obj['name']` ->
    `obj.name`), but only the words it held."""
    if policy not in _POLICIES or before == after:
        return None
    found_b, found_a = scan(before, fam), scan(after, fam)
    if not found_b.literals and not found_a.literals:
        return None
    for bs, be, as_, ae in _merge([_expand(h, found_b, found_a) for h in _hunks(before, after)]):
        lits_b, lits_a = _inside(found_b, bs, be), _inside(found_a, as_, ae)
        if not lits_b and not lits_a:
            continue
        reason = _judge(policy, [value_of(before, lit, fam) for lit in lits_b],
                        [value_of(after, lit, fam) for lit in lits_a],
                        _code(before, lits_b, bs, be), _code(after, lits_a, as_, ae))
        if reason:
            return reason
    return None


def apply_edits(text: str, edits) -> str:
    """Replace each (start, end, value) span; spans must not overlap."""
    out, last = [], 0
    for start, end, value in sorted(edits):
        if start < last:
            continue
        out.append(text[last:start])
        out.append(value)
        last = end
    out.append(text[last:])
    return "".join(out)


def disjoint(edits) -> list:
    """The earliest of any overlapping edits (the longer first on a tie)."""
    out, last = [], -1
    for start, end, value in sorted(edits, key=lambda e: (e[0], -e[1])):
        if start >= last:
            out.append((start, end, value))
            last = end
    return out
