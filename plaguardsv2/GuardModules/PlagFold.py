"""Folds PowerShell expressions in-place using the static evaluator.

PlagEval already knows how to reduce a literal expression to its value, but
it was only ever asked about assignment right-hand sides, so the readable
script still showed the original noise. These passes push the same evaluator
over the text itself: parenthesised groups, `$(...)` subexpressions inside
double-quoted strings, and whole assignments.

Static like everything else here - the evaluator only folds literals through
pure string and array operations, and anything outside that subset comes back
Unknown and is left exactly as written.
"""
from __future__ import annotations

import bisect
import re

from . import PlagBinding, PlagEval

# A group has to look like it might reduce to something before it is worth
# handing to the evaluator; this keeps the pass off ordinary code.
MAX_GROUP_LEN = 20_000


_CONTROL_ESCAPES = {"\n": "`n", "\r": "`r", "\t": "`t", "\0": "`0", "\a": "`a", "\b": "`b"}


def _as_literal(value: str) -> str:
    """Render a resolved value as a PowerShell literal.

    Single-quoted where possible, since that is the form that cannot
    interpolate. A value carrying newlines or tabs has to be double-quoted
    with backtick escapes instead - writing the raw control character would
    silently change the script's line structure.
    """
    if not any(c in value for c in _CONTROL_ESCAPES):
        return "'" + value.replace("'", "''") + "'"

    out = value.replace("`", "``").replace('"', '`"').replace("$", "`$")
    for char, escape in _CONTROL_ESCAPES.items():
        out = out.replace(char, escape)
    return '"' + out + '"'


# `$name` and `$scope:name` need no braces; `${a b}` does.
_PLAIN_NAME_RE = re.compile(r"(?:[A-Za-z_]\w*:)?[A-Za-z_]\w*")


def _is_char(value) -> bool:
    """A [char]: written as a string literal it would be a String, which PowerShell reads differently
    (`[char]118 -eq 118` is True, `'v' -eq 118` is False; `5 + [char]49` is 54, `5 + '1'` is 6)."""
    return isinstance(value, PlagEval.Char)


def _string_spans(text: str) -> list[tuple[int, int]]:
    """Character ranges covered by string literals, so the scanners can stay
    out of them."""
    spans: list[tuple[int, int]] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch not in "'\"":
            i += 1
            continue
        start = i
        quote = ch
        i += 1
        while i < n:
            if quote == '"' and text[i] == "`":
                i += 2
                continue
            if text[i] == quote:
                if quote == "'" and i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                i += 1
                break
            i += 1
        spans.append((start, i))
    return spans


def _in_spans(index: int, spans: list[tuple[int, int]]) -> bool:
    # Spans are sorted and disjoint, so only the last one starting at or before
    # `index` can hold it; a linear scan made large scripts quadratic.
    k = bisect.bisect_right(spans, (index, float("inf"))) - 1
    return k >= 0 and spans[k][0] <= index < spans[k][1]


# A string literal (skipped whole), or a parenthesis outside one.
_PAREN_TOKEN_RE = re.compile(
    r"'[^']*+(?:''[^']*+)*+(?:'|\Z)|\"(?:[^\"`]++|`[\s\S]|\"\"|`\Z)*+(?:\"|\Z)|(?P<open>\()|(?P<close>\))")

# The most text one fold pass may read looking for the ends of groups; a run of
# unmatched parentheses would otherwise be read to the end from each of them.
MAX_SCAN_BUDGET = 16_000_000


def _code_parens(text: str) -> tuple[list[int], dict[int, int]]:
    """Every `(` outside a string literal, and where its group ends (just past
    the `)`), found in one pass. A `(` with no closing one is not a key."""
    starts: list[int] = []
    pairs: dict[int, int] = {}
    stack: list[int] = []
    for m in _PAREN_TOKEN_RE.finditer(text):
        kind = m.lastgroup
        if kind == "open":
            starts.append(m.start())
            stack.append(m.start())
        elif kind == "close" and stack:
            pairs[stack.pop()] = m.end()
    return starts, pairs


def _match_paren(text: str, open_at: int, limit: int | None = None) -> int | None:
    """Index just past the ')' closing the '(' at `open_at`, ignoring
    parentheses that appear inside string literals. With `limit`, no further
    than that many characters past `open_at` are read (None if it does not close by then)."""
    depth = 0
    i = open_at
    n = len(text) if limit is None else min(len(text), open_at + limit + 1)
    while i < n:
        ch = text[i]
        if ch in "'\"":
            quote = ch
            i += 1
            while i < n:
                if quote == '"' and text[i] == "`":
                    i += 2
                    continue
                if text[i] == quote:
                    i += 1
                    break
                i += 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return None


def _tail_head(tail: list, need: int) -> str:
    """The first `need` characters of the rewritten rest of the text, which
    `fold_expressions` keeps as a stack of pieces (leftmost last)."""
    out, got = [], 0
    for piece in reversed(tail):
        out.append(piece[:need - got])
        got += len(out[-1])
        if got >= need:
            break
    return "".join(out)


def _tail_drop(tail: list, count: int) -> None:
    while count > 0 and tail:
        piece = tail[-1]
        if len(piece) <= count:
            count -= len(piece)
            tail.pop()
        else:
            tail[-1] = piece[count:]
            count = 0


def fold_expressions(text: str, variables: dict | None = None):
    """Replace parenthesised groups that reduce to a string with that string.

    Works right-to-left so an outer group is rewritten before the offsets of
    anything before it can shift. `variables` lets a caller supply what each
    name held at this point in the script; with none, only wholly literal
    groups fold.

    The rewritten rest of the text is kept in pieces rather than rebuilt after
    every fold, which made a long script quadratic: a group is read from the
    current text through a window that grows only as far as the group needs.
    """
    variables = variables or {}
    starts, pairs = _code_parens(text)

    folded = 0
    scanned = 0
    boundary = len(text)        # text[:boundary] is still the input; the rest is `tail`
    tail: list[str] = []
    for start in reversed(starts):
        end_input = pairs.get(start)
        if end_input is None:
            continue            # never closed: no fold can close it
        if end_input <= boundary:
            # Nothing inside it has been folded, so the group is what the input says.
            if end_input - start > MAX_GROUP_LEN:
                continue
            end_rel = end_input - start
            window = text[start:end_input]
        else:
            window_len, end_rel = 256, None
            while True:
                window = text[start:min(boundary, start + window_len)]
                if len(window) < window_len and tail:
                    window += _tail_head(tail, window_len - len(window))
                end_rel = _match_paren(window, 0)
                scanned += len(window)
                if end_rel is not None or len(window) < window_len or window_len > MAX_GROUP_LEN:
                    break
                window_len = min(window_len * 8, MAX_GROUP_LEN + 2)
            if end_rel is None or end_rel > MAX_GROUP_LEN:
                continue
            if scanned > MAX_SCAN_BUDGET:
                break
        # A group glued to a name, cast or dot is an argument list; folding it would
        # leave `GetString'abc'`. `Write-Host (expr)` has a space, so it still folds.
        prev = text[start - 1] if start else ""
        if prev.isalnum() or prev in "]._":
            continue
        # `@(...)` is an array literal - hand the evaluator the `@` too.
        at = start - 1 if start and prev == "@" else start
        inner = ("@" if at < start else "") + window[:end_rel]
        value = PlagEval.evaluate(inner, variables)
        if not isinstance(value, str) or not value or _is_char(value):
            continue
        literal = _as_literal(value)
        if literal == inner:
            continue
        end = start + end_rel
        if end > boundary:
            _tail_drop(tail, end - boundary)
        else:
            tail.append(text[end:boundary])
        tail.append(literal)
        boundary = at
        folded += 1

    if not folded:
        return text, False, ""
    return text[:boundary] + "".join(reversed(tail)), True, f"{folded} expression(s)"


_SUBEXPR_RE = re.compile(r"\$\(")


def fold_subexpressions(text: str):
    """Collapse `$(...)` inside double-quoted strings to its value.

    `"$([char](72))$([char](105))"` is a common way to spell a string one
    character at a time without ever writing the characters down.
    """
    folded = 0
    i = 0
    pieces: list[str] = []      # the finished text before `i`; the input is unchanged from `i` on
    done = 0
    scanned = 0
    while True:
        match = _SUBEXPR_RE.search(text, i)
        if match is None:
            break
        open_at = match.end() - 1
        end = _match_paren(text, open_at, MAX_GROUP_LEN)
        scanned += (end if end is not None else min(len(text), open_at + MAX_GROUP_LEN + 1)) - open_at
        if scanned > MAX_SCAN_BUDGET:
            break
        if end is None or end - open_at > MAX_GROUP_LEN:
            i = match.end()
            continue
        value = PlagEval.evaluate(text[open_at:end], {})
        if not isinstance(value, str):
            i = match.end()
            continue
        # Inside a double-quoted string the value is spliced in as-is; a `"`
        # or a backtick would break out of it, so those are escaped.
        inline = value.replace("`", "``").replace('"', '`"').replace("$", "`$")
        pieces.append(text[done:match.start()])
        pieces.append(inline)
        done = i = end
        folded += 1

    if not folded:
        return text, False, ""
    pieces.append(text[done:])
    return "".join(pieces), True, f"{folded} subexpression(s)"


def fold_assignments(text: str):
    """Rewrite each statement with what it actually resolves to.

    An assignment whose expression reduces becomes `$x = '<value>'`, and any
    other statement has its parenthesised arguments folded against the
    variables in scope at that point - so a final `Write-Host` shows the line
    the script would really have printed.

    This is what turns a chain of reassignments into something an analyst can
    read straight down the page.

    The walk comes from PlagTrace rather than being reimplemented here: it
    models in-place mutations like `[Array]::Reverse($x)` that a plain
    assignment scan would miss, and missing one would mean folding a *wrong*
    value into the readable script.
    """
    from . import PlagTrace

    rewritten: list[str] = []
    folded = 0

    extended = PlagEval.is_extended()
    for statement, name, value, variables, separator in PlagTrace.walk(text):
        replacement = statement
        if name is not None and isinstance(value, str) and value:
            target = f"${name}" if not extended or _PLAIN_NAME_RE.fullmatch(name) else f"${{{name}}}"
            # A character stays a character: `[char]'i'`, not the string `'i'`.
            rebuilt = f"{target} = {'[char]' if _is_char(value) else ''}{_as_literal(str(value))}"
            if rebuilt != statement:
                replacement, folded = rebuilt, folded + 1
        elif name is None and statement:
            # Not an assignment - but its arguments may still reduce now that
            # the variables around it are known. A statement with a block in it may run
            # later or again, so it is folded with the variables nothing else writes.
            known = variables.inside_blocks() if extended and PlagBinding.writes_in(statement).block else variables
            reduced, changed, _detail = fold_expressions(statement, known)
            if changed:
                replacement, folded = reduced, folded + 1
        # The script's own separators go back in: rejoining with newlines would
        # silently reformat the source the report shows beside the prettified one.
        rewritten.append(replacement + separator)

    if not folded:
        return text, False, ""
    return "".join(rewritten), True, f"{folded} statement(s)"
