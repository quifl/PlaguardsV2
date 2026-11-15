"""Sequential variable tracking.

Walks assignments in source order, keeping each variable's current known
literal value, so reassignment chains resolve correctly:

    $dom = "example.invalid"
    $dom = "malicious." + $dom     ->  malicious.example.invalid

Everything is evaluated by PlagEval, which folds literals through pure
string/array operations only - nothing is executed.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from . import PlagBinding, PlagEval, PlagScan
from .PlagEval import UNKNOWN, evaluate, expand_double_quoted

MAX_STATEMENTS = 5000

_ASSIGN_RE = re.compile(r"^\s*\$(?:\{(?P<braced>[^}]*)\}|(?P<plain>[A-Za-z_][A-Za-z0-9_]*))\s*=(?!=)\s*(?P<expr>.+)$",
                        re.DOTALL)

# [Array]::Reverse($x) mutates its argument in place and returns nothing, so
# it has to be handled as a statement rather than as an expression value.
_ARRAY_REVERSE_RE = re.compile(
    r"^\s*\[(?:System\.)?Array\]::Reverse\(\s*\$(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\)\s*$",
    re.IGNORECASE,
)


@dataclass
class TraceResult:
    variables: dict = field(default_factory=dict)
    revealed_strings: list = field(default_factory=list)


def split_statements(text: str) -> list[str]:
    """The non-empty statements, stripped. See scan_statements for the form
    that keeps enough detail to put the text back together."""
    return [stripped for stripped, _sep in scan_statements(text) if stripped]


_STATEMENT_STOP_RE = re.compile(r"['\"(\[{)\]};\n]")


def scan_statements(text: str) -> list[tuple[str, str]]:
    """Split on ';' and newlines, but only at top level - separators inside
    quotes, brackets, parens or braces don't split.

    Returns `(stripped_statement, separator)` pairs, empty statements
    included, so a caller that rewrites statements can rejoin them with the
    script's own line structure rather than flattening it.
    """
    statements: list[tuple[str, str]] = []
    buf = []
    depth = 0
    i, n = 0, len(text)
    while i < n:
        # Copy ordinary text in one slice up to the next character that matters.
        stop = _STATEMENT_STOP_RE.search(text, i)
        if stop is None:
            buf.append(text[i:])
            break
        k = stop.start()
        if k > i:
            buf.append(text[i:k])
        c = text[k]
        if c in ("'", '"'):
            end = PlagScan.literal_end(text, k)
            buf.append(text[k:end])
            i = end
            continue
        if c in "([{":
            depth += 1
            buf.append(c)
        elif c in ")]}":
            depth = max(0, depth - 1)
            buf.append(c)
        elif depth == 0:
            statements.append(("".join(buf).strip(), c))
            buf = []
        else:
            buf.append(c)
        i = k + 1

    if buf:
        statements.append(("".join(buf).strip(), ""))
    return statements


def walk(text: str, initial: dict | None = None, effects: dict | None = None):
    """Step through the statements, keeping variable state as the script
    would, starting from `initial` (the caller's variables, for a script
    that runs in its caller's scope).

    Yields `(statement, name, value, variables, separator)` per statement:
    `name`/`value` are set for an assignment we could resolve and None
    otherwise, `variables` is the state *after* the statement, and
    `separator` is the ';' or newline that followed it. Shared with PlagFold
    so the readable script and the resolved-variables table can never
    disagree about what a value was at a given point.
    """
    if PlagEval.is_extended():
        yield from _walk_extended(text, initial, effects)
        return
    variables: dict = dict(initial) if initial else {}

    for statement, separator in scan_statements(text)[:MAX_STATEMENTS]:
        if not statement:
            yield statement, None, None, variables, separator
            continue
        rev = _ARRAY_REVERSE_RE.match(statement)
        if rev:
            # An in-place mutation: no assignment, but the value changes.
            name = rev.group("name")
            current = variables.get(name)
            if isinstance(current, list):
                variables[name] = list(reversed(current))
            elif isinstance(current, str):
                variables[name] = current[::-1]
            yield statement, None, None, variables, separator
            continue

        m = _ASSIGN_RE.match(statement)
        if m:
            name = m.group("braced") if m.group("braced") is not None else m.group("plain")
            value = evaluate(m.group("expr"), variables)
            if value is UNKNOWN:
                # Reassigned to something we can't follow - the old value is
                # no longer valid, so forget it rather than reporting stale data.
                variables.pop(name, None)
                yield statement, None, None, variables, separator
            else:
                variables[name] = value
                yield statement, name, value, variables, separator
            continue

        yield statement, None, None, variables, separator


def trace(text: str, initial: dict | None = None, effects: dict | None = None) -> TraceResult:
    """Resolve as many variables as possible, and collect any fully
    resolved double-quoted strings (these often contain the payload's real
    output, e.g. a Write-Host summary listing every C2 value)."""
    result = TraceResult()
    variables: dict = dict(initial) if initial else {}

    for statement, name, _value, variables, _sep in walk(text, initial, effects):
        if name is None and not _ASSIGN_RE.match(statement) \
                and not _ARRAY_REVERSE_RE.match(statement):
            _collect_revealed(statement, variables, result)

    display = getattr(variables, "display", {})
    result.variables = {
        display.get(k, k): v for k, v in variables.items()
        if isinstance(v, str) and v.strip()
    }
    return result


_DQ_BODY_RE = re.compile(r'"((?:[^"`]|`.)*)"')


def _collect_revealed(statement: str, variables: dict, result: TraceResult) -> None:
    """Pull out double-quoted strings in non-assignment statements whose
    interpolations we can fully resolve."""
    for m in _DQ_BODY_RE.finditer(statement):
        if "$" not in m.group(1):
            continue
        expanded = expand_double_quoted(m.group(1), variables)
        if expanded is UNKNOWN or not isinstance(expanded, str):
            continue
        if expanded.strip() and expanded not in result.revealed_strings:
            result.revealed_strings.append(expanded)


def enrichment_text(result: TraceResult, skip=frozenset()) -> str:
    """Flatten resolved values into a plain block of text that PlagGrep can
    scan, so resolved IOCs surface as real findings.

    A resolved value is often still a stage - a Base64 blob, or a list of
    character codes. Those are decoded here too: without it a script whose
    only indicator lives one layer down reports no findings at all, even
    though the dashboard was already showing the plaintext.
    """
    from . import PlagEncode

    parts = []
    # Looking for a stage in a value costs in proportion to its length. A script that
    # appends to a variable on every line has thousands of values, each longer than the
    # last, so the search has a budget, and skips a value made of a few characters
    # repeated; a value is still always scanned as text.
    budget = ENRICHMENT_DECODE_CHARS
    for name, value in result.variables.items():
        if (name.lower(), value) in skip:
            continue            # a piece of a value the script builds (PlagIngredients): not scanned as a value
        parts.append(f"{name} = {value}")
        if budget <= 0 or len(set(str(value))) < MIN_PAYLOAD_SYMBOLS:
            continue
        budget -= len(str(value))
        payload = PlagEncode.decode_payload(str(value))
        if payload:
            parts.append(payload[1])

    for revealed in result.revealed_strings:
        parts.append(revealed)
        if budget <= 0 or len(set(revealed)) < MIN_PAYLOAD_SYMBOLS:
            continue
        budget -= len(revealed)
        payload = PlagEncode.decode_payload(revealed)
        if payload:
            parts.append(payload[1])
    return "\n".join(parts)


# Characters of variable values enrichment_text may search for encoded stages, and the
# fewest different characters a value needs to be one.
ENRICHMENT_DECODE_CHARS = 250_000
MIN_PAYLOAD_SYMBOLS = 8


# ---- the walk of the layered pipeline ---------------------------------------------------------------
# The same statements, but every write form changes the state the way PowerShell would (or forgets the
# variable), names compare case-insensitively, and nothing is carried across what it cannot see: code a
# statement runs (Invoke-Expression, dot-sourcing), a layer taken out of a statement, a block that may
# run again. The state is keyed by lower-case name; `display` keeps the spelling last written.

_COMPOUND_RE = re.compile(
    r"^\s*\$(?:\{(?P<braced>[^}]*)\}|(?P<plain>[A-Za-z_][A-Za-z0-9_]*))\s*(?P<op>[+\-*/%])=(?!=)\s*(?P<expr>.+)$", re.DOTALL)
_STEP_STATEMENT_RE = re.compile(
    r"^\s*(?:(?P<pre>\+\+|--)\s*\$(?:\{(?P<b1>[^}]*)\}|(?P<p1>[A-Za-z_][A-Za-z0-9_]*))"
    r"|\$(?:\{(?P<b2>[^}]*)\}|(?P<p2>[A-Za-z_][A-Za-z0-9_]*))\s*(?P<post>\+\+|--))\s*$")
_INT_MIN, _INT_MAX = -(1 << 31), (1 << 31) - 1


class State(dict):
    """The variables known at a point in a script: lower-case name -> value."""

    def __init__(self, analysis, initial=None, display=None):
        super().__init__()
        self.analysis = analysis
        self.display = dict(display or {})
        self._steady: dict = {}             # kept as the state changes: asked for at every statement with a block
        for name, value in (initial or {}).items():
            self[name] = value

    def __setitem__(self, name, value):
        super().__setitem__(name, value)
        if self.analysis.steady(name, isinstance(value, str)):
            self._steady[name] = value
        else:
            self._steady.pop(name, None)

    def inside_blocks(self) -> dict:
        """The part of the state a brace block may be folded with. A block can run later or again (a function, a
        loop), so only a variable nothing else writes counts: one static write, never bound as a parameter."""
        return self._steady

    def forget(self, name: str) -> None:
        self.pop(name, None)
        self.display.pop(name, None)
        self._steady.pop(name, None)

    def clear(self) -> None:
        super().clear()
        self._steady.clear()


def _spelling(m, *groups):
    for group in groups:
        value = m.group(group)
        if value is not None:
            return value
    return ""


def _walk_extended(text: str, initial, effects):
    statements = scan_statements(text)
    analysis = PlagBinding.analyze_text(text, MAX_STATEMENTS)
    state = State(analysis, {PlagBinding.normalize(k): v for k, v in (initial or {}).items()})
    for statement, separator in statements[:MAX_STATEMENTS]:
        if not statement:
            yield statement, None, None, state, separator
            continue
        rev = _ARRAY_REVERSE_RE.match(statement)
        if rev:
            # An in-place mutation: no assignment, but the value changes.
            key = PlagBinding.normalize(rev.group("name"))
            current = state.get(key)
            if isinstance(current, list):
                state[key] = list(reversed(current))
            elif isinstance(current, str):
                state[key] = current[::-1]
            yield statement, None, None, state, separator
            continue

        writes = PlagBinding.writes_in(statement)
        head = _ASSIGN_RE.match(statement)
        first = statement[0]
        compound = _COMPOUND_RE.match(statement) if head is None and first == "$" else None
        step = _STEP_STATEMENT_RE.match(statement) if head is None and compound is None and first in "$+-" else None
        spelling, key = "", None
        if head:
            spelling = _spelling(head, "braced", "plain")
        elif compound:
            spelling = _spelling(compound, "braced", "plain")
        elif step:
            spelling = _spelling(step, "b1", "p1", "b2", "p2")
        if head or compound or step:
            key = PlagBinding.normalize(spelling)

        # What this statement changes besides its own target is not followed: those variables are forgotten.
        # A layer it runs writes what that layer writes; code it runs that nobody can read may write anything.
        extra, opaque = PlagBinding.resolve(writes, effects)
        sites = writes.sites
        if len(sites) == 1 and sites[0][0] == key and not extra:
            others, own = (), 1                         # the usual statement: one write, its own
        else:
            others, own = set(extra), 0
            for name, _at, kind in sites:
                if name == key:
                    own += 1
                elif not (kind == "call" and isinstance(state.get(name), str)):     # no method changes a string in place
                    others.add(name)
        if opaque or writes.wild:
            state.clear()
            state.display.clear()
        else:
            for other in others:
                state.forget(other)

        value = UNKNOWN
        if key is not None and own == 1 and not others and not (opaque or writes.wild):
            if head:
                value = evaluate(head.group("expr"), state)
            elif compound:
                value = evaluate(f"${{{key}}} {compound.group('op')} ({compound.group('expr')})", state)
            else:
                current = state.get(key)
                if isinstance(current, int) and not isinstance(current, bool):
                    nudged = current + (1 if (step.group("pre") or step.group("post")) == "++" else -1)
                    value = nudged if _INT_MIN <= nudged <= _INT_MAX else UNKNOWN
        if key is None:
            yield statement, None, None, state, separator
        elif value is UNKNOWN:
            state.forget(key)
            yield statement, None, None, state, separator
        else:
            state[key] = value
            state.display[key] = spelling
            yield statement, spelling, value, state, separator
