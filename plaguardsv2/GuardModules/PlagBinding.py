"""Where a PowerShell variable is written, and where a name is a binding rather than a value.

Putting a variable's value in place of `$name` is sound only when nothing but its one static assignment
ever changes it. This module reads the write forms of PowerShell (assignment, `+=` and the other compound
operators, `++`, `--`, loop variables, `param()` lists, `[ref]`, `-OutVariable`, index and member writes,
array mutators, `Set-Variable`) so that PlagTrace and the propagation pass can tell a name that is safe to
substitute from one that is not. Reading is by pattern over code with string contents blanked; a form it
does not know is a form it cannot vouch for, so anything unreadable counts against the name.

Nothing here evaluates anything.
"""
from __future__ import annotations

import contextlib
import contextvars
import re
from dataclasses import dataclass, field
from functools import lru_cache

from . import PlagScan

_SCOPES = r"(?:(?:global|script|local|private|using|variable):)?"
_NAME = r"(?P<n>\{[^}\n]*\}|\w+)"
# A write: `$x = `, `$x += `, and the same on an element or member (`$x[0] = `, `$x.p = `), which changes the object.
_ASSIGN_RE = re.compile(
    r"(?<![\w$.])\$" + _SCOPES + _NAME + r"(?P<tail>(?:\s*\[[^\]\n]*\]|\s*\.\s*\w+)*)\s*(?P<op>\?\?=|[+\-*/%]?=)(?![=~])")
# `$a, $b = 1, 2` writes both.
_MULTI_RE = re.compile(r"(?m)^\s*((?:\$" + _SCOPES + r"\w+\s*,\s*)+\$" + _SCOPES + r"\w+)\s*=(?!=)")
_VAR_IN_RE = re.compile(r"\$" + _SCOPES + _NAME)
_NAME_ALT = _NAME.replace("?P<n>", "?P<m>")
_STEP_RE = re.compile(r"(?<![\w$])\$" + _SCOPES + _NAME + r"\s*(?:\+\+|--)|(?:\+\+|--)\s*\$" + _SCOPES + _NAME_ALT)
# A write in the script or global scope: `$script:x = `, `$global:x += `, `$script:x[0] = `, `$global:n++`.
_OUTER_WRITE_RE = re.compile(
    r"(?<![\w$.])\$(?:script|global):" + _NAME + r"(?:\s*\[[^\]\n]*\]|\s*\.\s*\w+)*\s*(?:[+\-*/%]?=(?![=~])|\+\+|--)"
    r"|(?:\+\+|--)\s*\$(?:script|global):" + _NAME_ALT, re.IGNORECASE)
_FOREACH_RE = re.compile(r"\bforeach\s*\(\s*\$" + _SCOPES + _NAME + r"\s+in\b", re.IGNORECASE)
_PARAM_RE = re.compile(r"\b(?:param|function\s+[\w:.-]+|filter\s+[\w:.-]+)\s*\(", re.IGNORECASE)
_REF_RE = re.compile(r"\[ref\]\s*\$" + _SCOPES + _NAME, re.IGNORECASE)
_OUTVAR_RE = re.compile(r"(?<![\w-])-(?:out|error|warning|information|pipeline)?variable\s+\+?\$?(?P<n>\w+)|"
                        r"(?<![\w-])-(?:ov|ev|wv|iv|pv)\s+\+?\$?(?P<m>\w+)", re.IGNORECASE)
_VARIABLE_CMD_RE = re.compile(r"\b(?:set|new|remove|clear)-variable\b|(?<![\w$-])(?:sv|nv|rv|clv)\b|\bvariable:", re.IGNORECASE)
_ARRAY_MUTATOR_RE = re.compile(r"\[(?:system\.)?(?:array|buffer)\]\s*::\s*\w+\s*\(", re.IGNORECASE)
_METHOD_MUTATOR_RE = re.compile(
    r"\$" + _SCOPES + _NAME + r"\s*\.\s*(?:SetValue|Clear|Initialize|CopyTo|Add|AddRange|Insert|Remove|RemoveAt|"
    r"Reverse|Sort|Append|AppendLine|Push|Pop|Enqueue|Dequeue)\s*\(", re.IGNORECASE)
_OPAQUE_RE = re.compile(r"(?<![\w-])(?:iex|invoke-expression|invoke-command|icm)\b|(?m:^\s*\.\s+\S)|\bInvokeScript\b", re.IGNORECASE)
# Where a layer was taken out of this statement: the visible marker, the scheduler's sentinel, or a child token.
_CHILD_RE = re.compile(r"<<layer (\d+)>>|⟦[^⟧]*?(\d+)⟧|\x00CHILD[^\x00]*\x00")
_CHILD_ID_RE = re.compile(r"<<layer (\d+)>>")
# The commonest statement, as code_view shows it: a plain variable, `=`, and string literals or numbers joined by
# `+`. Nothing in it can be another write, a binding or hidden code, so the other patterns need not be tried.
_PLAIN_ASSIGN_RE = re.compile(r"\s*\$(\w+)[ \t]*=[ \t]*(?:''[ \t]*|\"\"[ \t]*|\d+[ \t]*)(?:\+[ \t]*(?:''[ \t]*|\"\"[ \t]*|\d+[ \t]*))*")
# Invoke-Expression handed a layer, or a layer piped into it: the code it runs is that layer, which can be read.
_LAYER = r"(?:<<layer \d+>>|⟦[^⟧]*⟧)"
_EXPLAINED_RE = re.compile(
    r"(?<![\w-])(?:iex|invoke-expression)\s*\(?\s*" + _LAYER + r"|" + _LAYER + r"\s*\)?\s*\|\s*(?:iex|invoke-expression)\b",
    re.IGNORECASE)
# Stages that start a new process and so cannot write the variables of the script that starts them.
# `Start-Job` and a remote `Invoke-Command` run their script block with a scope of its own.
NEW_PROCESS_EDGES = ("-EncodedCommand", "-Command", "Start-Job", "Invoke-Command (remote)")

MAX_CODE_VIEW = 2_000_000

# While the scheduler reads a layer: child layer id -> the variable names that layer may write in the script that
# runs it ("*" when it runs code of its own that is not shown). None outside a run: a layer's effects are unknown.
_CHILD_WRITES = contextvars.ContextVar("plaguards_child_writes", default=None)


@contextlib.contextmanager
def child_writes_scope(resolver):
    token = _CHILD_WRITES.set(resolver)
    try:
        yield
    finally:
        _CHILD_WRITES.reset(token)


def layer_effects(children, effects=None):
    """The names the layers `children` may write, or None when that is not known. `effects` ({id: names}) is used
    when given, else the resolver of the run in progress."""
    resolver = effects.get if effects is not None else _CHILD_WRITES.get()
    if resolver is None:
        return None
    names: set = set()
    for child in children:
        found = resolver(child)
        if found is None:
            return None
        names |= set(found)
    return names


def normalize(name: str) -> str:
    """The name PowerShell compares: case-folded, braces off."""
    if name.startswith("{") and name.endswith("}"):
        name = name[1:-1]
    return name.lower()


_QUOTE_RE = re.compile(r"['\"]")
_DQ_STOP_RE = re.compile(r'[`"$]')
_PAREN_RE = re.compile(r"[()]")
_MAX_VIEW_NESTING = 16


def code_view(text: str, nesting: int = 0) -> str:
    """`text` with the inside of every string blanked, except `$( )` blocks of double-quoted strings, which run.
    Jumps from quote to quote: a layer is read this way once per round."""
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        quote = _QUOTE_RE.search(text, i)
        if quote is None:
            out.append(text[i:])
            break
        k = quote.start()
        out.append(text[i:k])
        if text[k] == "'":
            j = k + 1
            while True:
                j = text.find("'", j)
                if j < 0:
                    j = n
                    break
                if j + 1 < n and text[j + 1] == "'":
                    j += 2
                    continue
                break
            out.append("''" + " " * max(0, j - k - 1))
            i = j + 1
            continue
        j, inner = k + 1, []
        while j < n:
            stop = _DQ_STOP_RE.search(text, j)
            if stop is None:
                j = n
                break
            j = stop.start()
            ch = text[j]
            if ch == "`":
                j += 2
            elif ch == '"':
                if j + 1 < n and text[j + 1] == '"':
                    j += 2
                    continue
                break
            elif j + 1 < n and text[j + 1] == "(":
                depth, close = 0, n
                for paren in _PAREN_RE.finditer(text, j + 1):
                    depth += 1 if paren.group() == "(" else -1
                    if depth == 0:
                        close = paren.start()
                        break
                if nesting < _MAX_VIEW_NESTING:
                    inner.append(" " + code_view(text[j + 2:close], nesting + 1) + " ")
                j = close + 1
            else:
                j += 1
        out.append('""' + "".join(inner))
        i = j + 1
    return "".join(out)


def _balanced(text: str, open_at: int) -> int:
    """Index just past the `)` that closes the `(` at `open_at` (the end of the text when it never closes)."""
    depth = 0
    for k in range(open_at, len(text)):
        if text[k] == "(":
            depth += 1
        elif text[k] == ")":
            depth -= 1
            if depth == 0:
                return k + 1
    return len(text)


@dataclass
class Writes:
    """What one statement does to variables."""
    # (name, offset, kind): kind is assign, compound, step, loop, mutate, ref, out, or call (a method that changes a
    # collection in place; it cannot change a string)
    sites: list = field(default_factory=list)
    bound: set = field(default_factory=set)         # parameters, loop variables, out-variables
    opaque: bool = False                            # runs code it does not show
    explained: bool = False                         # ... and every such command is handed a layer, which is that code
    wild: bool = False                              # writes a variable it does not name (Set-Variable ...)
    children: list = field(default_factory=list)    # layer ids taken out of this statement
    child_text: bool = False                        # a layer or child token is in this statement
    unnumbered: bool = False                        # ... one that has no id yet
    block: bool = False                             # has a brace block in its code: it may run later, or again
    outer: set = field(default_factory=set)         # names written in the script or global scope (`$script:x = ...`)

    @property
    def names(self) -> set:
        return {name for name, _at, _kind in self.sites}

    @property
    def calls(self) -> set:
        """Names only ever touched here by an in-place method call."""
        return {name for name, _at, kind in self.sites if kind == "call"} - {n for n, _at, k in self.sites if k != "call"}


@lru_cache(maxsize=16384)
def writes_in(statement: str) -> Writes:
    """The write sites of one statement or block, read from its code. Each pattern is tried only when a
    character it needs is there: most statements are one plain assignment."""
    w = Writes()
    if len(statement) > MAX_CODE_VIEW:
        w.opaque = w.wild = True
        return w
    code = code_view(statement)
    plain = _PLAIN_ASSIGN_RE.fullmatch(code)
    if plain is not None:                               # `$name = 'text' + 'more'`: one write and nothing else
        w.sites.append((plain.group(1).lower(), plain.start(1) - 1, "assign"))
        return w
    low = code.lower()
    w.block = "{" in code
    if "=" in code:
        for m in _ASSIGN_RE.finditer(code):
            kind = "mutate" if m.group("tail") else "compound" if m.group("op") not in ("=", "??=") else "assign"
            w.sites.append((normalize(m.group("n")), m.start(), kind))
        if "," in code:
            for m in _MULTI_RE.finditer(code):
                for v in _VAR_IN_RE.finditer(m.group(1)):
                    w.sites.append((normalize(v.group("n")), m.start(), "assign"))
    if "++" in code or "--" in code:
        for m in _STEP_RE.finditer(code):
            w.sites.append((normalize(m.group("n") or m.group("m")), m.start(), "step"))
    if "script:" in low or "global:" in low:
        # A function that writes `$script:x` changes it for whoever called it: the name is not tracked.
        for m in _OUTER_WRITE_RE.finditer(code):
            w.outer.add(normalize(m.group("n") or m.group("m")))
    if "foreach" in low:
        for m in _FOREACH_RE.finditer(code):
            name = normalize(m.group("n"))
            w.sites.append((name, m.start(), "loop"))
            w.bound.add(name)
    if "[ref]" in low:
        for m in _REF_RE.finditer(code):
            w.sites.append((normalize(m.group("n")), m.start(), "ref"))
    if "variable" in low or "v " in low:
        for m in _OUTVAR_RE.finditer(code):
            name = normalize(m.group("n") or m.group("m"))
            w.sites.append((name, m.start(), "out"))
            w.bound.add(name)
    if "param" in low or "function" in low or "filter" in low:
        for m in _PARAM_RE.finditer(code):
            close = _balanced(code, m.end() - 1)
            for v in _VAR_IN_RE.finditer(code, m.end(), close):
                w.bound.add(normalize(v.group("n")))
    if "(" in code:
        if "." in code:
            for m in _METHOD_MUTATOR_RE.finditer(code):
                w.sites.append((normalize(m.group("n")), m.start(), "call"))
        if "::" in code:
            for m in _ARRAY_MUTATOR_RE.finditer(code):
                close = _balanced(code, m.end() - 1)
                for v in _VAR_IN_RE.finditer(code, m.end(), close):
                    w.sites.append((normalize(v.group("n")), m.start(), "mutate"))
    if _VARIABLE_CMD_RE.search(code):
        w.wild = True
    hidden = len(_OPAQUE_RE.findall(code))
    if hidden:
        w.opaque = True
        w.explained = hidden == len(_EXPLAINED_RE.findall(code))
    if "<<layer" in statement or "⟦" in statement or "\x00CHILD" in statement:
        for m in _CHILD_RE.finditer(statement):
            w.child_text = True
            if m.group(1) or m.group(2):
                w.children.append(int(m.group(1) or m.group(2)))
            else:
                w.unnumbered = True
    return w


_NOTHING: frozenset = frozenset()


def resolve(w: Writes, effects=None) -> tuple[set, bool]:
    """(names a statement writes besides the ones it shows, does it still run code nobody can read).

    A statement that holds a layer runs that layer: its writes are the layer's, when they are known. An
    Invoke-Expression whose whole argument is a layer is explained by it. Anything else that runs hidden
    code, and any layer whose effects are unknown, leaves the statement opaque."""
    if not w.child_text and not w.opaque:
        return _NOTHING, False                      # the usual statement
    opaque = w.opaque and not w.explained
    extra: set = set()
    if w.child_text:
        known = None if w.unnumbered else layer_effects(w.children, effects)
        if known is None or "*" in known:
            opaque = True
        else:
            extra = known
    elif w.opaque and w.explained:
        opaque = True               # an explained form with no layer in it cannot be
    return extra, opaque


@dataclass
class Analysis:
    """The writes of a whole artifact, by name."""
    counts: dict = field(default_factory=dict)      # name -> number of write sites
    nested: set = field(default_factory=set)        # written somewhere other than the head of a top-level statement
    bound: set = field(default_factory=set)
    complete: bool = True                           # False: not every statement was read, so no name is vouched for
    wild: bool = False                              # something writes variables by a name this reading cannot see
    opaque: list = field(default_factory=list)      # (start, end) of the statements that run code they do not show
    heads: set = field(default_factory=set)         # where each top-level statement starts
    called: set = field(default_factory=set)        # names an in-place method is called on (.Add, .Reverse, ...)
    outer: set = field(default_factory=set)         # names written in the script or global scope somewhere
    # Some statement changes an object in place through a name that was bound (a parameter, a loop variable): the
    # object may be one another name holds, so no array or table is believed in this artifact.
    alias_writes: bool = False

    def stable(self, name: str, text_value: bool = True) -> bool:
        """Exactly one write, at the head of a top-level statement, and the name is never bound. An in-place
        method call counts against a collection (`text_value` False), never against a string, which cannot change."""
        return self.steady(normalize(name), text_value)

    def steady(self, name: str, text_value: bool = True) -> bool:
        """`stable` for a name that is already normalised."""
        return (self.complete and not self.wild and self.counts.get(name, 0) == 1
                and name not in self.nested and name not in self.bound
                and (text_value or name not in self.called))

    def blocked(self, written_at: int, read_at: int) -> bool:
        """Does code the text does not show run between a write and a read? A statement that runs hidden code
        (Invoke-Expression, dot-sourcing) may set any variable, so a read after it is not the written value;
        a read inside that statement, as its argument, is."""
        return any(written_at <= start < read_at and not read_at < end for start, end in self.opaque)


def statement_spans(text: str, limit: int = 20000) -> list[tuple[int, int]]:
    """The top-level statements as (start, end): split at `;` and line breaks outside brackets and strings."""
    spans: list[tuple[int, int]] = []
    depth, begin, i, n = 0, 0, 0, len(text)
    while i < n and len(spans) < limit:
        stop = _SPAN_STOP_RE.search(text, i)
        if stop is None:
            break
        k = stop.start()
        c = text[k]
        if c in "'\"":
            i = PlagScan.literal_end(text, k)
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth = max(0, depth - 1)
        elif depth == 0:
            if text[begin:k].strip():
                spans.append((begin, k))
            begin = k + 1
        i = k + 1
    if len(spans) < limit and text[begin:].strip():
        spans.append((begin, n))
    return spans


_SPAN_STOP_RE = re.compile(r"['\"(\[{)\]};\n]")
MAX_STATEMENTS = 5000


def analyze_text(text: str, limit: int = MAX_STATEMENTS) -> Analysis:
    """The writes of an artifact's top-level statements. Past `limit` statements the reading stops and no name
    is vouched for. Read once per text: every round of a layer asks, and most rounds change little."""
    return _analyze(text, limit, _CHILD_WRITES.get())


@lru_cache(maxsize=4)
def _analyze(text: str, limit: int, _resolver) -> Analysis:
    result = Analysis()
    spans = statement_spans(text, limit + 1)
    if len(spans) > limit:
        result.complete = False
        spans = spans[:limit]
    for start, end in spans:
        statement = text[start:end]
        w = writes_in(statement)
        lead = len(statement) - len(statement.lstrip())
        result.heads.add(start + lead)
        result.wild = result.wild or w.wild
        result.outer |= w.outer
        if w.bound and any(kind in ("mutate", "call", "ref") and name in w.bound for name, _at, kind in w.sites):
            result.alias_writes = True
        extra, opaque = resolve(w)
        if opaque:
            result.opaque.append((start + lead, end))
        for name in extra:                      # what a layer run by this statement writes
            result.counts[name] = result.counts.get(name, 0) + 1
            result.nested.add(name)
        for name, offset, kind in w.sites:
            if kind == "call":
                result.called.add(name)
                continue
            result.counts[name] = result.counts.get(name, 0) + 1
            if not (kind == "assign" and offset <= lead):
                result.nested.add(name)
        result.bound |= w.bound
    return result


def child_ids(statement: str) -> list[int]:
    return [int(m.group(1)) for m in _CHILD_ID_RE.finditer(statement)]
