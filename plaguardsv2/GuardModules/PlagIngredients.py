"""The pieces a script builds an indicator from are not indicators.

A layer's readable text still holds the literals a value was assembled from: the halves of a split URL kept
in two variables, the stages of a string that grows by `+=`, the elements of a joined array, and the operands
of a construction that could not be resolved (`'http://t4' + $x`). Scanned as they stand they give
`http://cdn.examp`, `le.invalid`, `http://t4`: values the script never uses, which were reported and looked up.

`mask()` returns the layer's text with those pieces blanked for the indicator scan (offsets kept):

- an operand of an unresolved `+`, `&`, join, concat or format has the host-shaped run at each joined edge
  blanked: what touches the seam is unfinished. A run that ends in a known top-level domain on the right edge
  is taken as whole (`'http://c2.example.com' + $path`), and a left edge that starts with a dot is a label
  boundary. The rest of the literal is scanned as before;
- a variable that is assigned one literal and only ever read as such an operand is treated the same way;
- a literal assigned to a variable that the layer read when it arrived and that nothing reads any more (its uses
  were folded away), whose text sits inside a longer literal of the same layer, is blanked whole: the longer one
  is what the script built from it. A variable that was never read keeps its value: it is no piece of anything;
- in a batch file, a `set` value that still holds an unexpanded variable, and the value of a variable that is
  only ever expanded inside other `set` statements.

What only the blanked edges would have yielded comes back as `partial`: PlagEngine lists those under the
suppressed fragments instead of the findings, and they are never looked up. Nothing here is executed.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from . import PlagBinding, PlagBindingScripts, PlagGrep, PlagLiteral
from .PlagArtifact import Lang
from .PlagLiteral import JS, PS, VBS

NETWORK_TYPES = frozenset({"url", "domain", "email", "ip", "ip_port", "ipv6_port"})
MAX_CANDIDATES = 2000
MAX_CONTAIN_WORK = 50_000_000
# Characters of join-like argument lists one layer may have read, and how far one list is followed.
MAX_LIST_WORK = 4_000_000
MAX_LIST_SPAN = 65_536
MIN_PIECE = 3
_RUN_HEAD_RE = re.compile(r"[A-Za-z0-9_%-][A-Za-z0-9._%-]*")
_RUN_TAIL_RE = re.compile(r"[A-Za-z0-9._%-]+$")


@dataclass
class Masked:
    text: str
    hidden: set = field(default_factory=set)        # (variable name, value) kept out of the resolved-values scan
    partial: set = field(default_factory=set)       # (type, value lower-cased) only an unfinished edge yields


def _whole_host(run: str) -> bool:
    """`c2.example.com`: a dotted name that ends in a known top-level domain is taken as finished."""
    labels = run.split(".")
    return len(labels) >= 2 and all(labels) and labels[-1].lower() in PlagGrep.COMMON_TLDS


def _edges(text: str, lo: int, hi: int, left: bool, right: bool) -> list:
    """The spans of the literal body [lo, hi) that touch a joined edge and may be the middle of a value."""
    body, out = text[lo:hi], []
    if left:
        m = _RUN_HEAD_RE.match(body)
        if m:
            out.append((lo, lo + m.end()))
    if right:
        m = _RUN_TAIL_RE.search(body)
        if m and not _whole_host(m.group(0)):
            out.append((lo + m.start(), hi))
    return out


# ---- what each language calls an operand ------------------------------------------------------------

@dataclass(frozen=True)
class _Family:
    fam: str
    ops: str                    # binary operators that join text
    head: re.Pattern            # a statement that starts `name =` (or `+=`), up to the value
    token: re.Pattern           # every use of a variable name, group "n"
    lists: tuple                # (pattern, where the list is, operands to skip, every operand joined on both sides)
    fold_case: bool = True
    skip_space: str = " \t"
    # Where an operator may touch a literal (on the skeleton, where a quote only ever opens or closes one): a
    # closing quote and the operator, and the operator (or `+=`) and an opening quote. `_seams` has the last word.
    seam_after: re.Pattern = re.compile(r"['\"][ \t\r\n]*\+")
    seam_before: re.Pattern = re.compile(r"\+=?[ \t\r\n]*['\"]")
    # A literal a transform reads (a replace, a slice) is an input, never a value of its own: where it is, on the
    # skeleton. It ends where the match starts (a method's receiver) or starts where the match ends (a function's
    # first argument).
    receivers: re.Pattern | None = None
    receiver_first: bool = False
    # A variable that holds a list literal and is joined (`a.join('')`, `Join(a, "")`): the list's items are pieces.
    joins: re.Pattern | None = None
    array_open: str = "["


_PS = _Family(
    PS, "+",
    re.compile(r"(?m)(?:^|(?<=;))[ \t]*\$(?P<n>\w+)[ \t]*(?P<op>\+?=)(?!=)[ \t]*"),
    re.compile(r"\$(?:\{(?P<b>\w+)\}|(?P<n>\w+)(?![\w:]))"),
    ((re.compile(r"\[(?:system\.)?string\]\s*::\s*concat\s*\(", re.IGNORECASE), "after", 0, False),
     (re.compile(r"\[(?:system\.)?string\]\s*::\s*join\s*\(", re.IGNORECASE), "after", 1, False),
     (re.compile(r"\[(?:system\.)?string\]\s*::\s*format\s*\(", re.IGNORECASE), "after", 1, True),
     (re.compile(r"-join\s*\(", re.IGNORECASE), "after", 0, False),
     (re.compile(r"\)\s*-join\b", re.IGNORECASE), "before", 0, False),
     (re.compile(r"(?<![\w-])-f[ \t]+", re.IGNORECASE), "rest", 0, True)))
_JS = _Family(
    JS, "+",
    re.compile(rf"(?m)(?:^|(?<=[;{{}}]))[ \t]*(?:(?:var|let|const)[ \t]+)?(?P<n>{PlagBindingScripts._J})[ \t]*(?P<op>\+?=)(?![=>])[ \t]*"),
    re.compile(rf"(?<![\w$.])(?P<n>{PlagBindingScripts._J})(?![\w$])"),
    ((re.compile(r"\]\s*\.\s*join\s*\("), "before", 0, False),
     (re.compile(r"\.\s*concat\s*\("), "after", 0, True)),
    fold_case=False, skip_space=" \t\r\n",
    receivers=re.compile(r"['\"][ \t\r\n]*\.[ \t\r\n]*(?:replace|substr|substring|slice)[ \t\r\n]*\("),
    joins=re.compile(rf"(?<![\w$.])(?P<n>{PlagBindingScripts._J})[ \t\r\n]*\.[ \t\r\n]*join[ \t\r\n]*\("))
_VBS = _Family(
    VBS, "&+",
    re.compile(rf"(?im)^[ \t]*(?:(?:set|const)[ \t]+)?(?P<n>{PlagBindingScripts._V})[ \t]*(?P<op>=)[ \t]*"),
    re.compile(rf"(?<![\w.])(?P<n>{PlagBindingScripts._V})(?!\w)"),
    ((re.compile(r"\bjoin\s*\(\s*array\s*\(", re.IGNORECASE), "after", 0, False),),
    seam_after=re.compile(r"\"[ \t]*[&+]"), seam_before=re.compile(r"[&+][ \t\r\n]*\""),
    receivers=re.compile(r"(?<![\w.])(?:replace|strreverse|mid|left|right)[ \t]*\([ \t]*(?=\")", re.IGNORECASE),
    receiver_first=True,
    joins=re.compile(rf"(?<![\w.])join[ \t]*\([ \t]*(?P<n>{PlagBindingScripts._V})(?![\w(])", re.IGNORECASE),
    array_open="array(")
_FAMILIES = {PS: _PS, JS: _JS, VBS: _VBS}
_OPEN, _CLOSE = "([{", ")]}"


def _close_of(skel: str, open_at: int) -> int:
    depth = 0
    for k in range(open_at, min(len(skel), open_at + MAX_LIST_SPAN)):
        if skel[k] in _OPEN:
            depth += 1
        elif skel[k] in _CLOSE:
            depth -= 1
            if depth == 0:
                return k
    return -1


def _open_of(skel: str, close_at: int) -> int:
    depth = 0
    for k in range(close_at, max(-1, close_at - MAX_LIST_SPAN), -1):
        if skel[k] in _CLOSE:
            depth += 1
        elif skel[k] in _OPEN:
            depth -= 1
            if depth == 0:
                return k
    return -1


def _items(skel: str, lo: int, hi: int) -> list:
    """The top-level comma-separated items of skel[lo:hi], each trimmed, as (start, end)."""
    out, depth, begin = [], 0, lo
    for k in range(lo, hi):
        c = skel[k]
        if c in _OPEN:
            depth += 1
        elif c in _CLOSE:
            depth -= 1
        elif c == "," and depth == 0:
            out.append((begin, k))
            begin = k + 1
    out.append((begin, hi))
    trimmed = []
    for a, b in out:
        while a < b and skel[a] in " \t\r\n":
            a += 1
        while b > a and skel[b - 1] in " \t\r\n":
            b -= 1
        trimmed.append((a, b))
    return trimmed


def _list_flags(skel: str, family: _Family) -> dict:
    """{(start, end) of a list item: [joined on the left, joined on the right]} for the join-like constructs."""
    flags: dict = {}
    budget = MAX_LIST_WORK
    for pattern, where, skip, both in family.lists:
        for m in pattern.finditer(skel):
            if budget <= 0:
                return flags
            if where == "after":
                lo, hi = m.end(), _close_of(skel, m.end() - 1)
            elif where == "before":
                hi = m.start()
                lo = _open_of(skel, hi) + 1
                hi = hi if lo > 0 else -1
            else:                                       # the rest of the statement
                lo, hi, depth = m.end(), m.end(), 0
                stop = min(len(skel), lo + MAX_LIST_SPAN)
                while hi < stop and not (depth == 0 and skel[hi] in ";\r\n|)}"):
                    depth += skel[hi] in _OPEN
                    depth -= skel[hi] in _CLOSE
                    hi += 1
            budget -= (hi - lo if hi >= lo > 0 else MAX_LIST_SPAN) + 64
            if hi < lo or lo <= 0:
                continue
            items = _items(skel, lo, hi)[skip:]
            for k, span in enumerate(items):
                entry = flags.setdefault(span, [False, False])
                entry[0] |= both or k > 0
                entry[1] |= both or k < len(items) - 1
    return flags


def _array_flags(skel: str, family: _Family, heads: dict, key, flags: dict) -> None:
    """Add to `flags` the items of every list literal a variable holds that the layer joins (`a.join('')`)."""
    names = {key(m.group("n")) for m in family.joins.finditer(skel)}
    for name in names:
        for _at, op, end in heads.get(name, ()):
            if op != "=" or skel[end:end + len(family.array_open)].lower() != family.array_open:
                continue
            open_at = end + len(family.array_open) - 1
            close = _close_of(skel, open_at)
            if close < 0:
                continue
            items = _items(skel, open_at + 1, close)
            for k, span in enumerate(items):
                entry = flags.setdefault(span, [False, False])
                entry[0] |= k > 0
                entry[1] |= k < len(items) - 1


def _array_pieces(skel: str, family: _Family, heads: dict, lits, known=()) -> list:
    """The elements of the list literals a variable holds that a longer literal of the layer contains: a string array an
    accessor reads (`_0xa1[i]`) keeps its pieces beside the value the layer built from them: in a literal of the layer
    or in a value `known` to the layer (what the bounded interpreter resolved). Spans of the literal bodies."""
    out: list = []
    haystack, work = None, 0
    for sites in heads.values():
        for _at, op, end in sites:
            if op != "=" or skel[end:end + len(family.array_open)].lower() != family.array_open:
                continue
            open_at = end + len(family.array_open) - 1
            close = _close_of(skel, open_at)
            if close < 0:
                continue
            for a, b in _items(skel, open_at + 1, close):
                if a not in lits.lits or lits.end(a) != b:
                    continue
                value = lits.value(a)
                if value is None or len(value) < MIN_PIECE or lits.exact().get(value) != 1:
                    continue
                if haystack is None:
                    haystack = "\x00".join([*lits.exact(), *known])
                work += len(haystack)
                if work > MAX_CONTAIN_WORK:
                    return out
                if haystack.count(value) > 1:
                    out.append((a + 1, b - 1))
    return out


def _seams(skel: str, start: int, end: int, family: _Family) -> tuple:
    """(joined on the left, joined on the right) for the operand skel[start:end], by the operators around it."""
    i = start - 1
    while i >= 0 and skel[i] in " \t\r\n":
        i -= 1
    j = end
    while j < len(skel) and skel[j] in family.skip_space:
        j += 1
    before, after = skel[max(0, i - 1):i + 1], skel[j:j + 2]
    left = before == "+=" or (before[-1:] in family.ops and before[-1:] != "" and before != "++")
    right = after[:1] in family.ops and after[:1] != "" and after not in ("++", "+=")
    return left, right


# ---- scripts ----------------------------------------------------------------------------------------

class _Literals:
    """The string literals of a layer. Where each starts and ends is cheap; what one says is worked out only
    when it is asked for, since a layer has many and few of them matter here."""

    def __init__(self, text: str, fam: str):
        self.text, self.fam = text, fam
        self.found = PlagLiteral.scan(text, fam)
        self.lits = {s: (s, e, k) for s, e, k in self.found.literals if k == "str" and e - s >= 2}
        self.start_of = {e: s for s, (_s, e, _k) in self.lits.items()}
        self._values: dict = {}
        self._exact = None

    def end(self, start: int):
        lit = self.lits.get(start)
        return lit[1] if lit else None

    def value(self, start: int):
        """The literal's value, or None for one that is unterminated or interpolates."""
        if start not in self._values:
            lit = self.lits.get(start)
            ok = lit is not None and self.found.terminated(self.text, lit)
            self._values[start] = PlagLiteral.value_of(self.text, lit, self.fam) if ok else None
        return self._values[start]

    def exact(self) -> dict:
        """{value: how many literals say exactly that}, over the whole layer."""
        if self._exact is None:
            self._exact = {}
            for start in self.lits:
                value = self.value(start)
                if value is not None:
                    self._exact[value] = self._exact.get(value, 0) + 1
        return self._exact


def _script(text: str, original: str, family: _Family, known=()) -> Masked:
    skel = PlagLiteral.skeleton(text, family.fam)
    list_flags = _list_flags(skel, family)
    key = (lambda name: name.lower()) if family.fold_case else (lambda name: name)
    heads: dict = {}
    for m in family.head.finditer(skel):
        heads.setdefault(key(m.group("n")), []).append((m.start("n"), m.group("op"), m.end()))
    if (not heads and not list_flags and not any(op in skel for op in family.ops)
            and not (family.receivers and family.receivers.search(skel))):
        return Masked(text)
    lits = _Literals(text, family.fam)
    blank, seams, hidden = [], [], set()
    if family.joins is not None:
        _array_flags(skel, family, heads, key, list_flags)
    forced: set = set()
    if family.receivers is not None:
        for m in family.receivers.finditer(skel):
            forced.add(m.end() if family.receiver_first else lits.start_of.get(m.start() + 1))

    def joined(start: int, end: int) -> tuple:
        if start in forced:
            return True, True                           # the whole literal is what a transform reads
        left, right = _seams(skel, start, end, family)
        extra = list_flags.get((start, end))
        return (left or bool(extra and extra[0])), (right or bool(extra and extra[1]))

    # an operand of something that did not resolve
    candidates = {lits.start_of.get(m.start() + 1) for m in family.seam_after.finditer(skel)}
    candidates |= {m.end() - 1 for m in family.seam_before.finditer(skel)}
    candidates |= {start for start, _end in list_flags}
    candidates |= forced
    for start in sorted(c for c in candidates if c is not None and c in lits.lits):
        end = lits.end(start)
        left, right = joined(start, end)
        if (left or right) and lits.value(start) is not None:
            # What a transform reads is blanked whole, as the original text's inputs are (PlagGrep).
            spans = [(start + 1, end - 1)] if start in forced else _edges(text, start + 1, end - 1, left, right)
            if spans:
                blank += spans
                seams.append((start + 1, end - 1, spans))

    # a variable assigned a literal
    bound = _bound(text, family) if heads and len(heads) <= MAX_CANDIDATES else None
    if bound is not None:
        uses: dict = {}
        for m in family.token.finditer(text if family.fam == PS else skel):
            name = key(m.group("n") or m.groupdict().get("b") or "")
            if name in heads:
                uses.setdefault(name, []).append((m.start(), m.end()))
        work, was_read, haystack = 0, None, None
        offset = 1 if family.fam == PS else 0               # the `$` in front of a PowerShell name
        for name, sites in heads.items():
            if name.lower() in bound:
                continue
            head_at = {at for at, _op, _end in sites}
            reads = [(a, b) for a, b in uses.get(name, []) if a + offset not in head_at]
            if not reads:
                # Read in the layer as it came and in no place now: its uses were folded away. A piece when a
                # longer literal of this layer holds it. (Never read at all, it is a value of its own and stays.)
                if was_read is None:
                    was_read = _read_names(original, family, key)
                if name not in was_read:
                    continue
                assigned = [lit for _at, op, end in sites if op == "=" for lit in (_assigned(skel, lits, end) or ())]
                if assigned and haystack is None:
                    haystack = "\x00".join(lits.exact())
                for start, end, value in assigned:
                    work += len(haystack)
                    if (len(value) >= MIN_PIECE and work <= MAX_CONTAIN_WORK and lits.exact().get(value) == 1
                            and haystack.count(value) > 1):
                        blank.append((start + 1, end - 1))
                        hidden.add((name.lower(), value))
                continue
            plain = [end for _at, op, end in sites if op == "="]
            if len(plain) != 1:
                continue
            # Read only as an operand of something that joins text: its edges are seams too.
            left = right = False
            for a, b in reads:
                one_left, one_right = joined(a, b) if skel[a:b] == text[a:b] else (False, False)
                if not (one_left or one_right):
                    left = None                         # used as it stands (or inside a string): a value, not a piece
                    break
                left, right = left or one_left, right or one_right
            if left is None:
                continue
            right = right or len(sites) > 1                 # `name += ...` appends to it
            for start, end, value in _assigned(skel, lits, plain[0]) or ():
                spans = _edges(text, start + 1, end - 1, left, right)
                if spans:
                    blank += spans
                    seams.append((start + 1, end - 1, spans))
                    hidden.add((name.lower(), value))
    if family.fam != PS and heads and len(heads) <= MAX_CANDIDATES:
        blank += _array_pieces(skel, family, heads, lits, known)
    if not blank:
        return Masked(text)
    return Masked(_blanked(text, blank), hidden, _partial(text, seams))


def _read_names(original: str, family: _Family, key) -> set:
    """The variables the layer read somewhere when it arrived: named more often than they are assigned."""
    named: dict = {}
    for m in family.token.finditer(original):
        name = key(m.group("n") or m.groupdict().get("b") or "")
        named[name] = named.get(name, 0) + 1
    for m in family.head.finditer(original):
        name = key(m.group("n"))
        named[name] = named.get(name, 0) - 1
    return {name for name, count in named.items() if count > 0}


def _bound(text: str, family: _Family):
    """The names this layer binds (parameters, loop variables), or None when its variables cannot be judged by
    the text alone: it runs code nobody can read, holds a stage, or writes variables by name."""
    if family.fam == PS:
        writes = PlagBinding.writes_in(text)
        return None if writes.opaque or writes.wild or writes.child_text else writes.bound
    analysis = PlagBindingScripts.analyze_js(text) if family.fam == JS else PlagBindingScripts.analyze_vbs(text)
    if not analysis.complete or analysis.wild or analysis.opaque or "<<layer " in text:
        return None
    return analysis.bound


_ENTRY_RE = re.compile(r"\s*(?:[A-Za-z_]\w*|'[^']*'|-?\d+)\s*=\s*")


def _table_entries(skel: str, lits, at: int):
    """The literal values of the entries of the hashtable literal that starts at `at` (`@{ a = 'x'; b = 'y' }`),
    as (start, end, value); an entry whose value is not one literal is left out. None when it has none."""
    close = _close_of(skel, at + 1)
    if close < 0:
        return None
    out, depth, begin = [], 0, at + 2
    for k in range(at + 2, close + 1):
        c = skel[k] if k < close else ";"
        if c in _OPEN:
            depth += 1
        elif c in _CLOSE:
            depth -= 1
        elif depth == 0 and c in ";\r\n":
            found = _ENTRY_RE.match(skel, begin, k)
            if found:
                end, value = lits.end(found.end()), lits.value(found.end())
                if end is not None and value is not None and not skel[end:k].strip():
                    out.append((found.end(), end, value))
            begin = k + 1
    return out or None


def _assigned(skel: str, lits, at: int):
    """The literals that are the whole right-hand side at `at`: one, or a comma list (an array); else None.
    A hashtable literal gives the literal values of its entries."""
    if skel[at:at + 2] == "@{":
        return _table_entries(skel, lits, at)
    out = []
    while True:
        end, value = lits.end(at), lits.value(at)
        if end is None or value is None:
            return None
        out.append((at, end, value))
        k = end
        while k < len(skel) and skel[k] in " \t":
            k += 1
        if k < len(skel) and skel[k] == ",":
            k += 1
            while k < len(skel) and skel[k] in " \t":
                k += 1
            at = k
            continue
        return out if k >= len(skel) or skel[k] in ";\r\n:" else None


def _blanked(text: str, spans: list) -> str:
    pieces, last = [], 0
    for lo, hi in sorted(set(spans)):
        lo = max(lo, last)
        if hi <= lo:
            continue
        pieces.append(text[last:lo])
        pieces.append(re.sub(r"[^\r\n]", " ", text[lo:hi]))
        last = hi
    pieces.append(text[last:])
    return "".join(pieces)


def _partial(text: str, seams: list) -> set:
    """What the operand bodies yield with their edges and not without: the unfinished values."""
    before, after = [], []
    for lo, hi, spans in seams:
        before.append(text[lo:hi])
        after.append(_blanked(text[lo:hi], [(a - lo, b - lo) for a, b in spans]))
    if not before:
        return set()
    full = {(f.type, f.value.lower()) for f in PlagGrep.scan("", "\n".join(before)) if f.type in NETWORK_TYPES}
    kept = {(f.type, f.value.lower()) for f in PlagGrep.scan("", "\n".join(after)) if f.type in NETWORK_TYPES}
    return full - kept


# ---- batch ------------------------------------------------------------------------------------------

_BAT_SET_RE = re.compile(
    # `(?:@[ \t]*)?`, not `@?[ \t]*` after `[ \t]*`: two runs over the same blanks would be tried every way.
    r"(?im)(?:^|[&(]|\bdo\b)[ \t]*(?:@[ \t]*)?set[ \t]+(?:/[ap][ \t]+)?\"?(?P<n>[A-Za-z_][\w#$.-]*)=(?P<v>[^\r\n&|)\"]*)")
_BAT_REF_RE = re.compile(r"%(?P<a>[A-Za-z_][\w#$.-]*)(?::[^%\r\n]*)?%|!(?P<b>[A-Za-z_][\w#$.-]*)(?::[^!\r\n]*)?!")
_BAT_UNEXPANDED_RE = re.compile(r"%[A-Za-z_~][^%\r\n]*%|![A-Za-z_][^!\r\n]*!|%%[A-Za-z~]")


def _batch(final: str, original: str) -> Masked:
    values = [(m.start("v"), m.end("v")) for m in _BAT_SET_RE.finditer(original)]
    seen: dict = {}
    for m in _BAT_REF_RE.finditer(original):
        name = (m.group("a") or m.group("b")).lower()
        inside = any(lo <= m.start() < hi for lo, hi in values) if len(values) <= MAX_CANDIDATES else False
        seen[name] = seen.get(name, True) and inside
    builders = {name for name, only_in_set in seen.items() if only_in_set}
    blank = [(m.start("v"), m.end("v")) for m in _BAT_SET_RE.finditer(final)
             if m.group("n").lower() in builders or _BAT_UNEXPANDED_RE.search(m.group("v"))]
    return Masked(_blanked(final, blank)) if blank else Masked(final)


def mask(final: str, original: str, language: str, known=()) -> Masked:
    """`final` (a layer's readable text) with the pieces of its indicators blanked for the indicator scan. `known` are
    the values the layer is known to build (the resolved variables): a piece of one is an ingredient as if it were written."""
    try:
        if language == Lang.BATCH:
            return _batch(final, original)
        family = _FAMILIES.get(PlagLiteral.family(language))
        return _script(final, original, family, known) if family is not None else Masked(final)
    except Exception:                               # noqa: BLE001 - a scan aid must never lose the layer
        return Masked(final)
