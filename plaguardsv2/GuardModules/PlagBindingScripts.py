"""Where a JScript or VBScript variable is written, and where a name is only a name.

The same question PlagBinding answers for PowerShell, read from each language's own write forms over the
skeleton PlagLiteral makes (string contents, comments and regular expressions blanked). A name is vouched
for only when it has one write, a plain assignment that is a whole top-level statement, and is never a
parameter, a loop variable, a function name or a declaration in a nested scope. Anything this reading
cannot place counts against the name.

Nothing here evaluates anything.
"""
from __future__ import annotations

import re
from functools import lru_cache

from . import PlagBinding, PlagLiteral
from .PlagBinding import Analysis
from .PlagLiteral import JS, VBS

# ---- JScript ----------------------------------------------------------------------------------------

_J = r"[A-Za-z_$][\w$]*"
_JS_ASSIGN_RE = re.compile(
    rf"(?<![\w$.])(?P<n>{_J})(?P<tail>(?:\s*\[[^\]\n]*\]|\s*\.\s*[\w$]+)*)\s*"
    r"(?P<op>>>>=|<<=|>>=|\*\*=|&&=|\|\|=|\?\?=|[+\-*/%&|^]=|=)(?![=>])")
_JS_STEP_RE = re.compile(rf"(?<![\w$.])(?P<n>{_J})\s*(?:\+\+|--)|(?:\+\+|--)\s*(?P<m>{_J})")
_JS_FOR_RE = re.compile(rf"\bfor\s*\(\s*(?:var|let|const)?\s*(?P<n>{_J})\s+(?:in|of)\b")
_JS_FUNC_RE = re.compile(rf"\bfunction\b\s*(?P<f>{_J})?\s*\((?P<p>[^)]*)\)")
_JS_ARROW_RE = re.compile(rf"\((?P<p>[^()]*)\)\s*=>|(?<![\w$.])(?P<one>{_J})\s*=>")
_JS_CATCH_RE = re.compile(rf"\bcatch\s*\(\s*(?P<n>{_J})")
_JS_DECL_RE = re.compile(rf"\b(?:var|let|const)\s+(?P<n>{_J})(?!\s*[=\w$])")
_JS_MUTATOR_RE = re.compile(
    rf"(?<![\w$.])(?P<n>{_J})\s*\.\s*(?:push|pop|shift|unshift|splice|reverse|sort|fill|copyWithin)\s*\(")
_JS_GLOBAL_RE = re.compile(rf"\b(?:window|globalThis|self|this)\s*\.\s*(?P<n>{_J})\s*[+\-*/]?=(?![=>])")
_JS_COMPUTED_RE = re.compile(r"\b(?:window|globalThis|self|this)\s*\[[^\]\n]*\]\s*[+\-*/]?=(?![=>])")
_JS_OPAQUE_RE = re.compile(
    r"\beval\s*\(|\bnew\s+Function\b|\bFunction\s*\(|\b(?:setTimeout|setInterval)\s*\(\s*[\"'`]|\bexecScript\s*\(|\bwith\s*\(")
_JS_LEAD_RE = re.compile(r"\s*(?:(?:var|let|const)\s+)?")
_JS_WORD_RE = re.compile(_J)
JS_KEYWORDS = frozenset(
    "break case catch class const continue debugger default delete do else enum export extends false finally for "
    "function if import in instanceof let new null return super switch this throw true try typeof var void while with "
    "yield await async of undefined".split())


def _params(text: str) -> set:
    out = set()
    for piece in text.split(","):
        word = _JS_WORD_RE.match(piece.strip().lstrip("."))
        if word:
            out.add(word.group(0))
    return out


def js_writes(stmt: str):
    """(sites, bound, opaque, wild) of one JScript statement; sites are (name, offset, kind)."""
    sites, bound = [], set()
    for m in _JS_ASSIGN_RE.finditer(stmt):
        name = m.group("n")
        if name in JS_KEYWORDS:
            continue
        kind = "mutate" if m.group("tail") else "compound" if m.group("op") != "=" else "assign"
        sites.append((name, m.start(), kind))
    for m in _JS_STEP_RE.finditer(stmt):
        sites.append((m.group("n") or m.group("m"), m.start(), "step"))
    for m in _JS_FOR_RE.finditer(stmt):
        sites.append((m.group("n"), m.start(), "loop"))
        bound.add(m.group("n"))
    for m in _JS_FUNC_RE.finditer(stmt):
        if m.group("f"):
            bound.add(m.group("f"))
        bound |= _params(m.group("p"))
    for m in _JS_ARROW_RE.finditer(stmt):
        bound |= _params(m.group("p") or m.group("one") or "")
    for m in _JS_CATCH_RE.finditer(stmt):
        bound.add(m.group("n"))
    for m in _JS_DECL_RE.finditer(stmt):
        sites.append((m.group("n"), m.start(), "declare"))
    for m in _JS_MUTATOR_RE.finditer(stmt):
        sites.append((m.group("n"), m.start(), "mutate"))
    for m in _JS_GLOBAL_RE.finditer(stmt):
        sites.append((m.group("n"), m.start(), "mutate"))
    return sites, bound, bool(_JS_OPAQUE_RE.search(stmt)), bool(_JS_COMPUTED_RE.search(stmt))


@lru_cache(maxsize=4)
def analyze_js(text: str, limit: int = PlagBinding.MAX_STATEMENTS) -> Analysis:
    skel = PlagLiteral.skeleton(text, JS)
    result = Analysis()
    spans = PlagBinding.statement_spans(skel, limit + 1)
    if len(spans) > limit:
        result.complete = False
        spans = spans[:limit]
    for start, end in spans:
        stmt = skel[start:end]
        lead = _JS_LEAD_RE.match(stmt).end()
        sites, bound, opaque, wild = js_writes(stmt)
        result.heads.add(start + lead)
        result.wild = result.wild or wild
        if opaque:
            result.opaque.append((start + lead, end))
        for name, offset, kind in sites:
            name = name.lower()                 # case-insensitive on purpose: more writes, fewer substitutions
            result.counts[name] = result.counts.get(name, 0) + 1
            if not (kind == "assign" and offset <= lead):
                result.nested.add(name)
        result.bound |= {name.lower() for name in bound}
    return result


# ---- VBScript ---------------------------------------------------------------------------------------

_V = r"[A-Za-z_]\w*"
_VBS_HEAD_RE = re.compile(rf"(?is)^\s*(?:(?:public|private)\s+)?(?:set\s+|const\s+)?(?P<n>{_V})\s*(?:\([^)]*\)\s*)?=(?!=)")
_VBS_AFTER_THEN_RE = re.compile(rf"(?is)\b(?:then|else)\s+(?:set\s+)?(?P<n>{_V})\s*(?:\([^)]*\)\s*)?=(?!=)")
_VBS_FOR_RE = re.compile(rf"(?i)\bfor\s+(?:each\s+)?(?P<n>{_V})\b")
_VBS_NEXT_RE = re.compile(rf"(?i)\bnext\s+(?P<n>{_V})")
_VBS_DECL_RE = re.compile(r"(?is)^\s*(?:(?:public|private)\s+)?(?:dim|redim|private|public)\s+(?:preserve\s+)?(?P<list>.*)$")
_VBS_PROC_RE = re.compile(rf"(?is)^\s*(?:(?:public|private)\s+)?(?:default\s+)?(?:function|sub)\s+(?P<f>{_V})\s*(?:\((?P<p>.*?)\))?")
_VBS_OPAQUE_RE = re.compile(r"(?i)^\s*(?:execute|executeglobal)\b|\beval\s*\(")
_VBS_WORD_RE = re.compile(_V)
_VBS_OPEN_RE = re.compile(
    r"(?is)^\s*(?:(?:public|private)\s+)?(?:default\s+)?(?:function|sub|class|property\s+(?:get|let|set)|with|do|while|"
    r"select\s+case|for)\b|^\s*if\b.*\bthen\s*$")
_VBS_CLOSE_RE = re.compile(r"(?is)^\s*(?:end\s+(?:function|sub|class|property|with|select|if)|loop|wend|next)\b")
VBS_KEYWORDS = frozenset(
    "dim set if then else elseif end for each next do loop while wend function sub call and or not true false nothing "
    "wscript echo msgbox chr strreverse replace mid left right len instr ucase lcase select case with class property "
    "public private const redim preserve exit to step in is mod xor eqv imp byval byref option explicit on error resume "
    "goto empty null new".split())


def _vbs_names(text: str) -> set:
    return {m.group(0).lower() for m in _VBS_WORD_RE.finditer(text)
            if m.group(0).lower() not in VBS_KEYWORDS}


def vbs_statements(skel: str):
    """Logical statements as (start, end, depth): a line, or a part of one between colons; a trailing ` _` joins the
    next line; `depth` counts the Function, Sub, If, For, Do ... blocks open where it starts."""
    out, depth, pos, n = [], 0, 0, len(skel)
    while pos < n:
        end = skel.find("\n", pos)
        end = n if end == -1 else end
        while skel[pos:end].rstrip().endswith("_") and end < n:        # a continued line
            nxt = skel.find("\n", end + 1)
            end = n if nxt == -1 else nxt
        for piece in re.finditer(r"[^:]+", skel[pos:end]):
            start, stop = pos + piece.start(), pos + piece.end()
            text = skel[start:stop]
            if not text.strip():
                continue
            closes = bool(_VBS_CLOSE_RE.match(text))
            if closes:
                depth = max(0, depth - 1)
            out.append((start, stop, depth))
            if _VBS_OPEN_RE.match(text) and not closes:
                depth += 1
        pos = end + 1
    return out


@lru_cache(maxsize=4)
def analyze_vbs(text: str, limit: int = PlagBinding.MAX_STATEMENTS) -> Analysis:
    skel = PlagLiteral.skeleton(text, VBS)
    result = Analysis()
    statements = vbs_statements(skel)
    if len(statements) > limit:
        result.complete = False
        statements = statements[:limit]
    procedures = set()
    for start, stop, _depth in statements:
        m = _VBS_PROC_RE.match(skel[start:stop])
        if m:
            procedures.add(m.group("f").lower())
    for start, stop, depth in statements:
        stmt = skel[start:stop]
        lead = len(stmt) - len(stmt.lstrip())
        top = depth == 0
        proc = _VBS_PROC_RE.match(stmt)
        if proc:
            result.bound.add(proc.group("f").lower())
            result.bound |= _vbs_names(proc.group("p") or "")
        decl = _VBS_DECL_RE.match(stmt)
        if decl and not top:                                    # a local declaration hides an outer variable
            for name in _vbs_names(decl.group("list")):
                result.counts[name] = result.counts.get(name, 0) + 1
                result.nested.add(name)
        head = _VBS_HEAD_RE.match(stmt)
        if head and not decl:
            name = head.group("n").lower()
            if name not in VBS_KEYWORDS:
                result.counts[name] = result.counts.get(name, 0) + 1
                if not top:
                    result.nested.add(name)
        for m in _VBS_AFTER_THEN_RE.finditer(stmt):
            name = m.group("n").lower()
            result.counts[name] = result.counts.get(name, 0) + 1
            result.nested.add(name)
        for m in _VBS_FOR_RE.finditer(stmt):
            name = m.group("n").lower()
            result.counts[name] = result.counts.get(name, 0) + 1
            result.nested.add(name)
            result.bound.add(name)
        for m in _VBS_NEXT_RE.finditer(stmt):
            result.bound.add(m.group("n").lower())
        if procedures and not proc:
            words = {m.group(0).lower() for m in _VBS_WORD_RE.finditer(stmt)}
            if words & procedures:
                # Arguments are passed by reference unless the procedure says ByVal: a variable named
                # beside a call to one of the script's own procedures may be changed by it.
                for name in words - procedures - VBS_KEYWORDS:
                    result.counts[name] = result.counts.get(name, 0) + 1
                    result.nested.add(name)
        if top:
            result.heads.add(start + lead)
        if _VBS_OPAQUE_RE.search(stmt):
            result.opaque.append((start + lead, stop))
    return result


def vbs_protected(skel: str) -> list[tuple[int, int]]:
    """Spans of names that are being declared, bound or assigned: a read pass leaves them alone."""
    spans = []
    for start, stop, _depth in vbs_statements(skel):
        stmt = skel[start:stop]
        decl = _VBS_DECL_RE.match(stmt)
        if decl:
            spans.append((start + decl.start("list"), start + decl.end("list")))
        proc = _VBS_PROC_RE.match(stmt)
        if proc:
            spans.append((start + proc.start("f"), start + proc.end("f")))
            if proc.group("p"):
                spans.append((start + proc.start("p"), start + proc.end("p")))
        for rx in (_VBS_FOR_RE, _VBS_NEXT_RE, _VBS_AFTER_THEN_RE):
            spans.extend((start + m.start("n"), start + m.end("n")) for m in rx.finditer(stmt))
        head = _VBS_HEAD_RE.match(stmt)
        if head:
            spans.append((start + head.start("n"), start + head.end("n")))
    return spans
