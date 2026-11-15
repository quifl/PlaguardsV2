"""Variable propagation that reads where a name is written and where it is only a name.

The legacy pass replaced every `$name` of a variable assigned once with the value it was assigned,
wherever the name appeared: in `foreach ($name in ...)`, in a parameter list, before its assignment,
after code that may have changed it. Here a read is replaced only when all of this holds (PlagBinding
reads the writes):

- the name has exactly one write in the artifact, counting every write form, and that write is the whole
  of a top-level statement: `$name = 'literal'`;
- the literal is static: a single-quoted string, or a double-quoted one with no `$` in it;
- the name is never a parameter, a loop variable, a catch variable or an out-variable;
- the read comes after the write, and no statement that runs code the text does not show (Invoke-Expression,
  dot-sourcing) lies between them, unless the read is that statement's own argument.

A write site and a binding site are never rewritten. Text rewriting only; nothing is executed.
"""
from __future__ import annotations

import re

from . import (
    PlagBinding,
    PlagBindingScripts,
    PlagDeobfus,
    PlagJsLayer,
    PlagLiteral,
    PlagVbs,
)
from .PlagArtifact import Lang
from .PlagLiteral import JS, PS, VBS
from .PlagPassApi import Kind, Pass, PassResult, Record

# A top-level statement that starts `$name = ` followed by a quote, read on the skeleton (string contents blanked).
_HEAD_RE = re.compile(r"(?m)(?:^|(?<=;))[ \t]*\$(?P<n>\w+)[ \t]*=(?!=)[ \t]*(?P<q>['\"])")
# A read: not a part of a longer name, a scope or drive prefix, or the receiver of a static member.
_READ_RE = re.compile(r"(?<![\w$`])\$(?P<n>\w+)(?![\w:])(?!\s*::)")
_AFTER_LITERAL_RE = re.compile(r"[ \t]*(?:\x00CMT[^\x00]*\x00[ \t]*)?(?=[;\r\n]|$)")


class PsPropagate(Pass):
    id = "ps.propagate"
    kind = Kind.RESOLVE
    languages = frozenset(Lang.PS_LIKE)
    replaces = ("legacy.ps.propagate_literal_variables",)
    label = "propagated single-assignment literal variables"

    def apply(self, text, ctx):
        if "$" not in text or "=" not in text:
            return PassResult()
        found = PlagLiteral.scan(text, PS)
        skel = PlagLiteral.skeleton(text, PS)
        analysis = PlagBinding.analyze_text(text)
        if not analysis.complete or analysis.wild:
            return PassResult()
        lits = {s: (s, e, k) for s, e, k in found.literals}
        ends = PlagLiteral.literal_at(found, text)
        values: dict[str, tuple[int, str]] = {}
        for m in _HEAD_RE.finditer(skel):
            name = PlagBinding.normalize(m.group("n"))
            quote_at = m.start("q")
            if name in values or not analysis.stable(name) or ends.get(quote_at) is None:
                continue
            if m.start("n") - 1 not in analysis.heads:
                continue                                    # a write inside a block, not a statement of its own
            lit = lits.get(quote_at)
            end = ends[quote_at]
            if lit is None or lit[2] != "str" or not _AFTER_LITERAL_RE.match(text, end):
                continue
            value = PlagLiteral.value_of(text, lit, PS)
            if value is None:
                continue                                    # a string that interpolates is code, not a literal
            values[name] = (end, value)
        if not values:
            return PassResult()
        edits = []
        for m in _READ_RE.finditer(skel):
            entry = values.get(PlagBinding.normalize(m.group("n")))
            if entry is None or m.start() < entry[0] or analysis.blocked(entry[0], m.start()):
                continue
            edits.append((m.start(), m.end(), PlagDeobfus._make_ps_literal(entry[1])))
        return _substitute(text, self.label, edits)


def _substitute(text: str, label: str, edits):
    edits = PlagLiteral.disjoint(edits)
    if not edits:
        return PassResult()
    new = PlagLiteral.apply_edits(text, edits)
    if new == text:
        return PassResult()
    return PassResult(new, records=[Record(label, f"{len(edits)} reference(s)")])


_JS_HEAD_RE = re.compile(
    rf"(?m)(?:^|(?<=;))[ \t]*(?:(?:var|let|const)[ \t]+)?(?P<n>{PlagBindingScripts._J})[ \t]*=(?![=>])[ \t]*(?P<q>[\"'])")
_JS_READ_RE = re.compile(rf"(?<![\w$.])(?P<n>{PlagBindingScripts._J})(?![\w$])(?!\s*:)")
_JS_AFTER_RE = re.compile(r"[ \t]*(?:;|\r?\n|$)")


class JsPropagate(Pass):
    id = "js.propagate"
    kind = Kind.RESOLVE
    languages = frozenset({Lang.JAVASCRIPT})
    replaces = ("legacy.js.track_variables",)
    label = "propagated JScript literal variable(s)"

    def apply(self, text, ctx):
        if "=" not in text:
            return PassResult()
        found = PlagLiteral.scan(text, JS)
        skel = PlagLiteral.skeleton(text, JS)
        analysis = PlagBindingScripts.analyze_js(text)
        if not analysis.complete or analysis.wild:
            return PassResult()
        lits = {s: (s, e, k) for s, e, k in found.literals}
        ends = PlagLiteral.literal_at(found, text)
        values: dict[str, tuple[int, str]] = {}
        for m in _JS_HEAD_RE.finditer(skel):
            name = m.group("n").lower()
            quote_at = m.start("q")
            end = ends.get(quote_at)
            if (name in values or end is None or m.start("n") not in analysis.heads or not analysis.stable(name)
                    or lits[quote_at][2] != "str" or _JS_AFTER_RE.match(skel, end) is None):
                continue
            values[name] = (end, PlagJsLayer.unquote(text[quote_at:end]))
        if not values:
            return PassResult()
        edits = []
        for m in _JS_READ_RE.finditer(skel):
            entry = values.get(m.group("n").lower())
            if entry is None or m.start() < entry[0] or analysis.blocked(entry[0], m.start()):
                continue
            if m.group("n") in PlagBindingScripts.JS_KEYWORDS:
                continue
            edits.append((m.start(), m.end(), PlagJsLayer.quote(entry[1])))
        return _substitute(text, self.label, edits)


_VBS_HEAD_RE = re.compile(
    rf"(?im)^[ \t]*(?P<h>(?:(?:public|private)[ \t]+)?(?:set[ \t]+|const[ \t]+)?(?P<n>{PlagBindingScripts._V}))[ \t]*=[ \t]*(?P<q>\")")
_VBS_READ_RE = re.compile(rf"(?<![\w.])(?P<n>{PlagBindingScripts._V})(?!\w)(?![ \t]*\()")
_VBS_AFTER_RE = re.compile(r"[ \t]*(?:\r?\n|:|$)")


class VbsPropagate(Pass):
    id = "vbs.propagate"
    kind = Kind.RESOLVE
    languages = frozenset({Lang.VBSCRIPT})
    replaces = ("legacy.vbs.track_variables",)
    label = "propagated VBScript literal variable(s)"

    def apply(self, text, ctx):
        if "=" not in text:
            return PassResult()
        found = PlagLiteral.scan(text, VBS)
        skel = PlagLiteral.skeleton(text, VBS)
        analysis = PlagBindingScripts.analyze_vbs(text)
        if not analysis.complete or analysis.wild:
            return PassResult()
        ends = PlagLiteral.literal_at(found, text)
        values: dict[str, tuple[int, str]] = {}
        for m in _VBS_HEAD_RE.finditer(skel):
            name = m.group("n").lower()
            quote_at = m.start("q")
            end = ends.get(quote_at)
            if (name in values or name in PlagBindingScripts.VBS_KEYWORDS or end is None or m.start("h") not in analysis.heads
                    or not analysis.stable(name) or _VBS_AFTER_RE.match(skel, end) is None):
                continue
            value = PlagVbs._unquote(text[quote_at:end])
            if any(ord(c) < 32 for c in value):
                continue                            # a quoted newline is Chr(10) in VBScript, not a character of the literal
            values[name] = (end, value)
        if not values:
            return PassResult()
        protected = sorted(PlagBindingScripts.vbs_protected(skel))
        edits = []
        for m in _VBS_READ_RE.finditer(skel):
            name = m.group("n").lower()
            entry = values.get(name)
            if entry is None or m.start() < entry[0] or analysis.blocked(entry[0], m.start()):
                continue
            if any(lo <= m.start() < hi for lo, hi in protected):
                continue
            edits.append((m.start(), m.end(), PlagVbs._quote(entry[1])))
        return _substitute(text, self.label, edits)


def ps_replacements() -> dict:
    return {"legacy.ps.propagate_literal_variables": [PsPropagate()]}


def js_replacements() -> dict:
    return {"legacy.js.track_variables": [JsPropagate()]}


def vbs_replacements() -> dict:
    return {"legacy.vbs.track_variables": [VbsPropagate()]}
