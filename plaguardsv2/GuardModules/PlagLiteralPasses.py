"""String folds that read literals as tokens, not as text.

The legacy folds are regular expressions over the raw text. A match that
starts or ends inside a string literal rewrites the literal's contents and
breaks the literal around it, which is how `eval("WScript.Echo('x' + 'y')")`
became `eval("WScript.Echo("xy")")`: no valid script, no child layer, false
indicators. These passes do the same folds on the skeleton (literal contents
blanked), require every literal a match uses to be a whole literal of the
text, and rewrite only code. What sits inside a literal is left to the child
layer the handoff opens from it.

Text rewriting only; nothing is executed.
"""
from __future__ import annotations

import bisect
import re

from . import (
    PlagArith,
    PlagDeobfus,
    PlagEncode,
    PlagFold,
    PlagInterpJs,
    PlagJs,
    PlagJsLayer,
    PlagLiteral,
    PlagVbs,
)
from .PlagArtifact import Lang
from .PlagLiteral import JS, PS, VBS
from .PlagPassApi import Kind, Pass, PassResult, Record


def _result(text: str, edits, label: str, detail: str):
    edits = PlagLiteral.disjoint(edits)
    if not edits:
        return PassResult()
    new = PlagLiteral.apply_edits(text, edits)
    if new == text:
        return PassResult()
    return PassResult(new, records=[Record(label, detail)])


def _fresh(text: str, fam: str):
    """(literals, skeleton, {start: end} of whole literals) for `text`."""
    found = PlagLiteral.scan(text, fam)
    return found, PlagLiteral.skeleton(text, fam), PlagLiteral.literal_at(found, text)


def _whole(ends: dict, m: re.Match, groups) -> bool:
    return all(ends.get(m.start(g)) == m.end(g) for g in groups)


# JavaScript

_JS_Q = r"""(?:"[^"\n]*"|'[^'\n]*')"""
_JS_EMPTY = r"""(?:""|'')"""
_JS_REVERSE_RE = re.compile(
    rf"(?P<t>{_JS_Q})\s*\.\s*split\s*\(\s*{_JS_EMPTY}\s*\)\s*\.\s*reverse\s*\(\s*\)"
    rf"\s*\.\s*join\s*\(\s*{_JS_EMPTY}\s*\)", re.IGNORECASE)
_JS_SPLIT_JOIN_RE = re.compile(
    rf"(?P<t>{_JS_Q})\s*\.\s*split\s*\(\s*(?P<s>{_JS_Q})\s*\)\s*\.\s*join\s*\(\s*(?P<g>{_JS_Q})\s*\)",
    re.IGNORECASE)
_JS_REPLACE_RE = re.compile(
    rf"(?P<t>{_JS_Q})\s*\.\s*replace\s*\(\s*(?P<f>{_JS_Q})\s*,\s*(?P<r>{_JS_Q})\s*\)", re.IGNORECASE)
_JS_SLICE_RE = re.compile(
    rf"(?P<t>{_JS_Q})\s*\.\s*(?P<m>substring|substr|slice|charAt)\s*\(\s*(?P<a>-?\d{{1,6}})\s*"
    r"(?:,\s*(?P<b>-?\d{1,6})\s*)?\)", re.IGNORECASE)
_JS_CASE_RE = re.compile(
    rf"(?P<t>{_JS_Q})\s*\.\s*(?P<m>toUpperCase|toLowerCase|trim)\s*\(\s*\)", re.IGNORECASE)
_JS_CASE_NEXT_RE = re.compile(r"\s*\.\s*(?P<m>toUpperCase|toLowerCase|trim)\s*\(\s*\)", re.IGNORECASE)
_JS_CASE_OPS = {"touppercase": str.upper, "tolowercase": str.lower, "trim": str.strip}
# Characters of text js.string_methods may read, over all its rounds, in one layer.
_METHOD_WORK = 6_000_000
_JS_ATOB_RE = re.compile(rf"\batob\s*\(\s*(?P<v>{_JS_Q})\s*\)", re.IGNORECASE)
_JS_UNESCAPE_RE = re.compile(rf"\b(?P<fn>unescape|decodeURI|decodeURIComponent)\s*\(\s*(?P<v>{_JS_Q})\s*\)")
_URI_RESERVED = frozenset(";/?:@&=+$,#")
_HEX2_RE = re.compile(r"[0-9A-Fa-f]{2}")


def _uri_decode(value: str, keep_reserved: bool):
    """`decodeURIComponent`'s text (`decodeURI` keeps the escapes of `;/?:@&=+$,#`): every `%` is followed by two hex
    digits and the bytes of a run are UTF-8, or the call raises a URIError and there is no value (None)."""
    out, i = [], 0
    while i < len(value):
        if value[i] != "%":
            out.append(value[i])
            i += 1
            continue
        escapes = []
        while i < len(value) and value[i] == "%":
            if not _HEX2_RE.fullmatch(value[i + 1:i + 3]):
                return None
            escapes.append(value[i:i + 3])
            i += 3
        try:
            decoded = bytes(int(e[1:], 16) for e in escapes).decode("utf-8")
        except UnicodeDecodeError:
            return None
        used = 0
        for char in decoded:
            width = len(char.encode("utf-8"))
            out.append("".join(escapes[used:used + width]) if keep_reserved and char in _URI_RESERVED else char)
            used += width
    return "".join(out)


def _js_percent(function: str, value: str):
    """What `unescape`, `decodeURI` or `decodeURIComponent` gives for a literal, or None when it is not known."""
    if "%" not in value:
        return None
    if function == "unescape":
        decoded = PlagInterpJs.unescape(value)
        return None if decoded is PlagInterpJs.UNKNOWN else decoded
    return _uri_decode(value, keep_reserved=function == "decodeURI")
_JS_CONCAT_RE = re.compile(rf"{_JS_Q}(?:\s*\+\s*{_JS_Q})+")
_JS_LIT_RE = re.compile(_JS_Q)
_JS_OPERAND_BEFORE = set("*/%-.")
_JS_ESCAPE_RE = re.compile(r"(?<!\\)(?:\\\\)*\\(?:x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|u\{[0-9A-Fa-f]{1,6}\}|[1-7]|0[0-7])")


def _js_value(text: str, start: int, end: int) -> str:
    return PlagJsLayer.unquote(text[start:end])


def _js_slice(target: str, method: str, first: int, second: int | None) -> str | None:
    n = len(target)
    if method == "charat":
        return target[first] if 0 <= first < n else None
    if method == "slice":
        return target[first:] if second is None else target[first:second]
    if method == "substring":
        a = min(max(first, 0), n)
        b = n if second is None else min(max(second, 0), n)
        return target[min(a, b):max(a, b)]
    a = max(n + first, 0) if first < 0 else min(first, n)       # substr: the second argument is a length
    return target[a:] if second is None else target[a:a + max(second, 0)]


class JsCharCodes(Pass):
    id = "js.char_codes"
    kind = Kind.FOLD
    languages = frozenset({Lang.JAVASCRIPT})
    replaces = ("legacy.js.resolve_char_codes",)
    label = "resolved String.fromCharCode sequence(s)"

    def apply(self, text, ctx):
        if "fromcharcode" not in text.lower():
            return PassResult()
        _found, skel, _ends = _fresh(text, JS)
        edits = []
        for m in PlagJs._FROM_CHAR_CODE_RE.finditer(skel):
            chars = []
            for token in text[m.start(1):m.end(1)].split(","):
                token = token.strip()
                if not token:
                    continue
                char = PlagArith.to_char(token)
                if char is None:
                    chars = None        # one argument that cannot fold keeps the whole call
                    break
                chars.append(char)
            if chars:
                edits.append((m.start(), m.end(), PlagJsLayer.quote("".join(chars))))
        return _result(text, edits, self.label, f"{len(edits)} sequence(s)")


class JsDecodeCalls(Pass):
    """`atob("...")`, `unescape("%41")`: the call and its literal become the
    decoded literal. An in-place decoder, so the value is meant to change."""

    id = "js.decode_calls"
    kind = Kind.DECODE
    languages = frozenset({Lang.JAVASCRIPT})
    replaces = ("legacy.js.decode_encodings",)
    label = "decoded JScript escape/atob/base64 value(s)"

    def apply(self, text, ctx):
        lowered = text.lower()
        if "atob" not in lowered and "unescape" not in lowered and "decodeuri" not in lowered:
            return PassResult()
        _found, skel, ends = _fresh(text, JS)
        edits = []
        for m in _JS_ATOB_RE.finditer(skel):
            if _whole(ends, m, ("v",)):
                decoded = PlagEncode.decode_base64(_js_value(text, m.start("v"), m.end("v")))
                if decoded is not None:
                    edits.append((m.start(), m.end(), PlagJsLayer.quote(decoded)))
        for m in _JS_UNESCAPE_RE.finditer(skel):
            if _whole(ends, m, ("v",)):
                value = _js_value(text, m.start("v"), m.end("v"))
                decoded = _js_percent(m.group("fn"), value)
                if decoded is not None and decoded != value:
                    edits.append((m.start(), m.end(), PlagJsLayer.quote(decoded)))
        return _result(text, edits, self.label, f"{len(edits)} value(s)")


class JsEscapes(Pass):
    """`"\\x68\\x74"` -> `"ht"`: a literal written with hex, unicode or octal
    escapes is written out. The value stays the same; an escaped backslash
    before `x64` is the text `\\x64`, not a hex escape."""

    id = "js.escapes"
    kind = Kind.NORMALIZE
    languages = frozenset({Lang.JAVASCRIPT})
    replaces = ("legacy.js.decode_encodings",)
    literals = "value"
    label = "decoded JScript escape/atob/base64 value(s)"

    def apply(self, text, ctx):
        if "\\" not in text:
            return PassResult()
        found = PlagLiteral.scan(text, JS)
        edits = []
        for start, end, kind in found.literals:
            if kind != "str" or not found.terminated(text, (start, end, kind)):
                continue
            raw = text[start:end]
            if "\\" not in raw or _JS_ESCAPE_RE.search(raw, 1, len(raw) - 1) is None:
                continue
            value = PlagJsLayer.unquote(raw)
            if any(0xD800 <= ord(c) <= 0xDFFF for c in value):
                continue
            quoted = PlagJsLayer.quote(value)
            if quoted != raw:
                edits.append((start, end, quoted))
        return _result(text, edits, self.label, f"{len(edits)} value(s)")


class JsBase64Literal(Pass):
    """A literal that is really a Base64 payload becomes its contents. An
    in-place decoder: the whole literal is consumed on purpose."""

    id = "js.base64_literal"
    kind = Kind.DECODE
    languages = frozenset({Lang.JAVASCRIPT})
    replaces = ("legacy.js.decode_encodings",)
    label = "decoded JScript escape/atob/base64 value(s)"

    def apply(self, text, ctx):
        found = PlagLiteral.scan(text, JS)
        edits = []
        for start, end, kind in found.literals:
            if kind != "str" or end - start < PlagEncode.MIN_B64_LEN + 2 or not found.terminated(text, (start, end, kind)):
                continue
            decoded = PlagEncode.decode_base64(_js_value(text, start, end))
            if decoded is not None:
                edits.append((start, end, PlagJsLayer.quote(decoded)))
        return _result(text, edits, self.label, f"{len(edits)} value(s)")


class JsConcat(Pass):
    """`"a" + "b"` -> `"ab"`, chains in one go. A pair is left alone when the
    last literal is the receiver of a call or index (`"a" + "b".trim()`), and
    when an operator that binds tighter than `+` stands in front."""

    id = "js.concat"
    kind = Kind.FOLD
    languages = frozenset({Lang.JAVASCRIPT})
    literals = "concat"
    replaces = ("legacy.js.fold_concatenation",)
    label = "folded JScript + concatenation"

    def apply(self, text, ctx):
        if "+" not in text:
            return PassResult()
        _found, skel, ends = _fresh(text, JS)
        edits, pairs = [], 0
        for m in _JS_CONCAT_RE.finditer(skel):
            spans = [(x.start() + m.start(), x.end() + m.start()) for x in _JS_LIT_RE.finditer(skel[m.start():m.end()])]
            if any(ends.get(s) != e for s, e in spans):
                continue
            after = m.end()
            while after < len(skel) and skel[after] in " \t":
                after += 1
            if after < len(skel) and skel[after] in ".[":
                spans.pop()
            before = m.start() - 1
            while before >= 0 and skel[before] in " \t":
                before -= 1
            if len(spans) < 2 or (before >= 0 and skel[before] in _JS_OPERAND_BEFORE):
                continue
            value = "".join(_js_value(text, s, e) for s, e in spans)
            edits.append((spans[0][0], spans[-1][1], PlagJsLayer.quote(value)))
            pairs += len(spans) - 1
        return _result(text, edits, self.label, f"{pairs} pair(s)")


class JsStringMethods(Pass):
    id = "js.string_methods"
    kind = Kind.FOLD
    languages = frozenset({Lang.JAVASCRIPT})
    replaces = ("legacy.js.fold_string_methods",)
    label = "folded JScript string method chain(s)"

    def _round(self, text: str):
        _found, skel, ends = _fresh(text, JS)
        edits = []

        def value(m, group):
            return _js_value(text, m.start(group), m.end(group))

        for m in _JS_REVERSE_RE.finditer(skel):
            if _whole(ends, m, ("t",)):
                edits.append((m.start(), m.end(), PlagJsLayer.quote(value(m, "t")[::-1])))
        for m in _JS_SPLIT_JOIN_RE.finditer(skel):
            if _whole(ends, m, ("t", "s", "g")):
                target, sep, glue = value(m, "t"), value(m, "s"), value(m, "g")
                parts = list(target) if sep == "" else target.split(sep)
                edits.append((m.start(), m.end(), PlagJsLayer.quote(glue.join(parts))))
        for m in _JS_REPLACE_RE.finditer(skel):
            if _whole(ends, m, ("t", "f", "r")):
                # A string argument replaces only the first occurrence.
                edits.append((m.start(), m.end(),
                              PlagJsLayer.quote(value(m, "t").replace(value(m, "f"), value(m, "r"), 1))))
        for m in _JS_SLICE_RE.finditer(skel):
            if not _whole(ends, m, ("t",)):
                continue
            second = m.group("b")
            cut = _js_slice(value(m, "t"), m.group("m").lower(), int(m.group("a")),
                            None if second is None else int(second))
            if cut is not None:
                edits.append((m.start(), m.end(), PlagJsLayer.quote(cut)))
        for m in _JS_CASE_RE.finditer(skel):
            if _whole(ends, m, ("t",)):
                # `.toLowerCase().trim()...`: the whole run of case calls goes at once.
                result, end = _JS_CASE_OPS[m.group("m").lower()](value(m, "t")), m.end()
                while (more := _JS_CASE_NEXT_RE.match(skel, end)) is not None:
                    result, end = _JS_CASE_OPS[more.group("m").lower()](result), more.end()
                edits.append((m.start(), end, PlagJsLayer.quote(result)))
        return PlagLiteral.disjoint(edits)

    def apply(self, text, ctx):
        if "." not in text:
            return PassResult()
        hits = 0
        # Every round reads the whole text again, and a chain of other calls folds one call a
        # round: the work this pass may do in one layer is bounded.
        state = ctx.state if ctx is not None else {}
        budget = state.get("js_string_methods_chars", _METHOD_WORK)
        # Repeated, because folding an inner call can expose an outer one.
        for _ in range(20):
            if budget <= 0:
                break
            edits = self._round(text)
            budget -= len(text)
            if not edits:
                break
            text = PlagLiteral.apply_edits(text, edits)
            hits += len(edits)
        state["js_string_methods_chars"] = budget
        if not hits:
            return PassResult()
        return PassResult(text, records=[Record(self.label, f"{hits} call(s)")])


# VBScript

_VBS_Q = r'"[ ]*"'
_VBS_AMP_RE = re.compile(rf"{_VBS_Q}(?:\s*&\s*{_VBS_Q})+")
_VBS_LIT_RE = re.compile(_VBS_Q)
_VBS_SPLIT_JOIN_RE = re.compile(
    rf"\bJoin\s*\(\s*Split\s*\(\s*(?P<t>{_VBS_Q})\s*,\s*(?P<s>{_VBS_Q})\s*\)\s*,\s*(?P<g>{_VBS_Q})\s*\)",
    re.IGNORECASE)
_VBS_MID_RE = re.compile(
    rf"\bMid\s*\(\s*(?P<t>{_VBS_Q})\s*,\s*(?P<a>\d{{1,6}})\s*(?:,\s*(?P<b>\d{{1,6}})\s*)?\)", re.IGNORECASE)
_VBS_LEFT_RIGHT_RE = re.compile(rf"\b(?P<m>Left|Right)\s*\(\s*(?P<t>{_VBS_Q})\s*,\s*(?P<n>\d{{1,6}})\s*\)",
                                re.IGNORECASE)
_VBS_CASE_RE = re.compile(rf"\b(?P<m>UCase|LCase|Trim|LTrim|RTrim)\$?\s*\(\s*(?P<t>{_VBS_Q})\s*\)", re.IGNORECASE)
_VBS_REVERSE_RE = re.compile(rf"\bStrReverse\s*\(\s*(?P<t>{_VBS_Q})\s*\)", re.IGNORECASE)
_VBS_REPLACE_RE = re.compile(
    rf"\bReplace\s*\(\s*(?P<t>{_VBS_Q})\s*,\s*(?P<f>{_VBS_Q})\s*,\s*(?P<r>{_VBS_Q})\s*\)", re.IGNORECASE)


def _vbs_value(text: str, start: int, end: int) -> str:
    return PlagVbs._unquote(text[start:end])


def _real_character(call: str, char: str) -> bool:
    """The character `Chr` or `ChrW` gives. `Chr` above 127 is a character of the machine's code page, and `ChrW` past
    the basic plane or in the surrogate range is an error: neither is folded to a value cscript does not give."""
    code = ord(char)
    if call.lower().startswith("chrw"):
        return code <= 0xFFFF and not 0xD800 <= code <= 0xDFFF
    return code < 128


class VbsChr(Pass):
    id = "vbs.chr"
    kind = Kind.FOLD
    languages = frozenset({Lang.VBSCRIPT})
    replaces = ("legacy.vbs.resolve_chr",)
    label = "resolved VBScript Chr() character(s)"

    def apply(self, text, ctx):
        if "chr" not in text.lower():
            return PassResult()
        _found, skel, _ends = _fresh(text, VBS)
        edits = []
        for m in PlagVbs._CHR_RE.finditer(skel):
            char = PlagArith.to_char(text[m.start(1):m.end(1)])
            if char is not None and _real_character(text[m.start():m.end()], char):
                edits.append((m.start(), m.end(), PlagVbs._quote(char)))
        return _result(text, edits, self.label, f"{len(edits)} character(s)")


class VbsAmp(Pass):
    id = "vbs.amp"
    kind = Kind.FOLD
    languages = frozenset({Lang.VBSCRIPT})
    literals = "concat"
    replaces = ("legacy.vbs.fold_concatenation",)
    label = "folded VBScript & concatenation"

    def apply(self, text, ctx):
        if "&" not in text:
            return PassResult()
        _found, skel, ends = _fresh(text, VBS)
        edits, pairs = [], 0
        for m in _VBS_AMP_RE.finditer(skel):
            spans = [(x.start() + m.start(), x.end() + m.start()) for x in _VBS_LIT_RE.finditer(skel[m.start():m.end()])]
            if any(ends.get(s) != e for s, e in spans) or len(spans) < 2:
                continue
            value = "".join(_vbs_value(text, s, e) for s, e in spans)
            edits.append((spans[0][0], spans[-1][1], PlagVbs._quote(value)))
            pairs += len(spans) - 1
        return _result(text, edits, self.label, f"{pairs} pair(s)")


class VbsStringCalls(Pass):
    id = "vbs.string_calls"
    kind = Kind.FOLD
    languages = frozenset({Lang.VBSCRIPT})
    replaces = ("legacy.vbs.resolve_string_calls",)
    label = "folded VBScript string call(s)"

    def _round(self, text: str):
        _found, skel, ends = _fresh(text, VBS)
        edits = []

        def value(m, group):
            return _vbs_value(text, m.start(group), m.end(group))

        for m in _VBS_SPLIT_JOIN_RE.finditer(skel):
            if _whole(ends, m, ("t", "s", "g")):
                target, sep, glue = value(m, "t"), value(m, "s"), value(m, "g")
                parts = [target] if sep == "" else target.split(sep)    # no delimiter: the whole string is one part
                edits.append((m.start(), m.end(), PlagVbs._quote(glue.join(parts))))
        for m in _VBS_REVERSE_RE.finditer(skel):
            if _whole(ends, m, ("t",)):
                edits.append((m.start(), m.end(), PlagVbs._quote(value(m, "t")[::-1])))
        for m in _VBS_REPLACE_RE.finditer(skel):
            if _whole(ends, m, ("t", "f", "r")):
                target, find = value(m, "t"), value(m, "f")
                # An empty search string finds nothing to replace.
                replaced = target if find == "" else target.replace(find, value(m, "r"))
                edits.append((m.start(), m.end(), PlagVbs._quote(replaced)))
        for m in _VBS_MID_RE.finditer(skel):
            if _whole(ends, m, ("t",)) and int(m.group("a")) >= 1:      # Mid at position 0 is an error: no value
                target = value(m, "t")
                start = int(m.group("a")) - 1                # VBScript indexes from 1
                length = m.group("b")
                edits.append((m.start(), m.end(), PlagVbs._quote(
                    target[start:] if length is None else target[start:start + int(length)])))
        for m in _VBS_LEFT_RIGHT_RE.finditer(skel):
            if _whole(ends, m, ("t",)):
                target, count = value(m, "t"), int(m.group("n"))
                cut = target[:count] if m.group("m").lower() == "left" else target[-count:] if count else ""
                edits.append((m.start(), m.end(), PlagVbs._quote(cut)))
        for m in _VBS_CASE_RE.finditer(skel):
            if _whole(ends, m, ("t",)):
                name, target = m.group("m").lower(), value(m, "t")
                if name in ("ucase", "lcase") and not target.isascii():
                    continue                                 # the case of a letter past ASCII follows the machine
                if name in ("trim", "ltrim", "rtrim"):       # only spaces: a tab or a newline at an end stays
                    folded = target.strip(" ") if name == "trim" else target.lstrip(" ") if name == "ltrim" else target.rstrip(" ")
                else:
                    folded = PlagVbs._CASE_TRIM_OPS[name](target)
                edits.append((m.start(), m.end(), PlagVbs._quote(folded)))
        return PlagLiteral.disjoint(edits)

    def apply(self, text, ctx):
        if "(" not in text:
            return PassResult()
        hits = 0
        for _ in range(20):
            edits = self._round(text)
            if not edits:
                break
            text = PlagLiteral.apply_edits(text, edits)
            hits += len(edits)
        if not hits:
            return PassResult()
        return PassResult(text, records=[Record(self.label, f"{hits} call(s)")])


class VbsBase64Literal(Pass):
    id = "vbs.base64_literal"
    kind = Kind.DECODE
    languages = frozenset({Lang.VBSCRIPT})
    replaces = ("legacy.vbs.decode_base64_literals",)
    label = "decoded VBScript base64 literal(s)"

    def apply(self, text, ctx):
        found = PlagLiteral.scan(text, VBS)
        edits = []
        for start, end, kind in found.literals:
            if end - start < PlagEncode.MIN_B64_LEN + 2 or not found.terminated(text, (start, end, kind)):
                continue
            decoded = PlagEncode.decode_base64(_vbs_value(text, start, end))
            if decoded is not None:
                edits.append((start, end, PlagVbs._quote(decoded)))
        return _result(text, edits, self.label, f"{len(edits)} literal(s)")


# PowerShell

def _subexpressions(text: str, start: int, end: int) -> list[tuple[int, int]]:
    """The `$( ... )` code inside the double-quoted literal [start, end)."""
    out, i = [], start
    while True:
        i = text.find("$(", i, end)
        if i < 0:
            return out
        depth, j = 0, i + 1
        while j < end:
            c = text[j]
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        if j >= end:
            return out
        out.append((i + 2, j))
        i = j + 1


def in_code(found, text: str, start: int, end: int) -> bool:
    """Does the span [start, end) sit in PowerShell code: outside every
    literal, or inside a `$( ... )` of a double-quoted one?"""
    k = bisect.bisect_right(found.starts, start) - 1
    if k < 0:
        return True
    lit_start, lit_end, kind = found.literals[k]
    if start >= lit_end:
        return True
    if kind != "str" or text[lit_start] != '"' or end > lit_end:
        return False
    return any(lo <= start and end <= hi for lo, hi in _subexpressions(text, lit_start, lit_end))


def _literal_group(found, m: re.Match, group: str) -> bool:
    k = bisect.bisect_left(found.starts, m.start(group))
    return k < len(found.literals) and found.literals[k][0] == m.start(group) and found.literals[k][1] == m.end(group)


class PsConcat(Pass):
    """`'a' + 'b'` -> `'ab'` between two whole literals. The legacy pass is a
    regular expression that tries every position, so a long run of quotes made
    it quadratic; this one reads the literals the lexer found and the text
    between each neighbouring pair. A double-quoted literal that interpolates
    is left alone: joined into a single-quoted one its `$name` would stop
    meaning the variable."""

    id = "ps.concat"
    kind = Kind.FOLD
    languages = Lang.PS_LIKE
    replaces = ("legacy.ps.fold_string_concatenation",)
    literals = "concat"
    label = "folded literal string concatenation"
    _PLUS_RE = re.compile(r"\s*\+\s*")
    # What binds tighter than `+` in PowerShell, measured on 5.1: an index or a member on the second literal
    # (`'a' + 'bcd'[1]` is `ac`), `*`, `/`, `%`, `-f`, `..`, and the comma (`'ht'+'tp','x'+'y'` is `http xy`).
    _TIGHTER_AFTER_RE = re.compile(r"[ \t]*(?:[\[.*/%,]|::|-f\b)", re.IGNORECASE)
    # ... and in front of a chain of literals: the same operators, a cast (`[int]'1' + '2'` is 3), the unary
    # operators, and a `+` or `-` whose left operand is not a literal (`5 + '1' + '2'` is 8, and an array on
    # the left would get two elements, not one).
    _TIGHTER_BEFORE_RE = re.compile(r"(?:[\]*/%,!.+\-]|-(?:f|join|split|c?i?split|not|bnot))[ \t]*$", re.IGNORECASE)

    def _clean_heads(self, text: str, spans) -> list:
        """For each literal: is the chain of `literal + literal + ...` it belongs to free of a tighter operator
        in front of its first literal?"""
        clean, head = [], True
        for i, (start, _end) in enumerate(spans):
            if i == 0 or self._PLUS_RE.fullmatch(text, spans[i - 1][1], start) is None:
                head = self._TIGHTER_BEFORE_RE.search(text, max(0, start - 16), start) is None
            clean.append(head)
        return clean

    def apply(self, text, ctx):
        if "+" not in text:
            return PassResult()
        spans = PlagLiteral.ps_spans(text)
        clean = self._clean_heads(text, spans)
        edits, i = [], 0
        while i + 1 < len(spans):
            (first_start, first_end), (second_start, second_end) = spans[i], spans[i + 1]
            first, second = text[first_start:first_end], text[second_start:second_end]
            if (self._PLUS_RE.fullmatch(text, first_end, second_start) is None
                    or (first[0] == '"' and "$" in first) or (second[0] == '"' and "$" in second)
                    or not clean[i] or self._TIGHTER_AFTER_RE.match(text, second_end)):
                i += 1
                continue
            joined = PlagDeobfus._unescape_ps_string(first) + PlagDeobfus._unescape_ps_string(second)
            edits.append((first_start, second_end, PlagDeobfus._make_ps_literal(joined)))
            i += 2
        return _result(text, edits, self.label, f"{len(edits)} pair(s)")


class PsFormat(Pass):
    """`'{0}.com' -f 'example'` -> `'example.com'`, with whole literals as the
    format and every argument, and the call ending its expression."""

    id = "ps.format"
    kind = Kind.FOLD
    languages = Lang.PS_LIKE
    replaces = ("legacy.ps.fold_format_operator",)
    label = "folded -f format operator on literals"
    _OP_RE = re.compile(r"\s*-f\s*", re.IGNORECASE)
    _COMMA_RE = re.compile(r"\s*,\s*")
    _END_RE = re.compile(r"\s*(?=[)\];]|\n|$)")
    _SLOT_RE = re.compile(r"\{(\d+)\}")

    def apply(self, text, ctx):
        if "-f" not in text.lower():
            return PassResult()
        spans = PlagLiteral.ps_spans(text)
        by_start = {start: k for k, (start, _end) in enumerate(spans)}
        edits, placeholders, k = [], 0, 0
        while k < len(spans):
            start, end = spans[k]
            op = self._OP_RE.match(text, end)
            first = by_start.get(op.end()) if op else None
            if first is None:
                k += 1
                continue
            last = first
            while True:
                comma = self._COMMA_RE.match(text, spans[last][1])
                nxt = by_start.get(comma.end()) if comma else None
                if nxt is None:
                    break
                last = nxt
            tail = self._END_RE.match(text, spans[last][1])
            if tail is None:
                k += 1
                continue
            args = [PlagDeobfus._unescape_ps_string(text[a:b]) for a, b in spans[first:last + 1]]
            used = 0

            def slot(pm: re.Match) -> str:
                nonlocal used
                index = int(pm.group(1))
                if 0 <= index < len(args):
                    used += 1
                    return args[index]
                return pm.group(0)

            result = self._SLOT_RE.sub(slot, PlagDeobfus._unescape_ps_string(text[start:end]))
            if used:
                placeholders += used
                edits.append((start, tail.end(), PlagDeobfus._make_ps_literal(result)))
            k = last + 1
        return _result(text, edits, self.label, f"{placeholders} placeholder(s)")


_ESCAPED_SUBEXPR_RE = re.compile(r"(?<!`)((?:``)*`)\$\(")
_DOLLAR_MARK, _HERE_MARK = "\x01", "\x02"


class PsSubexpressions(Pass):
    """`"$([char]72)$([char]105)"` -> `"Hi"`, as PlagFold.fold_subexpressions does it, with two
    things that function does not know: an escaped `` `$( `` is text, not a subexpression, and
    the body of a single-quoted here-string is data (code for the layer a handoff opens from it).
    Both are held back from it."""

    id = "ps.subexpressions"
    kind = Kind.FOLD
    languages = Lang.PS_LIKE
    replaces = ("legacy.ps.fold_subexpressions",)
    literals = "off"
    label = "collapsed $(...) subexpressions"

    def apply(self, text, ctx):
        if "$(" not in text:
            return PassResult()
        masked, bodies = text, []
        if _DOLLAR_MARK not in text and _HERE_MARK not in text:
            masked = _ESCAPED_SUBEXPR_RE.sub(lambda m: m.group(1) + _DOLLAR_MARK + "(", text)
            if "@'" in text:
                pieces, last = [], 0
                for start, end, kind in PlagLiteral.scan(text, PS).literals:
                    if kind == "here" and text[start + 1] == "'":
                        pieces.append(masked[last:start])
                        pieces.append(f"{_HERE_MARK}{len(bodies)}{_HERE_MARK}")
                        bodies.append(text[start:end])
                        last = end
                masked = "".join(pieces) + masked[last:] if bodies else masked
        new, changed, detail = PlagFold.fold_subexpressions(masked)
        if not changed:
            return PassResult()
        new = new.replace(_DOLLAR_MARK, "$")
        for n, original in enumerate(bodies):
            new = new.replace(f"{_HERE_MARK}{n}{_HERE_MARK}", original)
        return PassResult(new, records=[Record(self.label, detail)]) if new != text else PassResult()


class PsBackticks(Pass):
    """`i`ex` -> `iex`: a backtick between two letters or digits, in code. The
    legacy pass cuts the text at the literals a regex finds, so a `"`r`n"` nested
    in the `$( )` of a double-quoted string was read as code and lost its
    backtick (PowerShellGet's own module has six); this one reads the lexer's
    literals, here-strings and nested strings included."""

    id = "ps.backticks"
    kind = Kind.NORMALIZE
    languages = Lang.PS_LIKE
    replaces = ("legacy.ps.strip_junk_backticks",)
    label = "stripped junk backtick escapes"
    _TICK_RE = re.compile(r"(?<=[A-Za-z0-9])`(?=[A-Za-z0-9])")

    def apply(self, text, ctx):
        if "`" not in text:
            return PassResult()
        skeleton = PlagLiteral.skeleton(text, PS)
        edits = [(m.start(), m.end(), "") for m in self._TICK_RE.finditer(skeleton)]
        return _result(text, edits, self.label, f"{len(edits)} backtick(s)")


def js_replacements() -> dict[str, list[Pass]]:
    """Legacy JScript pass id -> the token-aware passes that take its place,
    in the order the legacy pass ran."""
    return {
        "legacy.js.resolve_char_codes": [JsCharCodes()],
        "legacy.js.decode_encodings": [JsDecodeCalls(), JsEscapes(), JsBase64Literal()],
        "legacy.js.fold_concatenation": [JsConcat()],
        "legacy.js.fold_string_methods": [JsStringMethods()],
    }


def vbs_replacements() -> dict[str, list[Pass]]:
    return {
        "legacy.vbs.resolve_chr": [VbsChr()],
        "legacy.vbs.fold_concatenation": [VbsAmp()],
        "legacy.vbs.resolve_string_calls": [VbsStringCalls()],
        "legacy.vbs.decode_base64_literals": [VbsBase64Literal()],
    }


def ps_replacements() -> dict[str, list[Pass]]:
    return {
        "legacy.ps.fold_string_concatenation": [PsConcat()],
        "legacy.ps.fold_format_operator": [PsFormat()],
        "legacy.ps.strip_junk_backticks": [PsBackticks()],
        "legacy.ps.fold_subexpressions": [PsSubexpressions()],
    }
