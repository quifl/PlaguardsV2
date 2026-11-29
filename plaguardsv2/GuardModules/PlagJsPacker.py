"""The `eval(function(p,a,c,k,e,d){...}('payload',base,count,'words'.split('|'),0,{}))` packer (C6).

A packed script is a short text whose words were replaced by their numbers in a dictionary, and a stock function that
puts them back. Running that function would be running the sample, so this does not: it recognises the function by
its text (two known bodies, whitespace aside: the base 62 one and the `toString(base)` one; anything else is left
alone) and does what that text does, in Python. The result is the script the sample runs next, opened as a layer.

What the stock function does, for a base up to 62 and a dictionary of `count` words: every word of the payload (a run
of letters, digits and underscores) is looked up by its number, written in the base (digits, then lower-case letters,
then, from 36 on, the characters from `chr(65)`, as `c + 29`), and replaced by the dictionary's word, or kept when
the dictionary's entry is empty. A word the dictionary has no entry for would come out as the text `undefined`, so
such a payload is not decoded. A replacement text that JavaScript reads specially (`$&`) is not decoded either.

Checked against cscript.exe: tools/oracle/packer_check.py packs generated scripts in both forms and compares what the
function returns, run by the script host, with what this gives. Nothing is executed here.
"""
from __future__ import annotations

import re

from .PlagArtifact import Edge, Lang
from .PlagPassApi import Kind, Pass, PassResult, Record
from .PlagShellArgs import ShellStage, build_result

MAX_BODY = 4_000
MAX_PAYLOAD = 8_000_000
MAX_COUNT = 200_000
MAX_BLOCKS = 16

# The two bodies this reads (compared with the whitespace taken out).
BASE62 = ("e=function(c){return(c<a?'':e(parseInt(c/a)))+((c=c%a)>35?String.fromCharCode(c+29):c.toString(36))};"
          "if(!''.replace(/^/,String)){while(c--){d[e(c)]=k[c]||e(c)}k=[function(e){return d[e]}];"
          "e=function(){return'\\\\w+'};c=1};while(c--){if(k[c]){p=p.replace(new RegExp('\\\\b'+e(c)+'\\\\b','g'),k[c])}}return p")
TOSTRING = ("e=function(c){return c.toString(a)};if(!''.replace(/^/,String)){while(c--)r[e(c)]=k[c]||e(c);"
            "k=[function(e){return r[e]}];e=function(){return'\\\\w+'};c=1};"
            "while(c--)if(k[c])p=p.replace(new RegExp('\\\\b'+e(c)+'\\\\b','g'),k[c]);return p")

_HEAD_RE = re.compile(r"eval\s*\(\s*(?P<fn>function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*(?P<d>[dr])\s*\)\s*\{)")
_STR = r"""(?P<q{n}>['"])(?P<s{n}>(?:\\.|(?!(?P=q{n}))[^\\\r\n])*)(?P=q{n})"""
_TAIL_RE = re.compile(
    r"\}\s*\(\s*" + _STR.format(n=1) + r"\s*,\s*(?P<a>\d{1,3})\s*,\s*(?P<c>\d{1,6})\s*,\s*" + _STR.format(n=2)
    + r"""\s*\.\s*split\s*\(\s*(?P<q3>['"])\|(?P=q3)\s*\)\s*(?:,\s*0\s*,\s*\{\s*\}\s*)?\)\s*\)""", re.DOTALL)
_ESCAPE_RE = re.compile(r"\\(?:x([0-9A-Fa-f]{2})|u([0-9A-Fa-f]{4})|([0-7]{1,3})|(.))", re.DOTALL)
_SIMPLE = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v"}
_WORD_RE = re.compile(r"\w+", re.ASCII)


def _squash(text: str) -> str:
    return re.sub(r"\s+", "", text)


def _unescape(body: str) -> str:
    def swap(m: re.Match) -> str:
        if m.group(1):
            return chr(int(m.group(1), 16))
        if m.group(2):
            return chr(int(m.group(2), 16))
        if m.group(3):
            return chr(int(m.group(3), 8) & 0xFF)
        return _SIMPLE.get(m.group(4), m.group(4))
    return _ESCAPE_RE.sub(swap, body)


def _digit(n: int) -> str:
    return "0123456789abcdefghijklmnopqrstuvwxyz"[n]


def word(number: int, base: int, base62_form: bool) -> str:
    """The text the packer's `e(number)` makes."""
    if not base62_form:
        out = ""
        while True:
            out = _digit(number % base) + out
            number //= base
            if not number:
                return out
    prefix = "" if number < base else word(number // base, base, True)
    number %= base
    return prefix + (chr(number + 29) if number > 35 else _digit(number))


def unpack(payload: str, base: int, count: int, keys: list, base62_form: bool):
    """The script the packed text stands for, or None when the stock function would not give a clean one."""
    if not 2 <= base <= (62 if base62_form else 36) or not 0 < count <= MAX_COUNT:
        return None
    if any(re.search(r"\$[$&`']", key) for key in keys):
        return None                                     # a replacement text JavaScript reads specially
    table = {}
    for number in range(count - 1, -1, -1):
        code = word(number, base, base62_form)
        table[code] = keys[number] if number < len(keys) and keys[number] else code
    missing = False

    def swap(m: re.Match) -> str:
        nonlocal missing
        found = table.get(m.group(0))
        if found is None:
            missing = True
            return m.group(0)
        return found
    result = _WORD_RE.sub(swap, payload)
    return None if missing else result


def blocks(text: str) -> list:
    """(start, end, unpacked) for each packed `eval(...)` in the text: the span is the function and its call."""
    found = []
    for head in _HEAD_RE.finditer(text):
        if len(found) >= MAX_BLOCKS:
            break
        tail = _TAIL_RE.search(text, head.end(), head.end() + MAX_BODY + MAX_PAYLOAD)
        if tail is None or tail.start() - head.end() > MAX_BODY:
            continue
        # The function's text, up to the brace that opens its call: one of the two known bodies, and the name it gives its
        # dictionary the one that body uses.
        body = _squash(text[head.end():tail.start()])
        if body == _squash(BASE62) and head.group("d") == "d":
            base62_form = True
        elif body == _squash(TOSTRING) and head.group("d") == "r":
            base62_form = False
        else:
            continue
        keys = _unescape(tail.group("s2")).split("|")
        unpacked = unpack(_unescape(tail.group("s1")), int(tail.group("a")), int(tail.group("c")), keys, base62_form)
        if unpacked is not None:
            found.append((head.start("fn"), tail.end() - 1, unpacked))
    return found


class JsUnpack(Pass):
    id = "decode.jspacker"
    kind = Kind.DECODE
    languages = frozenset({Lang.JAVASCRIPT})
    label = "unpacked a script a packer made of its words"

    def apply(self, text, ctx):
        if "function" not in text or "split" not in text:
            return PassResult()
        stages = [ShellStage(start, end, unpacked, "packer", Lang.JAVASCRIPT) for start, end, unpacked in blocks(text)]
        result = build_result(text, stages, self.label, edge=Edge.DECODE)
        if result.children:
            result.records = [Record(self.label, f"{len(result.children)} script(s)")]
        return result


def passes() -> list:
    return [JsUnpack()]
