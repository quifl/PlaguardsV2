"""Containers: an HTA, a web page, a WSF job, an SCT scriptlet or an XSL style sheet holds scripts in markup.

The scripts are layers of their own (`container.extract`): each `<script>` and `<msxsl:script>` block, each inline event
handler (`onclick="..."`) and each `javascript:` or `vbscript:` URL is read as a stage in its language, behind an
EXTRACT edge, and left in the container as a layer marker. The container keeps its markup, so what the file is and
where each script sits stay readable.

- The language is the block's own words, `language="VBScript"` or `type="text/vbscript"`; a block that names none is
  JScript, the default of Internet Explorer and of the script host. A name this reader does not know (PerlScript, Python)
  is not opened, and a block with a `src` has no text here: it is noted, never fetched.
- The text of a block is what is between its tags, with a CDATA wrapper and the `<!--` and `-->` lines old pages put
  round a script taken off. An inline handler or URL is the attribute's text with its HTML entities read.
- A block that is encoded by the Windows Script Encoder (`language="VBScript.Encode"`) keeps its language; the decoder
  of the script layer opens the encoding.

Nothing is fetched, rendered or executed: the text is only read, with bounded scans.
"""
from __future__ import annotations

import html
import re

from .PlagArtifact import Edge, Lang
from .PlagPassApi import Kind, Pass, PassResult, Record
from .PlagShellArgs import ShellStage, build_result

MAX_BLOCKS = 200
MAX_TAG_CHARS = 20_000
MAX_HANDLER_CHARS = 20_000

_OPEN_RE = re.compile(r"<(?P<tag>(?:msxsl:)?script)\b", re.IGNORECASE)
_ATTR_RE = re.compile(r"""(?P<name>[A-Za-z_:][\w:.-]*)\s*=\s*(?:"(?P<d>[^"]*)"|'(?P<s>[^']*)'|(?P<u>[^\s"'<>=`]+))""")
_HANDLER_RE = re.compile(
    r"""(?<![\w-])(?P<name>on[a-z]{3,24})\s*=\s*(?P<q>["'])(?P<body>(?:(?!(?P=q)).){1,%d})(?P=q)""" % MAX_HANDLER_CHARS,
    re.IGNORECASE | re.DOTALL)
_URL_RE = re.compile(
    r"""(?<![\w-])(?:href|src|action|formaction|data|background|codebase)\s*=\s*(?P<q>["'])\s*(?P<scheme>javascript|vbscript)\s*:"""
    r"""(?P<body>(?:(?!(?P=q)).){1,%d})(?P=q)""" % MAX_HANDLER_CHARS,
    re.IGNORECASE | re.DOTALL)
_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)

_VBS_NAMES = ("vbscript", "vbs")
_JS_NAMES = ("jscript", "javascript", "ecmascript", "js")
_JS_TYPES = ("text/javascript", "application/javascript", "text/jscript", "text/ecmascript", "application/x-javascript",
             "application/ecmascript")


def _language(attributes: dict):
    """The language a script block names: Lang.*, or None for one this reader does not know."""
    named = (attributes.get("language") or "").strip().lower()
    typed = (attributes.get("type") or "").strip().lower().split(";")[0].strip()
    if named:
        base = re.match(r"[a-z]*", named).group(0)      # `JScript.Encode` and `JavaScript1.2` name JScript and JavaScript
        if base in _VBS_NAMES:
            return Lang.VBSCRIPT
        if base in _JS_NAMES:
            return Lang.JAVASCRIPT
        return None
    if typed:
        if typed in ("text/vbscript", "text/vbs"):
            return Lang.VBSCRIPT
        return Lang.JAVASCRIPT if typed in _JS_TYPES else None
    return Lang.JAVASCRIPT


def _attributes(tag_text: str) -> dict:
    found = {}
    for m in _ATTR_RE.finditer(tag_text):
        found.setdefault(m.group("name").lower(), m.group("d") if m.group("d") is not None else
                         m.group("s") if m.group("s") is not None else m.group("u"))
    return found


def _tag_end(text: str, at: int) -> int:
    """Where the tag that starts at `at` ends (the `>` outside quotes), or -1."""
    quote = ""
    for k in range(at, min(len(text), at + MAX_TAG_CHARS)):
        c = text[k]
        if quote:
            if c == quote:
                quote = ""
        elif c in "\"'":
            quote = c
        elif c == ">":
            return k
    return -1


def _trim(text: str, start: int, end: int) -> tuple[int, int]:
    while start < end and text[start] in " \t\r\n":
        start += 1
    while end > start and text[end - 1] in " \t\r\n":
        end -= 1
    return start, end


def _body_span(text: str, start: int, end: int) -> tuple[int, int]:
    """The code of a block: with the CDATA wrapper, and the old `<!--` and `-->` lines, taken off."""
    start, end = _trim(text, start, end)
    if text.startswith("<![CDATA[", start) and text.endswith("]]>", start, end):
        start, end = _trim(text, start + 9, end - 3)
    if text.startswith("<!--", start):
        eol = text.find("\n", start, end)
        if eol != -1 and not text[start + 4:eol].strip():
            start = eol + 1                             # the opening line is only the marker
        elif eol == -1:
            return start, start
    last = text.rfind("\n", start, end)
    tail = text[last + 1:end].strip() if last != -1 else ""
    if last != -1 and tail.lstrip("/' ").rstrip() == "-->":
        end = last                                      # the closing line is only the marker (`//-->`, `' -->`)
    return _trim(text, start, end)


def blocks(text: str) -> tuple[list, list]:
    """(the script stages of the container as ShellStages, notes about the ones that were left)."""
    stages: list = []
    notes: list = []
    covered: list = []                                  # spans of script blocks: handlers inside them are code, not markup
    for m in _OPEN_RE.finditer(text):
        if len(stages) >= MAX_BLOCKS:
            notes.append("more script blocks than are opened")
            break
        if any(lo <= m.start() < hi for lo, hi in covered):
            continue
        end_tag = _tag_end(text, m.end())
        if end_tag == -1:
            continue
        attributes = _attributes(text[m.end():end_tag])
        close = re.compile(r"</\s*" + re.escape(m.group("tag")) + r"\s*>", re.IGNORECASE).search(text, end_tag + 1)
        if close is None or text[end_tag - 1] == "/":
            continue
        covered.append((m.start(), close.end()))
        if "src" in attributes and not text[end_tag + 1:close.start()].strip():
            notes.append(f"script src={attributes['src'][:80]!r}: an external file, not fetched")
            continue
        language = _language(attributes)
        if language is None:
            notes.append(f"a script block in a language this reader does not know ({attributes.get('language') or attributes.get('type')})")
            continue
        start, end = _body_span(text, end_tag + 1, close.start())
        if end > start:
            stages.append(ShellStage(start, end, text[start:end], f"{m.group('tag').lower()} {language}", language))
    stripped = _COMMENT_RE.sub(lambda c: " " * len(c.group(0)), text)
    for pattern, scheme_group in ((_HANDLER_RE, None), (_URL_RE, "scheme")):
        for m in pattern.finditer(stripped):
            if len(stages) >= MAX_BLOCKS:
                break
            if any(lo <= m.start() < hi for lo, hi in covered):
                continue
            body = html.unescape(m.group("body"))
            language = Lang.JAVASCRIPT
            kind = "handler " + m.group("name").lower() if scheme_group is None else "url " + m.group("scheme").lower()
            if scheme_group is not None and m.group("scheme").lower() == "vbscript":
                language = Lang.VBSCRIPT
            elif scheme_group is None:
                lowered = body.lstrip().lower()
                if lowered.startswith("vbscript:"):
                    body, language = body.lstrip()[len("vbscript:"):], Lang.VBSCRIPT
                elif lowered.startswith("javascript:"):
                    body = body.lstrip()[len("javascript:"):]
            stages.append(ShellStage(m.start("body"), m.end("body"), body, kind, language))
    return stages, notes


class ContainerExtract(Pass):
    id = "container.extract"
    kind = Kind.EXTRACT
    languages = frozenset({Lang.HTA, Lang.WSF})
    label = "opened the scripts of a container as layers"

    def apply(self, text, ctx):
        if "<" not in text:
            return PassResult()
        stages, notes = blocks(text)
        result = build_result(text, stages, self.label, edge=Edge.EXTRACT)
        result.notes.extend(Record("container", note) for note in notes)
        return result


def passes() -> list:
    return [ContainerExtract()]
