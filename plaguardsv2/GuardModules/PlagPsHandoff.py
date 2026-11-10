"""Stages one script hands to another interpreter run, opened as child layers.

The argument of Invoke-Expression, the string given to [ScriptBlock]::Create,
the -EncodedCommand or -Command of a nested powershell: each is a script in
its own right. Taken out of the parent and given its own layer, it gets the
passes for its language and its indicators are traced to it, and the parent
keeps a `<<layer N>>` marker where it was.

Only stages whose text is already a complete literal are taken; nothing is
executed or guessed.
"""
from __future__ import annotations

import re

from . import (PlagCmdParse, PlagDeobfus, PlagEval, PlagJsLayer, PlagLiteral, PlagScan, PlagShellArgs, PlagVbs,
               PlagVbsLayer)
from .PlagArtifact import Lang
from .PlagPassApi import Kind, Pass, PassResult, Record
from .PlagShellArgs import ShellStage, build_result


def _js_requote(value: str, quote: str) -> str:
    return value.replace("\\", "\\\\").replace(quote, "\\" + quote).replace("\n", "\\n").replace("\r", "\\r")


def _vbs_requote(value: str, quote: str) -> str:
    return value.replace('"', '""')


def _shell_stages(text: str, language: str, finder) -> list[ShellStage]:
    """`finder` (encoded_commands / command_strings) over a PowerShell parent,
    or over the command lines a JScript / VBScript parent holds in strings."""
    if language in Lang.PS_LIKE:
        return finder(text, PlagDeobfus._find_string_spans(text), ps_literals=True)
    if language == Lang.JAVASCRIPT:
        stages = PlagShellArgs.in_literals(text, PlagJsLayer.string_spans(text), PlagJsLayer.unquote, _js_requote)
    elif language == Lang.VBSCRIPT:
        stages = PlagShellArgs.in_literals(text, PlagVbsLayer.code_strings(text), PlagVbs._unquote, _vbs_requote)
    else:
        return []
    wanted = "-EncodedCommand" if finder is PlagShellArgs.encoded_commands else "-Command"
    return [st for st in stages if st.detail == wanted]


class ShellEncodedHandoff(Pass):
    """`-EncodedCommand <base64>`: the decoded command becomes its own layer."""

    id = "handoff.shell.enc"
    kind = Kind.HANDOFF
    languages = Lang.PS_LIKE | {Lang.JAVASCRIPT, Lang.VBSCRIPT}
    replaces = ("legacy.ps.decode_encoded_command",)
    label = "opened -EncodedCommand stage(s) as their own layer"

    def apply(self, text, ctx):
        stages = _shell_stages(text, ctx.artifact.language, PlagShellArgs.encoded_commands)
        return build_result(text, stages, self.label)


class ShellCommandHandoff(Pass):
    """`powershell -Command "<script>"`: the script becomes its own layer."""

    id = "handoff.shell.command"
    kind = Kind.HANDOFF
    languages = Lang.PS_LIKE | {Lang.JAVASCRIPT, Lang.VBSCRIPT}
    label = "opened powershell -Command script(s) as their own layer"

    def apply(self, text, ctx):
        stages = _shell_stages(text, ctx.artifact.language, PlagShellArgs.command_strings)
        return build_result(text, stages, self.label)


_IEX = r"(?:Invoke-" r"Expression|iex)"
_IEX_RE = re.compile(rf"(?<![\w$.\-]){_IEX}(?![\w-])", re.IGNORECASE)
# -Command, abbreviated or not, with its value after a blank or a colon.
_COMMAND_PARAM_RE = re.compile(r"-c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?(?![\w-])(?:\s*:)?\s*", re.IGNORECASE)
# `& (Get-Command iex) '...'`: the command looked up, then run.
_INDIRECT_IEX_RE = re.compile(
    r"&\s*\(\s*(?:Get-Command|gcm)\s+['\"]?(?:Invoke-" r"Expression|iex)['\"]?\s*\)", re.IGNORECASE)
_SCRIPTBLOCK = r"\[(?:System\.Management\.Automation\.)?Script" r"Block\]"
_SCRIPTBLOCK_RE = re.compile(_SCRIPTBLOCK + r"::Create\s*\(\s*", re.IGNORECASE)
_SCRIPTBLOCK_CAST_RE = re.compile(_SCRIPTBLOCK + r"\s*(?=['\"@])", re.IGNORECASE)
_INVOKE_SCRIPT_RE = re.compile(r"\.Invoke" r"Script\s*\(\s*", re.IGNORECASE)
_NEW_SCRIPTBLOCK_RE = re.compile(r"\.New" r"ScriptBlock\s*\(\s*", re.IGNORECASE)
# What may follow a complete argument: the end of the statement or pipeline,
# a closing bracket, or a comment.
_STATEMENT_END_RE = re.compile(r"[ \t]*(?:$|[;|})\n]|\x00CMT)")


def literal_value(text: str, start: int) -> tuple[str, int] | None:
    """(value, end) for the PowerShell string literal at `start`, if it is
    fully static: single-quoted, or double-quoted with nothing to interpolate
    and no subexpression. Here-strings count."""
    if start >= len(text):
        return None
    if text[start] == "@":
        here = PlagLiteral.match_here(text, start)
        if here is None:
            return None
        quote, body, end = here
        if quote == "'":
            return body, end
        if "$(" in body:
            return None
        value = PlagEval.expand_double_quoted(body, {})
        return (value, end) if isinstance(value, str) else None
    if text[start] not in "'\"":
        return None
    end = PlagScan.literal_end(text, start)
    if end - start < 2 or text[end - 1] != text[start]:
        return None
    if text[start] == "'":
        return PlagDeobfus._unescape_ps_string(text[start:end]), end
    body = text[start + 1:end - 1]
    # A subexpression is code run at that point; `$(1+1)` is foldable but
    # `$(whoami)` is not, and neither is a static stage. An escaped `$(` is text.
    if _SUBEXPR_RE.search(body):
        return None
    value = PlagEval.expand_double_quoted(_mark_doubled_quotes(body), {})
    if not isinstance(value, str):
        return None
    return value.replace(_DOUBLED, '"'), end


_DOUBLED = "\x01"
# A `$(` that no backtick escapes: an even run of backticks, possibly none, in front.
_SUBEXPR_RE = re.compile(r"(?<!`)(?:``)*\$\(")


def _mark_doubled_quotes(body: str) -> str:
    """A body with each `""` (one quote, in a double-quoted string) swapped for a marker, so
    the escape reader that follows sees what the string holds; backtick pairs are left whole."""
    if '""' not in body:
        return body
    out, i, n = [], 0, len(body)
    while i < n:
        c = body[i]
        if c == "`" and i + 1 < n:
            out.append(body[i:i + 2])
            i += 2
        elif c == '"' and body[i + 1:i + 2] == '"':
            out.append(_DOUBLED)
            i += 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _skip_ws(text: str, i: int) -> int:
    while i < len(text) and text[i] in " \t":
        i += 1
    return i


def _literal_after(text: str, i: int):
    """A literal at `i`, possibly wrapped in parentheses: (start, end, value)."""
    i = _skip_ws(text, i)
    opens, first = 0, i
    while i < len(text) and text[i] == "(":
        opens += 1
        i = _skip_ws(text, i + 1)
    found = literal_value(text, i)
    if found is None:
        return None
    value, j = found
    while opens:
        j = _skip_ws(text, j)
        if j >= len(text) or text[j] != ")":
            return None
        j += 1
        opens -= 1
    return first, j, value


def _literal_before(text: str, pipe: int, by_end: dict):
    """The literal piped into the `|` at index `pipe`, possibly wrapped in
    parentheses: (start, end, value). `by_end` maps a literal's end to its span."""
    j = pipe - 1
    while j >= 0 and text[j] in " \t":
        j -= 1
    closes = 0
    while j >= 0 and text[j] == ")":
        closes += 1
        j -= 1
        while j >= 0 and text[j] in " \t":
            j -= 1
    span = by_end.get(j + 1)
    if span is None:
        return None
    start, k = span[0], span[0] - 1
    for _ in range(closes):
        while k >= 0 and text[k] in " \t":
            k -= 1
        if k < 0 or text[k] != "(":
            return None
        start, k = k, k - 1
    # The literal has to be the whole pipeline input: in `irm 'url' | iex` what
    # reaches iex is irm's output, not the literal.
    while k >= 0 and text[k] in " \t":
        k -= 1
    if k >= 0 and text[k] not in "\n;{(|=":
        return None
    found = literal_value(text, span[0])
    if found is None:
        return None
    end = span[1]
    for _ in range(closes):
        end = _skip_ws(text, end)
        if end >= len(text) or text[end] != ")":
            return None
        end += 1
    return start, end, found[0]


class IexHandoff(Pass):
    """The literal handed to Invoke-Expression (argument or pipeline input,
    called directly or through `& (Get-Command iex)`), to [ScriptBlock]::Create,
    NewScriptBlock or InvokeScript, or cast to [ScriptBlock]. The literal must
    be the whole argument: in `iex ('a' + $b)` the script is not static."""

    id = "handoff.ps.iex"
    kind = Kind.HANDOFF
    languages = Lang.PS_LIKE
    label = "opened script(s) run by Invoke-Expression / ScriptBlock as their own layer"

    def apply(self, text, ctx):
        # Here-strings are literals too: `@'...'@ | iex` pipes one.
        spans = [(s, e) for s, e, _k in PlagLiteral.scan(text, PlagLiteral.PS).literals]
        by_end = {span[1]: span for span in spans}
        stages = []
        calls = sorted([*_IEX_RE.finditer(text), *_INDIRECT_IEX_RE.finditer(text)], key=lambda m: m.start())
        for m in calls:
            if PlagDeobfus._inside_any_span(m, spans):
                continue
            after = m.end()
            param = _COMMAND_PARAM_RE.match(text, _skip_ws(text, after))
            if param:
                after = param.end()
            found = _literal_after(text, after)
            if found is not None and _STATEMENT_END_RE.match(text, found[1]):
                start, end, value = found
                stages.append(ShellStage(start, end, value, "Invoke-Expression",
                                         prefix=" " if start == m.end() else ""))
                continue
            k = m.start() - 1
            while k >= 0 and text[k] in " \t":
                k -= 1
            if k >= 0 and text[k] == "|":
                found = _literal_before(text, k, by_end)
                if found is not None:
                    start, end, value = found
                    stages.append(ShellStage(start, end, value, "Invoke-Expression (pipeline)"))
        for pattern, detail in ((_SCRIPTBLOCK_RE, "[ScriptBlock]::Create"), (_INVOKE_SCRIPT_RE, "InvokeScript"),
                                (_NEW_SCRIPTBLOCK_RE, "NewScriptBlock"), (_SCRIPTBLOCK_CAST_RE, "[ScriptBlock] cast")):
            for m in pattern.finditer(text):
                if PlagDeobfus._inside_any_span(m, spans):
                    continue
                found = literal_value(text, m.end())
                if found is None:
                    continue
                value, end = found
                # A call must close right after the literal: `Create('a' + $b)` is not static.
                # A cast binds to the literal alone.
                close = _skip_ws(text, end)
                if pattern is _SCRIPTBLOCK_CAST_RE or (close < len(text) and text[close] == ")"):
                    stages.append(ShellStage(m.end(), end, value, detail))
        if not stages:
            return PassResult()
        return build_result(text, stages, self.label)


_EXE_START = r"(?<![\w.\-])"
# `cmd /c ...`, `C:\Windows\System32\cmd.exe /q /c ...`, and the quoted path a
# call operator takes: `& 'C:\Windows\System32\cmd.exe' /c ...`.
_PS_CMD_RE = re.compile(_EXE_START + r"cmd(?:\.exe)?" + PlagCmdParse.CMD_SWITCHES + r"(?=[ \t\"'])[ \t]*",
                        re.IGNORECASE)
_PS_CMD_QUOTED_RE = re.compile(r"(?P<q>['\"])[^'\"\n]*?" + _EXE_START + r"cmd(?:\.exe)?(?P=q)"
                               + PlagCmdParse.CMD_SWITCHES + r"(?=[ \t\"'])[ \t]*", re.IGNORECASE)
_PATH_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_:\\/.-~")


def _without_closers(text: str, rest: int, stop: int) -> int:
    """`stop` moved back over blanks and over the `}` or `)` that close a block or a
    group the command sits in: `if ($x) { cmd /c "..." }` runs to the brace, not past it."""
    counts = {c: text.count(c, rest, stop) for c in "(){}"}
    while stop > rest:
        c = text[stop - 1]
        if c in " \t":
            stop -= 1
        elif c == ")" and counts[")"] > counts["("]:
            counts[")"] -= 1
            stop -= 1
        elif c == "}" and counts["}"] > counts["{"]:
            counts["}"] -= 1
            stop -= 1
        else:
            break
    return stop


def _opens_a_statement(text: str, pos: int, path_before: bool) -> bool:
    """Is the word at `pos` the command of its statement: at the start of the
    text or a line, after `;` `|` `{` `(`, after the call operator, or as the
    value of an assignment (`$out = cmd /c dir`)?"""
    k = pos - 1
    while path_before and k >= 0 and text[k] in _PATH_CHARS:
        k -= 1                      # the folders in front of cmd.exe
    while k >= 0 and text[k] in " \t":
        k -= 1
    return k < 0 or text[k] in "\n;|{(&="


class PsCmdHandoff(Pass):
    """`cmd /c <command>` in a PowerShell script: the command is a batch
    command line, opened as a batch layer. Only where cmd is the command of a
    statement and the command is static: a literal, or plain words."""

    id = "handoff.ps.cmd"
    kind = Kind.HANDOFF
    languages = Lang.PS_LIKE
    label = "opened cmd /c command(s) as a batch layer"

    def apply(self, text, ctx):
        if "cmd" not in text.lower():
            return PassResult()
        spans = [(s, e) for s, e, _k in PlagLiteral.scan(text, PlagLiteral.PS).literals]
        ends = PlagShellArgs._Ends(text, spans, ";|\n\x00")
        starts = {s for s, _e in spans}
        stages = []
        found = [(m, False) for m in _PS_CMD_RE.finditer(text)] + [(m, True) for m in _PS_CMD_QUOTED_RE.finditer(text)]
        for m, quoted in found:
            if quoted:
                if m.start() not in starts or not _opens_a_statement(text, m.start(), False):
                    continue
            elif PlagShellArgs.container(spans, m.start()) is not None or not _opens_a_statement(text, m.start(), True):
                continue
            stop = ends.after(m.end())
            rest = PlagShellArgs.skip_blanks(text, m.end(), stop)
            stop = _without_closers(text, rest, stop)
            if rest >= stop:
                continue
            found_literal = literal_value(text, rest)
            if found_literal is not None and found_literal[1] == stop:
                body = found_literal[0]
            else:
                body = text[rest:stop]
                if body[0] in "'\"@{(" or "$" in body or "`" in body:
                    continue            # a script block, a variable or a mixed argument: not a static command line
            prefix = " " if rest == m.end() and not text[m.end() - 1].isspace() else ""
            stages.append(ShellStage(rest, stop, body, "cmd /c", Lang.BATCH,
                                     PlagCmdParse.stage_inherit(m.group("switches")), prefix=prefix))
        if not stages:
            return PassResult()
        return build_result(text, stages, self.label)


def cmd_pass() -> Pass:
    return PsCmdHandoff()


_HERE_ASSIGN_RE = re.compile(r"(?<![\w$])\$(?P<name>[A-Za-z_]\w*)[ \t]*=(?!=)[ \t]*(?=@['\"][ \t]*\r?\n)")
_RUN = r"(?:Invoke-" r"Expression|iex)"
_MAX_HERE_CHARS = 8 * 1024 * 1024


# Where a variable is written: `$s =`, `$s +=`, `$script:s =`, `${s} =`, `$s++`, `++$s`.
# PowerShell names are not case-sensitive, so every name is read lowercased.
_SCOPES = r"(?:script|global|local|private):"
_ASSIGNED_RE = re.compile(
    rf"(?<![\w$])\$(?:\{{(?:{_SCOPES})?(?P<b>[^}}\n]{{1,64}})\}}|(?:{_SCOPES})?(?P<p>[A-Za-z_]\w*))"
    r"(?=[ \t]*(?:[+\-*/%]|\?\?)?=(?!=)|[ \t]*(?:\+\+|--))", re.IGNORECASE)
_PRE_STEP_RE = re.compile(r"(?:\+\+|--)[ \t]*\$(?:\{(?P<b>[^}\n]{1,64})\}|(?P<p>[A-Za-z_]\w*))")
# `$a, $b = 1, 2`
_LIST_ASSIGN_RE = re.compile(r"(?:^|[;{(])[ \t]*(?P<targets>\$[\w:{}]+(?:[ \t]*,[ \t]*\$[\w:{}]+)+)[ \t]*=(?!=)",
                             re.MULTILINE)
_TARGET_NAME_RE = re.compile(rf"\$(?:\{{(?:{_SCOPES})?([^}}\n]+)\}}|(?:{_SCOPES})?([A-Za-z_]\w*))", re.IGNORECASE)
# A name that is a loop variable, a reference, a parameter, an output variable or handled by *-Variable.
_SHADOW_RE = re.compile(
    r"\bfor(?:each)?\s*\(\s*\$(?P<loop>\w+)\b"
    r"|\[ref\]\s*\$(?P<ref>\w+)"
    r"|\b(?:param|function\s+[\w-]+)[ \t]*(?P<paren>\()"
    r"|\b(?:Set|New|Remove|Clear)-Variable\b(?P<cmd>[^\n;]*)"
    r"|(?<![\w-])-(?:OutVariable|ov|ErrorVariable|ev|WarningVariable|wv|InformationVariable|iv|PipelineVariable|pv)"
    r"(?:[ \t]+|[:=])\+?(?P<outvar>\w+)"
    r"|\bvariable:(?P<drive>\w+)", re.IGNORECASE)
_MAX_PARAMS_CHARS = 2000


def _paren_body(text: str, open_at: int) -> str:
    """The text between the `(` at `open_at` and its `)`, or the next 2000 characters."""
    depth, end = 0, min(len(text), open_at + _MAX_PARAMS_CHARS)
    for k in range(open_at, end):
        c = text[k]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return text[open_at + 1:k]
    return text[open_at + 1:end]


def variable_facts(text: str) -> tuple[dict[str, int], set[str]]:
    """({lowercase name: how many times it is assigned}, the lowercase names that are
    loop variables, parameters, references or output variables): one pass over the text,
    however many variables it has."""
    assigned: dict[str, int] = {}

    def count(name: str) -> None:
        assigned[name.lower()] = assigned.get(name.lower(), 0) + 1

    for m in _ASSIGNED_RE.finditer(text):
        count(m.group("b") or m.group("p"))
    for m in _PRE_STEP_RE.finditer(text):
        count(m.group("b") or m.group("p"))
    for m in _LIST_ASSIGN_RE.finditer(text):
        for n in _TARGET_NAME_RE.finditer(m.group("targets")):
            count(n.group(1) or n.group(2))
    risky: set[str] = set()
    for m in _SHADOW_RE.finditer(text):
        if m.group("paren"):
            risky.update(n.lower() for n in re.findall(r"\$(?:\w+:)?(\w+)", _paren_body(text, m.start("paren"))))
        elif m.group("cmd") is not None:
            risky.update(w.lower() for w in re.findall(r"\w+", m.group("cmd")))
        else:
            risky.add(next(g for g in m.group("loop", "ref", "outvar", "drive") if g).lower())
    return assigned, risky


_HERE_VAR = r"(?P<var>\$(?P<name>[A-Za-z_]\w*))(?![\w:])"
# Where a variable is the whole argument of Invoke-Expression, [ScriptBlock]::Create or `| iex`.
_HERE_SITES = tuple(re.compile(pattern, re.IGNORECASE | re.MULTILINE) for pattern in (
    rf"(?<![\w$.\-]){_RUN}(?![\w-])[ \t]+(?:-Command[ \t]+)?{_HERE_VAR}(?=[ \t]*(?:$|[;|}})\n]|\x00CMT))",
    rf"(?<![\w$.\-]){_RUN}(?![\w-])[ \t]*\([ \t]*{_HERE_VAR}[ \t]*\)",
    rf"\[(?:System\.Management\.Automation\.)?ScriptBlock\]::Create\s*\(\s*{_HERE_VAR}\s*\)",
    rf"{_HERE_VAR}[ \t]*\|[ \t]*{_RUN}(?![\w-])",
))


class PsHereStringIex(Pass):
    """`$s = @'...'@` then `iex $s`: a variable assigned once to a static
    here-string, used as the whole argument of Invoke-Expression,
    [ScriptBlock]::Create or `| iex`, is replaced by the here-string there, so
    the handoff opens it like any other literal. Reassigned or partly dynamic
    values stay as they are."""

    id = "ps.here_string_iex"
    kind = Kind.RESOLVE
    languages = Lang.PS_LIKE
    label = "resolved a here-string variable run by Invoke-Expression to its text"

    def apply(self, text, ctx):
        if "@'" not in text and '@"' not in text:
            return PassResult()
        found = PlagLiteral.scan(text, PlagLiteral.PS)
        spans = [(s, e) for s, e, _k in found.literals]
        assigned, shadowed = variable_facts(text)
        values: dict[str, tuple[int, int]] = {}
        for m in _HERE_ASSIGN_RE.finditer(text):
            name = m.group("name").lower()
            if assigned.get(name) != 1 or name in shadowed or PlagShellArgs.container(spans, m.start()) is not None:
                continue
            literal = literal_value(text, m.end())
            if literal is None or literal[1] - m.end() > _MAX_HERE_CHARS:
                continue
            if not _STATEMENT_END_RE.match(text, literal[1]):
                continue
            values[name] = (m.end(), literal[1])
        if not values:
            return PassResult()
        edits = []
        for index, pattern in enumerate(_HERE_SITES):
            for m in pattern.finditer(text):
                here = values.get(m.group("name").lower())
                if here is None:
                    continue
                at = m.start("var")
                if at < here[1] or PlagShellArgs.container(spans, at) is not None:
                    continue
                if index == 3:
                    k = at - 1
                    while k >= 0 and text[k] in " \t":
                        k -= 1
                    if k >= 0 and text[k] not in "\n;{(=":
                        continue        # not the whole pipeline input
                edits.append((at, m.end("var"), text[here[0]:here[1]]))
        if not edits:
            return PassResult()
        new = PlagLiteral.apply_edits(text, PlagLiteral.disjoint(edits))
        return PassResult(new, records=[Record(self.label, f"{len(edits)} call(s)")])


def here_pass() -> Pass:
    return PsHereStringIex()


def passes() -> list[Pass]:
    return [ShellEncodedHandoff(), ShellCommandHandoff(), IexHandoff()]
