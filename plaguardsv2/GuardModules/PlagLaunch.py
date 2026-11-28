"""More places where a script hands a stage to another interpreter or another process (round 4, C9).

- A script block that runs somewhere else: `Start-Job { ... }`, `Start-ThreadJob`, and `Invoke-Command` when it
  goes to another host, into a session or becomes a job. The block is a stage of its own (its variables are not the
  script's); a block `Invoke-Command` runs here is part of the script that runs it and stays where it is.
- A command line a launcher is given as a literal: WMI process creation (`Invoke-WmiMethod`, `Invoke-CimMethod`,
  `[wmiclass]'Win32_Process'.Create`), `Start-Process cmd -ArgumentList`, and `.Run` or `.Exec` of WScript.Shell in
  JScript and VBScript. When the command line starts with `cmd /c` the rest is a batch stage; when it starts with
  `mshta vbscript:` or `mshta javascript:` the script is a stage in that language. (`powershell -Command` and
  `-EncodedCommand` are read by PlagPsHandoff, wherever the string sits.)

Only a literal that is the whole argument of the launcher is read, and only a command line that starts with the
interpreter: a string that merely mentions `cmd /c` is not handed to anything. Reading only; nothing is run.
"""
from __future__ import annotations

import re

from . import PlagCmdParse, PlagDeobfus, PlagJsLayer, PlagLiteral, PlagPsHandoff, PlagScan, PlagVbs, PlagVbsLayer
from .PlagArtifact import Lang
from .PlagPassApi import Kind, Pass, PassResult
from .PlagShellArgs import ShellStage, build_result, usable
from .regex_utils import abbreviated_flag

# ---- script blocks run elsewhere ---------------------------------------------------------------------

_BLOCK_COMMAND_RE = re.compile(r"(?i)(?<![\w$.\-])(?P<cmd>Start-Job|sajb|Start-ThreadJob|Invoke-Command|icm)(?![\w-])")
_SCRIPTBLOCK_FLAG_RE = re.compile(rf"(?i)\s*-{abbreviated_flag('scriptblock')}(?![\w-])\s*:?\s*")
# What makes Invoke-Command run somewhere else: another computer, a session, a job.
_REMOTE_RE = re.compile(r"(?i)(?<![\w-])-(?:ComputerName|cn|Session|HostName|ConnectionUri|VMName|VMId|ContainerId|AsJob|JobName)(?![\w-])")


def _block_end(text: str, open_at: int, limit: int) -> int:
    """The index of the `}` that closes the `{` at `open_at` (strings skipped), or -1."""
    depth, i = 0, open_at
    while i < limit:
        c = text[i]
        if c in "'\"":
            i = PlagScan.literal_end(text, i)
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _statement_end(text: str, start: int) -> int:
    """Where the command that begins at `start` ends: a `;`, a line break or a pipe outside brackets and strings."""
    depth, i, n = 0, start, len(text)
    while i < n:
        c = text[i]
        if c in "'\"":
            i = PlagScan.literal_end(text, i)
            continue
        if c in "({[":
            depth += 1
        elif c in ")}]":
            if depth == 0:
                return i
            depth -= 1
        elif depth == 0 and c in ";\n|":
            return i
        i += 1
    return n


class BlockHandoff(Pass):
    """The script block of Start-Job, or of an Invoke-Command that does not run here, as a stage of its own."""

    id = "handoff.ps.block"
    kind = Kind.HANDOFF
    languages = Lang.PS_LIKE
    label = "opened script block(s) run as a job or on another host as their own layer"

    def apply(self, text, ctx):
        lowered = text.lower()
        if "job" not in lowered and "sajb" not in lowered and "invoke-command" not in lowered and "icm" not in lowered:
            return PassResult()
        spans = [(s, e) for s, e, _k in PlagLiteral.scan(text, PlagLiteral.PS).literals]
        stages = []
        for m in _BLOCK_COMMAND_RE.finditer(text):
            if PlagDeobfus._inside_any_span(m, spans) or not PlagPsHandoff._opens_a_statement(text, m.start(), False):
                continue
            end = _statement_end(text, m.end())
            at = m.end()
            while at < end and text[at] in " \t":
                at += 1
            flag = _SCRIPTBLOCK_FLAG_RE.match(text, m.end())
            if flag and flag.end() < end and text[flag.end()] == "{":
                at = flag.end()
            elif at >= end or text[at] != "{":
                # `Invoke-Command -ComputerName h -ScriptBlock { ... } -AsJob`: the flag may come after other parameters
                found = next((f for f in _SCRIPTBLOCK_FLAG_RE.finditer(text, m.end(), end)
                              if f.end() < len(text) and text[f.end()] == "{"), None)
                if found is None:
                    continue
                at = found.end()
            close = _block_end(text, at, len(text))
            if close < 0:
                continue
            statement = text[m.end():max(end, close + 1)]
            statement = statement[:at - m.end()] + statement[close + 1 - m.end():]      # without the block itself
            if m.group("cmd").lower() in ("invoke-command", "icm"):
                if not _REMOTE_RE.search(statement):
                    continue                    # runs here: part of this script
                detail = "Invoke-Command (remote)"
            else:
                detail = "Start-Job"
            body = text[at + 1:close]
            if usable(body):
                stages.append(ShellStage(at + 1, close, body, detail, prefix=" ", suffix=" "))
        return build_result(text, stages, self.label)


# ---- command lines handed to a launcher ------------------------------------------------------------------

_PATH = r'"?(?:[\w:.\\/%$ -]*[\\/])?'
_CMD_LINE_RE = re.compile(r"(?is)^[ \t]*" + _PATH + r"cmd(?:\.exe)?\"?" + PlagCmdParse.CMD_SWITCHES + r"(?=[ \t\"])[ \t]*")
_MSHTA_LINE_RE = re.compile(r"(?is)^[ \t]*" + _PATH + r"mshta(?:\.exe)?\"?[ \t]+")
_HINT_RE = re.compile(r"(?i)cmd|mshta")
# Words near a literal that may make it the command line of a launcher: worth the four patterns below.
_LAUNCH_HINT_RE = re.compile(r"(?i)win32_process|start-process|saps\b|\bstart\b|\.\s*(?:run|exec)\b")
_SCHEMES = {"javascript": Lang.JAVASCRIPT, "vbscript": Lang.VBSCRIPT}
_ARG = r"-Arg(?:ument(?:List|s)|s)?"
# What may come right before the literal for it to be the command line of a launcher, with the text to put in front
# of it when it is only the arguments of cmd.
_PS_LAUNCHERS = (
    (re.compile(r"(?is)Invoke-(?:Wmi|Cim)Method\b(?=[^\n;|]*Win32_Process)[^\n;|]*?" + _ARG
                + r"\s+(?:@\{\s*(?:[\w']+\s*=\s*[^;}]*;\s*)*CommandLine\s*=\s*)?\Z"), ""),
    (re.compile(r"(?is)(?<![\w-])iwmi\b(?=[^\n;|]*Win32_Process)[^\n;|]*?" + _ARG + r"\s+\Z"), ""),
    (re.compile(r"(?is)\[wmiclass\][^\n;|]*?Win32_Process[^\n;|]*?\)\s*\.\s*Create\s*\(\s*\Z"), ""),
    (re.compile(r"(?is)(?<![\w-])(?:Start-Process|saps|start)\b[^\n;|]*?(?:-(?:FilePath|Path)\s+)?['\"]?"
                r"(?:[\w:.\\/ -]*[\\/])?cmd(?:\.exe)?['\"]?\s+" + _ARG + r"\s+\Z"), "cmd.exe "),
)
_JS_LAUNCHERS = ((re.compile(r"\.\s*(?:Run|Exec)\s*\(\s*\Z"), ""),)
_VBS_LAUNCHERS = ((re.compile(r"(?i)\.\s*(?:Run|Exec)\s*\(?\s*\Z"), ""),)


def command_line_stages(line: str) -> list:
    """The stages a command line hands to another interpreter, as (start, end, content, language, detail, inherit)
    with spans in `line`: `cmd /c ...` is a batch stage, `mshta vbscript:...` and `mshta javascript:...` a script."""
    found = _CMD_LINE_RE.match(line)
    if found:
        start, stop, body = PlagCmdParse.stage_body(line, found.end(), len(line))
        return [(start, stop, body, Lang.BATCH, "cmd /c", PlagCmdParse.stage_inherit(found.group("switches")))]
    found = _MSHTA_LINE_RE.match(line)
    if found:
        start = found.end()
        if line[start:start + 1] == '"':
            close = line.find('"', start + 1)
            start, stop = start + 1, (close if close != -1 else len(line))
        else:
            stop = len(line.rstrip(" \t"))
        scheme, sep, code = line[start:stop].partition(":")
        language = _SCHEMES.get(scheme.lower()) if sep else None
        if language is not None:
            return [(start + len(scheme) + 1, stop, code, language, f"mshta {scheme.lower()}:", None)]
    return []


def _ps_unquote(raw: str):
    found = PlagPsHandoff.literal_value(raw, 0)
    return found[0] if found is not None and found[1] == len(raw) else None


def _ps_requote(value: str, quote: str) -> str:
    if quote == "'":
        return value.replace("'", "''")
    return value.replace("`", "``").replace('"', '`"').replace("$", "`$")


class LaunchHandoff(Pass):
    """The `cmd /c` or `mshta` command line a launcher is given as a literal, as a stage of its own."""

    id = "handoff.launch"
    kind = Kind.HANDOFF
    languages = Lang.PS_LIKE | {Lang.JAVASCRIPT, Lang.VBSCRIPT}
    label = "opened command line(s) given to a launcher (WMI, Run, Exec) as their own layer"

    def apply(self, text, ctx):
        language = ctx.artifact.language
        if not _HINT_RE.search(text):
            return PassResult()
        if language in Lang.PS_LIKE:
            spans = [(s, e) for s, e, kind in PlagLiteral.scan(text, PlagLiteral.PS).literals if kind == "str"]
            unquote, requote, launchers = _ps_unquote, _ps_requote, _PS_LAUNCHERS
        elif language == Lang.JAVASCRIPT:
            spans = PlagJsLayer.string_spans(text)
            unquote, requote, launchers = PlagJsLayer.unquote, PlagPsHandoff._js_requote, _JS_LAUNCHERS
        elif language == Lang.VBSCRIPT:
            spans = PlagVbsLayer.code_strings(text)
            unquote, requote, launchers = PlagVbs._unquote, PlagPsHandoff._vbs_requote, _VBS_LAUNCHERS
        else:
            return PassResult()
        stages = []
        for start, end in spans:
            raw = text[start:end]
            if end - start < 4:
                continue
            before = text[max(text.rfind("\n", 0, start), text.rfind(";", 0, start), start - 400) + 1:start]
            if not _LAUNCH_HINT_RE.search(before):
                continue
            prefix = next((added for pattern, added in launchers if pattern.search(before)), None)
            if prefix is None or not _HINT_RE.search(prefix + raw):
                continue
            value = unquote(raw)
            if not isinstance(value, str):
                continue
            for s, e, content, lang, detail, inherit in command_line_stages(prefix + value):
                s, e = s - len(prefix), e - len(prefix)
                if s < 0 or not usable(content):
                    continue
                if raw[1:-1] == value:
                    stages.append(ShellStage(start + 1 + s, start + 1 + e, content, detail, lang, inherit))
                else:
                    quote = raw[0]
                    stages.append(ShellStage(start, end, content, detail, lang, inherit,
                                             prefix=quote + requote(value[:s], quote),
                                             suffix=requote(value[e:], quote) + quote))
                break
        return build_result(text, stages, self.label)


def passes() -> list:
    return [BlockHandoff(), LaunchHandoff()]
