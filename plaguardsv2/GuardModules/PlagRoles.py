"""What an indicator is used for, read from the line it sits on and from the
lines that read the variable it was assigned to (one step, no further).

A URL handed to a download command is a download source; when the same line
also runs what came back, the finding is no longer informational. A role
describes the script's use of the value. It is never a verdict on the value.
"""
from __future__ import annotations

import re

from . import PlagServices
from .PlagHostRules import View

DOWNLOAD = "download source"
UPLOAD = "upload destination"
SOCKET = "socket endpoint"
PERSISTENCE = "persistence key"
DEFENCES = "security setting"
REGISTRY_WRITE = "registry write"
REGISTRY_DELETE = "registry delete"
REGISTRY_READ = "registry read"

NETWORK_TYPES = frozenset({"url", "domain", "ip", "ip_port", "ipv6_port", "onion_address"})
_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3}

_IEX = "Invoke-" + "Expression"
_DOWNLOAD_RE = re.compile(
    r"Invoke-" + "WebRequest" + r"|Invoke-" + "RestMethod" + r"|(?<![\w-])(?:iwr|irm|curl|wget)(?![\w-])"
    r"|Download" + "String" + r"|Download" + "File" + r"|Download" + r"Data|Start-BitsTransfer|bitsadmin|urlcache"
    r"|OpenRead|XMLHTTP|WinHttp|URLDownloadToFile|Net\.WebClient|HttpClient|WebRequest"
    r"|\.Open[ \t]*\(?[ \t]*['\"]GET['\"]"
    r"|(?<![\w-])(?:mshta|regsvr32|msiexec)(?![\w-])", re.IGNORECASE)
_UPLOAD_RE = re.compile(
    r"Upload(?:String|File|Data|Values)|Send-MailMessage|-Method[ \t]+['\"]?(?:Post|Put)\b|-InFile\b"
    r"|\.Open[ \t]*\([ \t]*['\"](?:POST|PUT)['\"]", re.IGNORECASE)
_SOCKET_RE = re.compile(r"(?:Tcp|Udp)Client|Net\.Sockets|\.(?:Begin)?Connect[ \t]*\(|/dev/tcp/", re.IGNORECASE)
_RUN_RE = re.compile(
    _IEX + r"|(?<![\w-])iex(?![\w-])|ScriptBlock\]::Create|Start-Process|Invoke-Command|Invoke-Item"
    r"|(?<![\w-])(?:mshta|regsvr32|rundll32|msiexec|wscript|cscript)(?![\w-])"
    r"|(?<![\w.])eval[ \t]*\(|(?<![\w.])Execute(?:Global)?\b|\.Run[ \t]*\(|ShellExecute|\.Exec[ \t]*\(", re.IGNORECASE)
_ANY_USE_RE = re.compile("|".join(p.pattern for p in (_UPLOAD_RE, _DOWNLOAD_RE, _SOCKET_RE)), re.IGNORECASE)

_PS_ASSIGN_RE = re.compile(r"\$(?:[A-Za-z]+:)?([A-Za-z_]\w*)[ \t]*=[ \t]*[^=\n]*$")
_NAME_ASSIGN_RE = re.compile(r"(?<![\w$.])([A-Za-z_]\w*)[ \t]*=[ \t]*[^=\n]*$")
_BATCH_ASSIGN_RE = re.compile(r"\bset[ \t]+(?:/[a-z][ \t]+)?\"?([A-Za-z_]\w*)=[^\n]*$", re.IGNORECASE)
# One text may ask where this many variables are read, and follow this many reads of each.
MAX_FLOW_SEARCHES = 32
MAX_READS = 8


def stronger(a: str, b: str) -> str:
    """The higher of two severities."""
    return a if _RANK.get(a, 0) >= _RANK.get(b, 0) else b


class Flow:
    """The uses of the values in one text."""

    def __init__(self, view: View, language: str = ""):
        self.view = view
        self._language = language
        self._reads: dict[str, list] = {}
        self._uses: dict[tuple[int, int], tuple[str, bool]] = {}
        self._searches = 0

    def _assigned_name(self, start: int) -> str | None:
        text = self.view.text
        lo, _hi = self.view.around(start, start)
        before = text[lo:start]
        if self._language == "batch":
            m = _BATCH_ASSIGN_RE.search(before)
        elif self._language in ("javascript", "vbscript"):
            m = _NAME_ASSIGN_RE.search(before)
        else:
            m = _PS_ASSIGN_RE.search(before)
        return m.group(1) if m else None

    def _read_lines(self, name: str, own: tuple[int, int]) -> list[tuple[int, int]]:
        key = name.lower()
        if key not in self._reads:
            if self._searches >= MAX_FLOW_SEARCHES:
                return []
            self._searches += 1
            if self._language == "batch":
                pattern = r"[%!]" + re.escape(name) + r"[%!]"
            elif self._language in ("javascript", "vbscript"):
                pattern = r"(?<![\w$.])" + re.escape(name) + r"(?!\w)"
            else:
                pattern = r"\$(?:[A-Za-z]+:)?" + re.escape(name) + r"(?!\w)"
            spans = []
            for m in re.finditer(pattern, self.view.text, re.IGNORECASE):
                spans.append(self.view.around(m.start(), m.end()))
                if len(spans) > MAX_READS:
                    break
            self._reads[key] = spans
        return [span for span in self._reads[key] if span != own]

    def _line_use(self, lo: int, hi: int) -> tuple[str, bool]:
        """What one line does with a value on it; read once per line."""
        hit = self._uses.get((lo, hi))
        if hit is None:
            text = self.view.text
            if not _ANY_USE_RE.search(text, lo, hi):
                hit = ("", False)
            elif _UPLOAD_RE.search(text, lo, hi):
                hit = (UPLOAD, False)
            elif _DOWNLOAD_RE.search(text, lo, hi):
                hit = (DOWNLOAD, _RUN_RE.search(text, lo, hi) is not None)
            else:
                hit = (SOCKET, False)
            self._uses[(lo, hi)] = hit
        return hit

    def use(self, start: int, end: int) -> tuple[str, bool]:
        """(role, whether what was fetched is also run) for the value at [start, end)."""
        own = self.view.around(start, end)
        lines = [own]
        name = self._assigned_name(start)
        if name:
            lines += self._read_lines(name, own)
        role, run = "", False
        for lo, hi in lines:
            found, runs = self._line_use(lo, hi)
            if not found:
                continue
            if not role or (found == DOWNLOAD and role != DOWNLOAD):
                role = found
            run = run or runs
        return role, run


def network(flow: Flow, kind: str, value: str, start: int, end: int) -> tuple[str, str, tuple, str]:
    """(role, severity, ATT&CK ids, sentence) for a network indicator; empty strings when the text
    shows no use for it."""
    service = PlagServices.classify(value) if kind in ("url", "domain") else None
    role, run = flow.use(start, end)
    severity = "info"
    if role == DOWNLOAD:
        severity = "medium" if run else "low"
    elif role:
        severity = "low"
    if service is None:
        return role, severity, (), ""
    return service.role, stronger(service.severity, severity), service.mitre, service.note


def registry(kind: str, written: bool, read: bool, removed: bool = False) -> tuple[str, str]:
    """(role, severity) for a registry key of class `kind` ("" for none) the script writes, deletes, reads
    or only names."""
    if written and kind == "defences":
        return DEFENCES, "medium"
    if written and kind:
        return PERSISTENCE, "medium"
    if written:
        return REGISTRY_WRITE, "low"
    if removed:
        return REGISTRY_DELETE, "low"
    role = REGISTRY_READ if read else ""
    return role, "low" if kind else "info"
