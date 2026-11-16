"""Is this dotted name a host, is this dotted number an address?

The scanner's patterns find shapes. `$file.Name`, `System.IO`, `this.name`
and `payload.zip` have the shape of a domain; `Version=4.0.0.0` and the OID
`1.3.6.1.5.5.7.3.2` have the shape of an address. These rules read the text
around a match and answer with a confidence ("high", "medium") or None when
the match is something else.

Nothing here looks a name up or opens anything: it is text in, verdict out.
"""
from __future__ import annotations

import bisect
import re

from . import PlagTlds

HIGH, MEDIUM, LOW = "high", "medium", "low"

_CHAIN = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.")
_WORD = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
# Not the quotes: in `'http://' + $sub + '.example.invalid/x'` the quote before the dot opens a literal.
_CLOSERS = frozenset(")]}")
_NAMESPACE_HEADS = frozenset({"System", "Microsoft", "Windows"})
_SELF_HEADS = frozenset({"this", "self"})
_ASSIGNED_RE = re.compile(r"[ \t]{0,4}=(?![=~>])")
_PORT_RE = re.compile(r":\d{1,5}(?!\d)")
# How far around a match a line is read. A minified script is one line of megabytes.
_REACH = 200

_COMMANDS = (
    "ping", "nslookup", "tracert", "Resolve-DnsName", "Test-Connection", "Test-NetConnection",
    "Invoke-" + "WebRequest", "Invoke-" + "RestMethod", "iwr", "irm", "curl", "wget", "Start-BitsTransfer",
    "bitsadmin", "certutil", "Net.WebClient", "Download" + "String", "Download" + "File", "Download" + "Data",
    "UploadString", "UploadFile", "UploadData", "TcpClient", "UdpClient", "Net.Sockets", "GetHostAddresses",
    "GetHostEntry", "XMLHTTP", "WinHttp", "WebRequest", "HttpClient", "SmtpClient", "Send-MailMessage",
    "ssh", "scp", "sftp", "ftp", "telnet", "ncat", "mshta",
)
_NETWORK_RE = re.compile(
    r"(?<![\w-])(?:" + "|".join(re.escape(c) for c in _COMMANDS) + r")(?![\w-])"
    r"|(?<!\w)-(?:ComputerName|Uri|Url|Server|SmtpServer|Proxy|RemoteAddress|HostName|DnsName)\b"
    r"|\.open[ \t]*\(?[ \t]*['\"](?:GET|POST|PUT|HEAD)['\"]",
    re.IGNORECASE)
# The name handed to a lookup or a connection: `ping evil.zip`, `TcpClient('evil.zip', 443)`.
_LOOKUP_ARGUMENT_RE = re.compile(
    r"(?:(?<![\w-])(?:ping|nslookup|tracert|Resolve-DnsName|Test-(?:Net)?Connection|GetHostAddresses|GetHostEntry"
    r"|TcpClient|UdpClient)|\.Connect|(?<!\w)-(?:ComputerName|DnsName|HostName|RemoteAddress|Server))"
    r"[ \t]*\(?[ \t]*(?:-\w+[ \t]+){0,3}['\"]?$", re.IGNORECASE)
_VERSION_BEFORE_RE = re.compile(
    r"(?:version|\bver|\bbuild|\brelease|\brev(?:ision)?)\w*(?:\W{0,4}\w+\()?\W{0,10}$", re.IGNORECASE)
_FILE_ARGUMENT_RE = re.compile(
    # `> out.info` and `2>> out.info` redirect to a file; `-> host` and `=> host` are arrows in a comment.
    r"(?:(?<!\w)-(?:OutFile|Destination|Path|FilePath|LiteralPath|File|o|O)|(?<![-=])>{1,2})[ \t]+['\"]?$")
_SOCKET_BEFORE_RE = re.compile(r"(?:TcpClient|UdpClient|IPEndPoint|IPAddress\]::Parse|\.Connect)\W{0,6}$", re.IGNORECASE)


class View:
    """One text as the rules read it: where its lines, URLs, email addresses
    and (for JScript and VBScript) its string literals and comments are."""

    def __init__(self, text: str, urls=(), emails=(), family: str | None = None):
        self.text = text
        self._hosts = sorted(_host_span(text, s, e) + (s, e) for s, e in urls)
        self._host_starts = [h[0] for h in self._hosts]
        self._url_spans = sorted(urls)
        self._url_starts = [u[0] for u in self._url_spans]
        self._emails = sorted(emails)
        self._email_starts = [m[0] for m in self._emails]
        self._family = family
        self._data = None
        self._lines = None

    def line(self, pos: int) -> int:
        """1-based line number of an offset."""
        if self._lines is None:
            self._lines = [m.end() for m in re.finditer(r"\n", self.text)]
        return bisect.bisect_right(self._lines, pos) + 1

    def around(self, start: int, end: int) -> tuple[int, int]:
        """The part of the line holding [start, end) that the rules read."""
        text = self.text
        lo = text.rfind("\n", max(0, start - _REACH), start) + 1 or max(0, start - _REACH)
        hi = text.find("\n", end, end + _REACH)
        return lo, (hi if hi >= 0 else min(len(text), end + _REACH))

    def in_url(self, start: int, end: int) -> str | None:
        """"host" when [start, end) lies in the host of a URL, "inside" when elsewhere in one."""
        at = bisect.bisect_right(self._url_starts, start) - 1
        if at < 0 or end > self._url_spans[at][1]:
            return None
        at = bisect.bisect_right(self._host_starts, start) - 1
        if at >= 0 and end <= self._hosts[at][1]:
            return "host"
        return "inside"

    def in_email(self, start: int, end: int) -> bool:
        at = bisect.bisect_right(self._email_starts, start) - 1
        return at >= 0 and end <= self._emails[at][1]

    def is_code(self, start: int) -> bool:
        """JScript and VBScript only: the offset is outside every string literal and comment, or inside
        the `${ }` of a template literal."""
        if self._family is None:
            return False
        if self._data is None:
            # Imported here: PlagLiteral pulls in the passes, which import the scanner.
            from . import PlagLiteral
            found = PlagLiteral.scan(self.text, self._family)
            spans = sorted([(s, e, k == "tpl") for s, e, k in found.literals] + [(s, e, False) for s, e in found.opaque])
            self._data = ([s for s, _e, _t in spans], spans)
        starts, spans = self._data
        at = bisect.bisect_right(starts, start) - 1
        if at < 0 or start >= spans[at][1]:
            return True
        if not spans[at][2]:
            return False
        opened = self.text.rfind("${", spans[at][0], start)
        return opened >= 0 and self.text.find("}", opened, start) < 0

    @property
    def scripted(self) -> bool:
        """The text is JScript: a quoted dotted name there is more often an event or a property path than a host."""
        return self._family == "js"

    def network_line(self, start: int, end: int) -> bool:
        lo, hi = self.around(start, end)
        return _NETWORK_RE.search(self.text, lo, hi) is not None


def _host_span(text: str, start: int, end: int) -> tuple[int, int]:
    """Where the host of the URL [start, end) is: after the scheme and any user info, up to the port or path."""
    at = text.find("://", start, end)
    lo = at + 3 if at >= 0 else start
    stop = end
    for mark in "/?#":
        found = text.find(mark, lo, stop)
        if found >= 0:
            stop = found
    user = text.rfind("@", lo, stop)
    if user >= 0:
        lo = user + 1
    port = text.find(":", lo, stop)
    if port >= 0 and not text.startswith("[", lo):
        stop = port
    return lo, stop


def _chain_start(text: str, start: int) -> int:
    """Where the dotted chain that ends in the match begins: `$a_b.c.Name` matches from `Name`
    on only because `_` is not a host character."""
    low = max(0, start - 256)
    at = start
    while at > low and text[at - 1] in _CHAIN:
        at -= 1
    return at


def _of_variable(text: str, start: int) -> bool:
    """The match hangs off a variable: `$file.Name`, `$script:config.Name`, and `$sub.example.com`
    inside a URL, where the first label is the variable's name and not part of any host."""
    head = _chain_start(text, start)
    lead = text[head - 1] if head else ""
    if lead == "$":
        return True
    if lead != ":":
        return False
    at = head - 1
    while at > 0 and text[at - 1] in _WORD:
        at -= 1
    return at > 0 and text[at - 1] == "$"


def _member(text: str, start: int, end: int) -> bool:
    """The match is a property, a method, a type or a namespace: code, not a name on the network."""
    head = _chain_start(text, start)
    lead = text[head - 1] if head else ""
    if lead == ":" and head >= 2 and text[head - 2] == ":":          # [Type]::Member.Name
        return True
    if start >= 2 and text[start - 1] == "." and text[start - 2] in _CLOSERS:      # (expr).Name.Host
        return True
    after = text[end:end + 2]
    if after[:1] in ("(", "[") or after == "::":
        return True
    if lead == "[" and after[:1] == "]":                 # [IO.Stream]
        return True
    if _ASSIGNED_RE.match(text, end):                    # this.name = name;
        return True
    first = text[start:end].split(".", 1)[0]
    return first in _NAMESPACE_HEADS or first in _SELF_HEADS


def _path_segment(text: str, start: int) -> bool:
    """`C:\\dir\\file.name`, `./a.info`: a file in a path. `\\\\host.example\\share` and `//host` are hosts."""
    if not start or text[start - 1] not in "\\/":
        return False
    separator = text[start - 1]
    at = start
    while at > 0 and text[at - 1] == separator:
        at -= 1
    if at and text[at - 1] in _WORD:
        return True                     # `dir\\file.name` in a JScript literal, `http:\x2f\x2fexample.com`
    return (start - at) not in ((2, 4) if separator == "\\" else (2,))


def plausible(text: str, start: int, end: int) -> bool:
    """Nothing next to the match says property, type or file: what a defanger needs to know."""
    return not (_of_variable(text, start) or _member(text, start, end) or _path_segment(text, start))


def _file_argument(text: str, start: int) -> bool:
    """`-OutFile setup.app`, `> out.info`: the name of a file the line writes."""
    return _FILE_ARGUMENT_RE.search(text, max(0, start - 32), start) is not None


def _standalone(text: str, start: int, end: int) -> bool:
    """The match is a value on its own: `'evil.cyou'`, `'evil.cyou:443'`, `'evil.cyou/gate'`, `set h=evil.cyou`,
    and `name = evil.cyou`, the way a traced variable value is written for the scan."""
    if not start:
        return False
    before = text[start - 1]
    after = text[end:end + 1]
    if before in "'\"":
        if after == before or after == "/":
            return True
        port = _PORT_RE.match(text, end)
        return port is not None and text[port.end():port.end() + 1] in (before, "/")
    if before == " " and text[start - 2:start - 1] == "=":
        before = "="
    return before == "=" and (after == "" or after in " \t\r\n\"'/")


def domain(view: View, start: int, end: int) -> str | None:
    """The confidence that text[start:end], a dotted name, is a host; None when it is not one."""
    text = view.text
    value = text[start:end]
    tld = value.rsplit(".", 1)[-1]
    tier = PlagTlds.tier(tld)
    if tier is None:
        return None
    where = view.in_url(start, end)
    if where == "inside" or _of_variable(text, start):
        return None
    named = where == "host" or view.in_email(start, end)
    if not named and (view.is_code(start) or _member(text, start, end) or _path_segment(text, start)
                      or _file_argument(text, start)):
        return None
    if tier == PlagTlds.FILE_TIER:
        if named:
            return HIGH
        lo, _hi = view.around(start, end)
        return MEDIUM if _LOOKUP_ARGUMENT_RE.search(text[max(lo, start - 96):start]) else None
    networked = named or view.network_line(start, end)
    alone = _standalone(text, start, end)
    # `file.Name`, `Operation.Validation.Info`: a capitalised ending is a member or a type unless the text says host.
    shouted = alone and not any(char.islower() for char in value)
    if any(char.isupper() for char in tld) and not (networked or shouted):
        return None
    if tier == PlagTlds.KNOWN_TIER and not networked:
        if not alone:
            return None
        if view.scripted:
            return LOW                  # "suppress.click", "ext.web": listed, and never looked up
    return HIGH if networked or alone else MEDIUM


def address(view: View, start: int, end: int) -> str | None:
    """The confidence that text[start:end], four dotted numbers, is an IPv4 address; None when it is not one."""
    text = view.text
    if start >= 2 and text[start - 1] == "." and text[start - 2].isdigit():
        return None                                       # the tail of an OID or a longer version
    if text[end:end + 1] == "." and text[end + 1:end + 2].isdigit():
        return None
    if view.in_url(start, end) == "host" or _PORT_RE.match(text, end):
        return HIGH
    lo, _hi = view.around(start, end)
    before = text[max(lo, start - 64):start]
    if _SOCKET_BEFORE_RE.search(before):
        return HIGH
    if _VERSION_BEFORE_RE.search(before):
        return None
    return HIGH if view.network_line(start, end) else MEDIUM
