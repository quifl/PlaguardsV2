"""Network endpoints the URL and address patterns do not see.

* A URL whose host is a number: `http://3325256709/`, `http://0xC6.0x33.0x64.0x05/`
  and `http://0306.063.0144.05/` all name 198.51.100.5.
* A socket call: `TCPClient('203.0.113.7', 4444)` names an address and a port.
* A URL with an unresolved part: `http://$server/x` is a template, not a URL.
* Named pipes, CVE identifiers and v3 onion names.

Everything here reads text; nothing is resolved or connected to.
"""
from __future__ import annotations

import re

# Schemes the URL pattern accepts (PlagGrep builds its pattern from this).
SCHEMES = r"https?|ftps?|sftp|wss?|tcp|udp|smb|ldaps?|ssh|file"
# Schemes a reputation provider has a notion of; a URL of any other scheme is not sent anywhere.
WEB_SCHEMES = frozenset({"http", "https", "ftp"})

_IPV4_RE = re.compile(r"(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)")
_HOST = r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?"
_SOCKET_RES = (
    # TcpClient('host', 4444), $c.Connect("host", 4444), New-Object ...TcpClient -ArgumentList 'host', 4444
    re.compile(
        r"(?:(?:Tcp|Udp)Client|\.(?:Begin)?Connect|IPEndPoint)(?:[ \t]*\([ \t]*|[ \t]+(?:-ArgumentList[ \t]+)?@?\(?[ \t]*)"
        r"(?:\[[\w.]*IPAddress\]::Parse\([ \t]*)?(['\"])(" + _HOST + r")\1[ \t]*\)?[ \t]*,[ \t]*(\d{1,5})(?!\d)",
        re.IGNORECASE),
    # Test-NetConnection -ComputerName host -Port 4444
    re.compile(r"(?<!\w)-(?:ComputerName|RemoteAddress)[ \t]+(['\"]?)(" + _HOST + r")\1[ \t]+-(?:Remote)?Port[ \t]+(\d{1,5})(?!\d)",
               re.IGNORECASE),
    # /dev/tcp/host/4444
    re.compile(r"/dev/(?:tcp|udp)/()(" + _HOST + r")/(\d{1,5})(?!\d)"),
)
_PIPE_RE = re.compile(r"\\{2,4}([A-Za-z0-9.-]{1,63})\\{1,2}pipe\\{1,2}([^\s'\"<>|\\/,;)]{1,120})", re.IGNORECASE)
_PIPE_STREAM_RE = re.compile(
    r"NamedPipe(Client|Server)Stream[ \t]*\(?[ \t]*(['\"])([^'\"\r\n]{1,120})\2(?:[ \t]*,[ \t]*(['\"])([^'\"\r\n]{1,120})\4)?",
    re.IGNORECASE)
_CVE_RE = re.compile(r"(?<![\w-])CVE-(?:19|20)\d{2}-\d{4,7}(?!\d)", re.IGNORECASE)
_ONION_RE = re.compile(r"(?<![A-Za-z0-9])[a-z2-7]{56}\.onion(?![A-Za-z0-9])", re.IGNORECASE)

_PS_MARK = r"\$(?:[A-Za-z_]|\{|\()"
_TEMPLATE_RE = re.compile(_PS_MARK + r"|%(?![0-9A-Fa-f]{2})[A-Za-z_]\w*%|\{\d+\}")
_BATCH_TEMPLATE_RE = re.compile(_PS_MARK + r"|%[A-Za-z_]\w*%|![A-Za-z_]\w*!|\{\d+\}")
_OPEN_PLACEHOLDER_RE = re.compile(r"\{\d+$")
_TEMPLATE_BODY_RE = re.compile(r"[^\s'\"<>]+")
_NUMBER_PART_RE = re.compile(r"0[xX][0-9A-Fa-f]{1,8}|\d{1,10}")


def numeric_host(host: str) -> str | None:
    """The dotted address a numeric host stands for, read the way a resolver's
    `inet_aton` reads it; None when `host` is not such a spelling or is already
    four plain decimal numbers (the address pattern reports that one)."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4 or not all(_NUMBER_PART_RE.fullmatch(p) for p in parts):
        return None
    plain = len(parts) == 4 and all(p == "0" or not p.startswith("0") for p in parts)
    if plain:
        return None
    values = []
    for part in parts:
        try:
            if part[:2].lower() == "0x":
                values.append(int(part, 16))
            elif len(part) > 1 and part.startswith("0"):
                values.append(int(part, 8))
            else:
                values.append(int(part))
        except ValueError:                      # 09: not octal, and not what a resolver accepts
            return None
    *head, last = values
    if any(v > 255 for v in head) or last >= 256 ** (4 - len(head)):
        return None
    if len(parts) == 1 and last < 256 ** 3:
        return None                             # http://8080/: a small number is not written as an address
    number = last
    for index, value in enumerate(head):
        number += value << (8 * (3 - index))
    return ".".join(str((number >> shift) & 255) for shift in (24, 16, 8, 0))


def url_host(url: str) -> str:
    rest = url.split("://", 1)[-1]
    cut = min((at for at in (rest.find(c) for c in "/?#") if at >= 0), default=len(rest))
    host = rest[:cut].rsplit("@", 1)[-1]
    return host.split(":", 1)[0] if not host.startswith("[") else host


def scheme(url: str) -> str:
    return url.split("://", 1)[0].lower() if "://" in url else ""


_PLAIN_HOST_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,252})|\[[0-9A-Fa-f:.]{2,45}\]")


def names_a_host(url: str) -> bool:
    """False for a URL of a scheme other than http, https and ftp that names no machine:
    `LDAP://RootDSE` and `LDAP://CN=Users,DC=corp` are directory paths, `file:///C:/x` is a local file."""
    kind = scheme(url)
    if kind in WEB_SCHEMES:
        return True
    host = url_host(url)
    if not _PLAIN_HOST_RE.fullmatch(host):
        return False
    return "." in host or host.startswith("[") or not kind.startswith("ldap")


def template(text: str, start: int, end: int, batch: bool = False) -> str | None:
    """When the URL text[start:end] has a part the script fills in at run time (`$server`, `%HOST%`,
    `{0}`), the whole template as written; None for a finished URL."""
    marks = _BATCH_TEMPLATE_RE if batch else _TEMPLATE_RE
    strict = text[start:end]
    if not (marks.search(strict) or (_OPEN_PLACEHOLDER_RE.search(strict) and text[end:end + 1] == "}")):
        return None
    body = _TEMPLATE_BODY_RE.match(text, start, min(len(text), start + 2048)).group(0).rstrip(".,;")
    for opener, closer in ("()", "[]", "{}"):
        while body.endswith(closer) and body.count(closer) > body.count(opener):
            body = body[:-1]
    return body


def sockets(text: str) -> list[tuple[str, int, int, int]]:
    """(host, port, start, end) for every call that names a host and a port."""
    found = []
    for pattern in _SOCKET_RES:
        for m in pattern.finditer(text):
            port = int(m.group(3))
            if 0 < port <= 65535:
                found.append((m.group(2), port, m.start(), m.end()))
    return found


def is_ipv4(host: str) -> bool:
    return _IPV4_RE.fullmatch(host) is not None


def pipes(text: str) -> list[tuple[str, int, int]]:
    """(name, start, end) of every named pipe, written `\\\\server\\pipe\\name` whatever the spelling."""
    found = []
    for m in _PIPE_RE.finditer(text):
        found.append((f"\\\\{m.group(1)}\\pipe\\{m.group(2)}", m.start(), m.end()))
    for m in _PIPE_STREAM_RE.finditer(text):
        first, second = m.group(3), m.group(5)
        server, name = (first, second) if second and m.group(1).lower() == "client" else (".", first)
        if any(ch in server + name for ch in "$`({%"):
            continue
        found.append((f"\\\\{server}\\pipe\\{name}", m.start(), m.end()))
    return found


def cves(text: str) -> list[tuple[str, int, int]]:
    return [(m.group(0).upper(), m.start(), m.end()) for m in _CVE_RE.finditer(text)]


def onions(text: str) -> list[tuple[str, int, int]]:
    return [(m.group(0).lower(), m.start(), m.end()) for m in _ONION_RE.finditer(text)]
