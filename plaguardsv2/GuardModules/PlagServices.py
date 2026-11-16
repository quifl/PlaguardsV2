"""Public web services a script may use instead of its own server: a bot API
or a webhook to send data out or take commands, a paste to hold the next
stage, a tunnel that hides where a connection ends.

`classify(url)` names the role of a URL on one of them. It says what the
service is, not that its use here is malicious: installers fetch from file
hosts every day. The table is a list of host names and path prefixes; no
service is contacted.
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache

C2 = "command and control or exfiltration service"
PASTE = "paste service"
TUNNEL = "tunnel service"
FILES = "file hosting service"
SHORTENER = "link shortener"
ADDRESS = "external address lookup"


@dataclass(frozen=True)
class Service:
    role: str
    mitre: tuple
    severity: str
    note: str


_KINDS = {
    C2: Service(C2, ("T1102", "T1567"), "medium",
                "An endpoint of a public messaging or request-capture service. Scripts use these to send data out "
                "or to receive commands without a server of their own."),
    PASTE: Service(PASTE, ("T1102",), "low",
                   "A paste service. A paste often holds the next stage or a list of addresses."),
    TUNNEL: Service(TUNNEL, ("T1572",), "medium",
                    "A tunnel service: the connection ends at a machine the service hides."),
    FILES: Service(FILES, (), "low", "A public file host."),
    SHORTENER: Service(SHORTENER, (), "low", "A link shortener: the real destination is not in the script."),
    ADDRESS: Service(ADDRESS, ("T1016",), "low",
                     "A service that answers with the caller's public address."),
}

# host (or a suffix of it, on a label boundary) and the path prefix that must follow; "" for any path.
_TABLE = (
    (C2, "api.telegram.org", "/bot"),
    (C2, "discord.com", "/api/webhooks"), (C2, "discordapp.com", "/api/webhooks"),
    (C2, "hooks.slack.com", "/services"), (C2, "webhook.site", ""), (C2, "pipedream.net", ""),
    (C2, "requestbin.com", ""), (C2, "requestcatcher.com", ""), (C2, "interact.sh", ""), (C2, "oastify.com", ""),
    (C2, "burpcollaborator.net", ""), (C2, "canarytokens.com", ""), (C2, "script.google.com", "/macros"),
    (PASTE, "pastebin.com", ""), (PASTE, "pastebin.pl", ""), (PASTE, "paste.ee", ""), (PASTE, "hastebin.com", ""),
    (PASTE, "ghostbin.co", ""), (PASTE, "rentry.co", ""), (PASTE, "rentry.org", ""), (PASTE, "pastes.io", ""),
    (PASTE, "dpaste.com", ""), (PASTE, "dpaste.org", ""), (PASTE, "controlc.com", ""), (PASTE, "privatebin.net", ""),
    (PASTE, "paste.rs", ""), (PASTE, "termbin.com", ""), (PASTE, "justpaste.it", ""),
    (PASTE, "gist.githubusercontent.com", ""), (PASTE, "gist.github.com", ""),
    (TUNNEL, "ngrok.io", ""), (TUNNEL, "ngrok-free.app", ""), (TUNNEL, "ngrok.app", ""), (TUNNEL, "ngrok.dev", ""),
    (TUNNEL, "trycloudflare.com", ""), (TUNNEL, "serveo.net", ""), (TUNNEL, "loca.lt", ""),
    (TUNNEL, "localtunnel.me", ""), (TUNNEL, "portmap.io", ""), (TUNNEL, "portmap.host", ""),
    (TUNNEL, "pagekite.me", ""), (TUNNEL, "devtunnels.ms", ""), (TUNNEL, "localhost.run", ""),
    (TUNNEL, "playit.gg", ""), (TUNNEL, "bore.pub", ""),
    (FILES, "raw.githubusercontent.com", ""), (FILES, "objects.githubusercontent.com", ""),
    (FILES, "cdn.discordapp.com", "/attachments"), (FILES, "media.discordapp.net", "/attachments"),
    (FILES, "transfer.sh", ""), (FILES, "anonfiles.com", ""), (FILES, "file.io", ""), (FILES, "catbox.moe", ""),
    (FILES, "0x0.st", ""), (FILES, "dropboxusercontent.com", ""), (FILES, "dropbox.com", ""),
    (FILES, "drive.google.com", ""), (FILES, "mega.nz", ""), (FILES, "gofile.io", ""), (FILES, "mediafire.com", ""),
    (FILES, "sendspace.com", ""), (FILES, "we.tl", ""),
    (SHORTENER, "bit.ly", ""), (SHORTENER, "tinyurl.com", ""), (SHORTENER, "t.co", ""), (SHORTENER, "is.gd", ""),
    (SHORTENER, "cutt.ly", ""), (SHORTENER, "rb.gy", ""), (SHORTENER, "goo.gl", ""), (SHORTENER, "shorturl.at", ""),
    (ADDRESS, "ipify.org", ""), (ADDRESS, "ifconfig.me", ""), (ADDRESS, "ifconfig.co", ""), (ADDRESS, "ipinfo.io", ""),
    (ADDRESS, "icanhazip.com", ""), (ADDRESS, "checkip.amazonaws.com", ""), (ADDRESS, "ip-api.com", ""),
    (ADDRESS, "wtfismyip.com", ""), (ADDRESS, "myexternalip.com", ""), (ADDRESS, "ident.me", ""),
    (ADDRESS, "ipecho.net", ""), (ADDRESS, "checkip.dyndns.org", ""), (ADDRESS, "myip.com", ""), (ADDRESS, "ipapi.co", ""),
)
_BY_HOST: dict[str, list] = {}
for _kind, _host, _path in _TABLE:
    _BY_HOST.setdefault(_host, []).append((_kind, _path))


def _split(url: str) -> tuple[str, str]:
    rest = url.split("://", 1)[-1]
    cut = min((at for at in (rest.find(c) for c in "/?#") if at >= 0), default=len(rest))
    host, path = rest[:cut], rest[cut:]
    host = host.rsplit("@", 1)[-1].split(":", 1)[0].rstrip(".").lower()
    return host, path.lower()


@lru_cache(maxsize=4096)
def classify(url: str) -> Service | None:
    """The service a URL (or a bare host name) belongs to, None for any other host."""
    host, path = _split(url)
    labels = host.split(".")
    for start in range(len(labels) - 1):
        for kind, prefix in _BY_HOST.get(".".join(labels[start:]), ()):
            if path.startswith(prefix):
                return _KINDS[kind]
    return None
