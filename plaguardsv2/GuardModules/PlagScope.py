"""Decides whether an indicator is worth sending to a threat-intel
provider.

Reserved and non-routable values (RFC 2606 names like .invalid/.example,
RFC 5737 documentation IPs, private/loopback ranges) can never appear in a
reputation database. Querying them wastes rate-limited quota and comes back
as a confusing "HTTP 400" the analyst then has to interpret, so they are
short-circuited with an explanation instead.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from . import PlagEndpoints
from .PlagRules import SIGNATURES

WEB_SCHEMES = frozenset({"http", "https", "ftp"})
RESERVED_TLDS = {"invalid", "example", "test", "localhost", "local", "internal", "home", "lan"}

# Local rule names share the "signature" type with malware families, but name
# a technique, so MalwareBazaar rejects them every time.
_LOCAL_RULE_NAMES = {sig["name"] for sig in SIGNATURES}


def _split_url(value: str) -> tuple[str, str, str]:
    """(scheme, authority, rest) of a URL or a bare host. The authority ends at the first of `/ ? #` or a
    backslash, which browsers read as a slash. The check of a URL and the value that is sent both read it
    here, so they cannot disagree about which host the URL has."""
    scheme, found, rest = value.strip().partition("://")
    if not found:
        scheme, rest = "", value.strip()
    cut = min((at for at in (rest.find(c) for c in "/?#\\") if at >= 0), default=len(rest))
    return scheme, rest[:cut], rest[cut:]


def _host_of(value: str) -> str:
    host = _split_url(value)[1]
    if "@" in host:
        host = host.rsplit("@", 1)[1]
    if host.startswith("["):                       # bracketed IPv6
        host = host[1:].split("]", 1)[0]
    elif host.count(":") == 1:                     # host:port
        host = host.split(":", 1)[0]
    host = host.strip().rstrip(".").lower()
    # `http://0xC0.0xA8.0x01.0x01/`, `http://3232235777/` and `http://127.1/` are addresses to a resolver.
    return PlagEndpoints.numeric_host(host) or host


def _ip_reason(host: str) -> str | None:
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return None
    if addr.version == 6 and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped                    # ::ffff:10.0.0.1 is 10.0.0.1, whatever the Python version says
    # Documentation ranges are checked first: ipaddress reports RFC 5737
    # blocks as `is_private`, which would otherwise mislabel them.
    for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"):
        if addr.version == ipaddress.ip_network(net).version and addr in ipaddress.ip_network(net):
            return "RFC 5737 documentation address: reserved for examples, never routed"
    if addr.is_loopback:
        return "loopback address: not present in public reputation data"
    if addr.is_link_local:
        return "link-local address: not present in public reputation data"
    if addr.is_private:
        return "private/internal address: not present in public reputation data"
    if addr.is_multicast or addr.is_reserved or addr.is_unspecified:
        return "reserved address range: not present in public reputation data"
    if not addr.is_global:
        # Not private to ipaddress, and not public either: carrier-grade NAT space (100.64.0.0/10), for one.
        return "non-public address range: not present in public reputation data"
    return None


URL_POLICIES = ("stripped", "full", "host")
# Names that only mean something inside one network. `.corp`, `.home` and `.mail` are blocked from
# delegation because so many networks use them; a lookup of one tells a provider what a private host is called.
INTERNAL_SUFFIXES = ("corp", "intranet", "localdomain", "private", "arpa", "mail")


@dataclass(frozen=True)
class Policy:
    """What may be sent to a provider (Settings, Lookups).

    `url`: "stripped" sends a URL without its query string, fragment and credentials; "full" sends it as
    written; "host" sends no URL at all, only the host, as the domain or address finding it already is.
    `never_send`: more suffixes of names that must not leave, beside the built-in ones."""
    url: str = "stripped"
    never_send: tuple = ()


DEFAULT_POLICY = Policy()


def parse_suffixes(text: str) -> tuple:
    """`corp.example, .lab` as typed into Settings: lower-cased suffixes without the leading dot."""
    out = []
    for part in (text or "").replace("\n", ",").replace(";", ",").split(","):
        suffix = part.strip().strip(".").lower()
        if suffix and all(ch.isalnum() or ch in ".-" for ch in suffix) and suffix not in out:
            out.append(suffix)
    return tuple(out[:64])


def _internal_suffix(host: str, policy: Policy) -> str | None:
    for suffix in (*INTERNAL_SUFFIXES, *policy.never_send):
        if host == suffix or host.endswith("." + suffix):
            return suffix
    return None


def skip_reason(finding_type: str, value: str, policy: Policy = DEFAULT_POLICY) -> str | None:
    """Return why this indicator is not sent to any provider, or None to send it.

    Three kinds of reason: a provider could not answer (a truncated hash, a rule name, a reserved suffix),
    the value is not public (a private, loopback or documentation address, an internal name), or the
    lookup policy keeps it here."""
    if finding_type == "hash_partial":
        return "truncated hash: providers need the full digest to match"

    if finding_type == "signature" and value in _LOCAL_RULE_NAMES:
        return "local detection-rule name, not a malware family, so not queryable against MalwareBazaar"

    if finding_type == "url" and "://" in value and value.split("://", 1)[0].lower() not in WEB_SCHEMES:
        return "not a web address: reputation providers index http, https and ftp URLs only"

    if finding_type in ("ip", "ip_port", "ipv6_port", "domain", "url", "email"):
        host = _host_of(value)
        private = _ip_reason(host)
        if private:
            return private + "; never sent to a provider"
        if finding_type in ("ip", "ip_port", "ipv6_port"):
            return None
        if host and "." in host and host.rsplit(".", 1)[-1] in RESERVED_TLDS:
            return "reserved/non-routable domain suffix: providers reject it as unqueryable"
        if host and "." not in host:
            return "not a fully-qualified host: nothing to look up"
        internal = _internal_suffix(host, policy)
        if internal:
            return f"internal name (.{internal}): never sent to a provider"
        if finding_type == "url" and policy.url == "host":
            return "lookup policy sends hosts only: the host of this URL is looked up as a domain or an address"
    return None


def finding_skip_reason(finding, policy: Policy = DEFAULT_POLICY) -> str | None:
    """`skip_reason` for a finding as the scanner made it: an unfinished value and a value that is
    probably not an indicator at all are never sent to a provider."""
    if getattr(finding, "partial", False):
        return "unfinished value: part of it is only known when the script runs"
    if getattr(finding, "confidence", "") == "low":
        return "low confidence that this is an indicator: not looked up"
    return skip_reason(finding.type, finding.value, policy)


def outgoing(finding_type: str, value: str, policy: Policy = DEFAULT_POLICY) -> str:
    """The text a provider is given for a value. Only a URL changes: unless the policy says "full", its
    credentials (`user:password@`), query string and fragment stay on this machine. A token in a query
    string is a secret of whoever the script was written against."""
    if finding_type != "url" or policy.url == "full" or "://" not in value:
        return value
    scheme, authority, path = _split_url(value)
    authority = authority.rsplit("@", 1)[-1]
    for mark in "?#":
        path = path.split(mark, 1)[0]
    return f"{scheme}://{authority}{path}"
