"""What an analysis asks of the outside world, in one place: the threat-intel
lookups and the location of each address.

It runs either with the analysis (the command line, a library call) or
after the analysis has been stored (the dashboard, through PlagJobs). Both
go through `run()`, so the budget, the lookup policy and the run notes are
the same either way.
"""
from __future__ import annotations

import os
import sqlite3
import time
from dataclasses import dataclass, field

from . import PlagConfig, PlagGeo, PlagIntel

# The dashboard's budget for one analysis. At VirusTotal's free 4 requests a minute, 120 seconds is
# about 8 values; the rest are marked "not checked" and can be asked for with "Check remaining".
WEB_BUDGET_SECONDS = 120.0
WEB_MAX_PER_PROVIDER = 40
IOC_NOTE = "IOC check:"
SENT_NOTE = "Sent to providers:"
BUDGET_LINE = "Lookup budget:"
GEO_NOTE = "Geolocation:"
NOTE_PREFIXES = (IOC_NOTE, SENT_NOTE, BUDGET_LINE, GEO_NOTE, "Threat-intel lookups")


@dataclass
class Outcome:
    notes: list = field(default_factory=list)
    geo: dict = field(default_factory=dict)
    unchecked: int = 0

    @property
    def status(self) -> str:
        return "partial" if self.unchecked else "done"


def _env_number(name: str, default: float) -> float | None:
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    return value if value > 0 else None


def web_budget_seconds() -> float | None:
    """Seconds the lookups of one analysis may take in the dashboard (PLAGUARDSV2_INTEL_BUDGET_SECONDS, 0: no limit)."""
    return _env_number("PLAGUARDSV2_INTEL_BUDGET_SECONDS", WEB_BUDGET_SECONDS)


def web_max_per_provider() -> int | None:
    """Values one provider is sent for one analysis in the dashboard (PLAGUARDSV2_INTEL_MAX, 0: no limit)."""
    value = _env_number("PLAGUARDSV2_INTEL_MAX", float(WEB_MAX_PER_PROVIDER))
    return None if value is None else int(value)


def mode(conn: sqlite3.Connection | None, skip_intel: bool, deferred: bool) -> str:
    """How the lookups of an analysis were set up, as its record and its report state it."""
    if skip_intel:
        return "skipped"
    policy = PlagConfig.get_lookup_policy(conn)
    when = "after the analysis was stored" if deferred else "with the analysis"
    rdns = "on" if PlagConfig.get_reverse_dns(conn) else "off"
    return f"on, {when}; URL policy {policy.url}; reverse DNS {rdns}"


def run(findings: list, conn: sqlite3.Connection | None, use_cache: bool = True,
        budget_seconds: float | None = None, max_per_provider: int | None = None) -> Outcome:
    """Look the findings up and locate their addresses. Writes into each `finding.intel`; returns the run
    notes, the locations and how many findings a budget left unchecked."""
    outcome = Outcome()
    sent: dict = {}
    deadline = time.monotonic() + budget_seconds if budget_seconds else None
    PlagIntel.enrich(findings, conn=conn, use_cache=use_cache, sent_out=sent,
                     deadline=deadline, max_per_provider=max_per_provider)
    # "scope" is written when an indicator is ruled out before any provider is called, and a provider that
    # was not asked answered nothing: neither counts as queried.
    checked = sum(
        1 for f in findings
        if any(k != "scope" and r.get("verdict") != "not_checked" for k, r in (getattr(f, "intel", None) or {}).items())
    )
    outcome.notes.append(
        f"{IOC_NOTE} {checked} of {len(findings)} indicator(s) queried against "
        f"the configured threat-intel providers"
    )
    outcome.notes.append(PlagIntel.sent_note(sent))
    outcome.unchecked = PlagIntel.unchecked(findings)
    if outcome.unchecked:
        outcome.notes.append(
            f"{BUDGET_LINE} {outcome.unchecked} indicator(s) were not checked with every provider, because the "
            f"time or the number of lookups allowed for one analysis ended, or a provider's rate limit did. "
            f"They are marked 'not checked'; Check remaining on the result page asks for them."
        )
    outcome.geo = PlagGeo.enrich(findings, conn=conn)
    located = sum(1 for r in outcome.geo.values() if r.get("country") or r.get("city"))
    if outcome.geo:
        outcome.notes.append(f"{GEO_NOTE} {located} of {len(outcome.geo)} address(es) located")
    return outcome
