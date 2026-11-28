"""Threat-intel orchestrator: for each finding, fans out to every configured
provider that supports its type (mirrors Plaguards' own gather_ioc_data
fan-out in PlagParser.py), checking/populating the local cache first so
repeat views don't re-burn API quota.

What is sent is decided by PlagScope: a private or reserved address, an
internal name, an unfinished or doubtful value never leaves, and a URL goes
out without its query string and credentials unless Settings says otherwise.
"""
from __future__ import annotations

import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor

from . import PlagConfig, PlagScope, PlagStore
from .PlagProviders import REGISTRY

CACHEABLE_VERDICTS = {"malicious", "suspicious", "clean", "unknown"}
# Findings asked about as another type. The analysed file and a payload decoded from it are files, known to a
# provider by their SHA-256: only the hash is sent, never the bytes.
LOOKUP_AS = {"sample_hash": "hash_sha256", "payload_hash": "hash_sha256"}
STRIPPED_NOTE = "looked up without its query string and credentials"
BUDGET_NOTE = "not checked: the lookup budget of this analysis was reached"
RATE_NOTE = "not checked: the provider's rate limit was reached"
# Which findings are asked about first when a budget may end the lookups: the surest, then those the
# script visibly uses, then by what a provider is most likely to know.
_TYPE_ORDER = {"sample_hash": 0, "payload_hash": 0, "hash_sha256": 1, "hash_sha1": 1, "hash_md5": 1, "url": 2,
               "domain": 3, "ip": 4, "signature": 5}
_CONFIDENCE_ORDER = {"high": 0, "medium": 1, "low": 2}


def priority(finding) -> tuple:
    return (_CONFIDENCE_ORDER.get(getattr(finding, "confidence", "medium"), 1),
            0 if getattr(finding, "role", "") else 1, _TYPE_ORDER.get(finding.type, 9))


def enrich(findings: list, conn: sqlite3.Connection | None, use_cache: bool = True,
           policy: PlagScope.Policy | None = None, sent_out: dict | None = None,
           deadline: float | None = None, max_per_provider: int | None = None) -> list:
    """Ask the providers about `findings` and write each answer into `finding.intel`.

    `policy` is the lookup policy (read from Settings when not given). `sent_out`, when given, is filled
    with how many values each provider was actually sent: {provider id: count}; an answer from the cache
    sends nothing. `deadline` (time.monotonic) and `max_per_provider` are the budget: a provider is not
    asked once the deadline has passed, would pass while waiting for its rate limit, or once it has been
    sent that many values. What it was not asked is marked "not checked" with the reason, never guessed."""
    keys = {provider_id: PlagConfig.get_api_key(conn, provider_id) for provider_id in REGISTRY}
    if policy is None:
        policy = PlagConfig.get_lookup_policy(conn)
    pending: dict[str, list] = {}

    for f in findings:
        # Values that must not or cannot be asked about are answered once, with the reason.
        skip = PlagScope.finding_skip_reason(f, policy)
        if skip:
            f.intel["scope"] = {"verdict": "not_applicable", "detail": skip}
            continue

        kind = LOOKUP_AS.get(f.type, f.type)
        value = PlagScope.outgoing(kind, f.value, policy)
        if value != f.value:
            f.intel["scope"] = {"verdict": "info", "detail": STRIPPED_NOTE}

        for provider_id, module in REGISTRY.items():
            if kind not in module.SUPPORTS:
                continue
            hit = None
            if use_cache and conn is not None:
                hit = PlagStore.cache_get(conn, provider_id, kind, value)
            if hit is not None:
                f.intel[provider_id] = hit
            else:
                pending.setdefault(provider_id, []).append((f, kind, value))

    # One worker per provider: each provider still sees one request at a time, so its
    # rate limit is spent exactly as before, while different providers answer in parallel.
    if pending:
        with ThreadPoolExecutor(max_workers=len(pending), thread_name_prefix="plaguards-intel") as pool:
            answered = pool.map(
                lambda pid: (pid, _lookup_all(pid, pending[pid], keys[pid], deadline, max_per_provider)),
                list(pending))
            # Cache writes stay on this thread; the connection belongs to the caller.
            for provider_id, (results, sent) in answered:
                if sent_out is not None and sent:
                    sent_out[provider_id] = sent_out.get(provider_id, 0) + sent
                for f, kind, value, result in results:
                    if result.get("verdict") in CACHEABLE_VERDICTS:
                        result.setdefault("checked_at", time.time())
                    f.intel[provider_id] = result
                    if (use_cache and conn is not None
                            and result.get("verdict") in CACHEABLE_VERDICTS):
                        PlagStore.cache_set(conn, provider_id, kind, value,
                                            result.get("verdict", "unknown"), result.get("detail", ""))

    # Same key order as a sequential run, so JSON output and the CLI listing stay stable.
    order = {key: rank for rank, key in enumerate(["scope", *REGISTRY])}
    for f in findings:
        if f.intel:
            f.intel = {k: f.intel[k] for k in sorted(f.intel, key=lambda k: order.get(k, len(order)))}
    return findings


def sent_note(sent: dict) -> str:
    """One line for the run notes: how many values each provider was sent."""
    if not sent:
        return "Sent to providers: nothing (every answer came from the cache, or no value qualified)"
    parts = [f"{PlagConfig.get_provider_label(pid)} {count}" for pid, count in sorted(sent.items())]
    return "Sent to providers: " + ", ".join(parts)


def unchecked(findings: list) -> int:
    """How many findings have a provider that was not asked because a budget or a rate limit ended first."""
    return sum(1 for f in findings
               if any(r.get("detail") in (BUDGET_NOTE, RATE_NOTE) for r in (f.intel or {}).values()))


def _lookup_all(provider_id: str, wanted: list, api_key, deadline: float | None = None,
                cap: int | None = None) -> tuple[list, int]:
    """Every (finding, type asked as, value) of one provider, one request at a time, the most telling first.
    Two findings that go out as the same value (two URLs that differ in their query string, a sample that is
    also a hash in the text) are one request. Returns the answers and how many values were sent."""
    module = REGISTRY[provider_id]
    limiter = getattr(module, "_limiter", None) if api_key else None
    results, asked = [], {}
    sent, rate_hits, stopped = 0, 0, ""
    for f, kind, value in sorted(wanted, key=lambda item: priority(item[0])):
        key = (kind, value)
        if key not in asked:
            if not stopped and cap is not None and sent >= cap:
                stopped = BUDGET_NOTE
            if not stopped and deadline is not None:
                wait = limiter.delay() if limiter is not None else 0.0
                if time.monotonic() + wait > deadline:
                    stopped = BUDGET_NOTE
            if stopped:
                results.append((f, kind, value, {"verdict": "not_checked", "detail": stopped}))
                continue
            try:
                answer = module.lookup(kind, value, api_key)
            except Exception:
                # A response shape the parser did not expect must cost one row, not the analysis.
                answer = {"verdict": "error", "detail": "unexpected response from the provider; could not be read"}
            asked[key] = answer
            if answer.get("verdict") != "not_checked":
                sent += 1
            # A provider that says "rate limit" twice running has no quota left: asking on spends the budget
            # on refusals.
            rate_hits = rate_hits + 1 if "rate limit" in str(answer.get("detail", "")).lower() else 0
            if rate_hits >= 2:
                stopped = RATE_NOTE
        results.append((f, kind, value, dict(asked[key])))
    return results, sent
