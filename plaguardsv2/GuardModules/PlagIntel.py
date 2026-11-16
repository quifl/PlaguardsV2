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
STRIPPED_NOTE = "looked up without its query string and credentials"


def enrich(findings: list, conn: sqlite3.Connection | None, use_cache: bool = True,
           policy: PlagScope.Policy | None = None, sent_out: dict | None = None) -> list:
    """Ask the providers about `findings` and write each answer into `finding.intel`.

    `policy` is the lookup policy (read from Settings when not given). `sent_out`, when given, is filled
    with how many values each provider was actually sent: {provider id: count}; an answer from the cache
    sends nothing."""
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

        value = PlagScope.outgoing(f.type, f.value, policy)
        if value != f.value:
            f.intel["scope"] = {"verdict": "info", "detail": STRIPPED_NOTE}

        for provider_id, module in REGISTRY.items():
            if f.type not in module.SUPPORTS:
                continue
            hit = None
            if use_cache and conn is not None:
                hit = PlagStore.cache_get(conn, provider_id, f.type, value)
            if hit is not None:
                f.intel[provider_id] = hit
            else:
                pending.setdefault(provider_id, []).append((f, value))

    # One worker per provider: each provider still sees one request at a time, so its
    # rate limit is spent exactly as before, while different providers answer in parallel.
    if pending:
        with ThreadPoolExecutor(max_workers=len(pending), thread_name_prefix="plaguards-intel") as pool:
            answered = pool.map(lambda pid: (pid, _lookup_all(pid, pending[pid], keys[pid])),
                                list(pending))
            # Cache writes stay on this thread; the connection belongs to the caller.
            for provider_id, (results, sent) in answered:
                if sent_out is not None and sent:
                    sent_out[provider_id] = sent_out.get(provider_id, 0) + sent
                for f, value, result in results:
                    if result.get("verdict") in CACHEABLE_VERDICTS:
                        result.setdefault("checked_at", time.time())
                    f.intel[provider_id] = result
                    if (use_cache and conn is not None
                            and result.get("verdict") in CACHEABLE_VERDICTS):
                        PlagStore.cache_set(conn, provider_id, f.type, value,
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


def _lookup_all(provider_id: str, wanted: list, api_key) -> tuple[list, int]:
    """Every (finding, value) of one provider, one request at a time. Two findings that go out as the same
    value (two URLs that differ in their query string) are one request. Returns the answers and how many
    values were sent."""
    module = REGISTRY[provider_id]
    results, asked = [], {}
    for f, value in wanted:
        key = (f.type, value)
        if key not in asked:
            try:
                asked[key] = module.lookup(f.type, value, api_key)
            except Exception:
                # A response shape the parser did not expect must cost one row, not the analysis.
                asked[key] = {"verdict": "error", "detail": "unexpected response from the provider; could not be read"}
        results.append((f, value, dict(asked[key])))
    sent = sum(1 for answer in asked.values() if answer.get("verdict") != "not_checked")
    return results, sent
