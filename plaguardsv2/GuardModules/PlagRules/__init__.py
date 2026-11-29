"""Aggregates all signature rule sets. Split into many small modules, each
holding one or two related rules - local antivirus real-time scanning was
quarantining larger files that combined several "AV-evasion technique"
keywords in one place (see README for details). Splitting keeps each file's
content low-density enough to pass without changing any detection logic.

A rule is a dict: `id` (stable, `PG-<technique>-<number>`), `name` (what the finding says), `pattern` (a regular
expression, matched without regard to case), `mitre`, `severity`, `description`, `confidence` (how sure the rule is
that what it names is there: "high", "medium" or "low") and `languages` (the layer languages it reads; none listed
means every language). Every rule has a positive and a negative text in tests/test_r4_rules.py."""
import hashlib
import json
import re

from . import (
    account_creation,
    credential_dumping,
    defender_tamper,
    discovery_host,
    discovery_user,
    dynamic_resolution,
    env_slicing,
    execution,
    firewall_changes,
    hidden_chars,
    inhibit_recovery,
    input_capture,
    log_clearing,
    lolbin,
    memory_loading,
    misc_indicators,
    network,
    persistence,
    process_injection,
    remote_management,
    sandbox_checks,
    scan_interface,
    secure_string_bridge,
    service_control,
    uac_bypass,
    web_services,
    wmi_execution,
    wmi_subscription,
)

SIGNATURES = (
    execution.RULES
    + network.RULES
    + persistence.RULES
    + scan_interface.RULES
    + memory_loading.RULES
    + defender_tamper.RULES
    + misc_indicators.RULES
    + lolbin.RULES
    + env_slicing.RULES
    + dynamic_resolution.RULES
    + secure_string_bridge.RULES
    + service_control.RULES
    + hidden_chars.RULES
    + process_injection.RULES
    + credential_dumping.RULES
    + inhibit_recovery.RULES
    + log_clearing.RULES
    + firewall_changes.RULES
    + account_creation.RULES
    + wmi_subscription.RULES
    + uac_bypass.RULES
    + wmi_execution.RULES
    + discovery_host.RULES
    + discovery_user.RULES
    + sandbox_checks.RULES
    + input_capture.RULES
    + web_services.RULES
    + remote_management.RULES
)

CONFIDENCES = ("high", "medium", "low")
SEVERITIES = ("info", "low", "medium", "high")
# Layer languages that are read as plain text: every rule applies there, as it did before rules named languages.
TEXT_LANGUAGES = frozenset({"text", "unknown", ""})


def problems(rules=SIGNATURES) -> list[str]:
    """What is wrong with the rule set, in words; empty when it is sound."""
    found, seen = [], set()
    for index, rule in enumerate(rules):
        label = rule.get("id") or f"rule {index}"
        for key in ("id", "name", "pattern", "mitre", "severity", "description", "confidence"):
            if not rule.get(key):
                found.append(f"{label}: no {key}")
        if rule.get("id") in seen:
            found.append(f"{label}: the id is used twice")
        seen.add(rule.get("id"))
        words = rule.get("keywords")
        if words is not None and (not words or any(not isinstance(w, str) or not w or w != w.lower() for w in words)):
            found.append(f"{label}: keywords are lower-case words, at least one")
        if rule.get("confidence") not in CONFIDENCES:
            found.append(f"{label}: confidence {rule.get('confidence')!r}")
        if rule.get("severity") not in SEVERITIES:
            found.append(f"{label}: severity {rule.get('severity')!r}")
        try:
            re.compile(rule.get("pattern") or "", re.IGNORECASE)
        except re.error as exc:
            found.append(f"{label}: the pattern does not compile ({exc})")
    return found


def applies(rule: dict, language: str) -> bool:
    """Does `rule` read a layer written in `language`?"""
    languages = rule.get("languages")
    return not languages or language in TEXT_LANGUAGES or language in languages


# A digest of every rule's id, name, pattern, techniques, severity, confidence and languages: two analyses with the
# same version ran the same rules, whatever the tool version says.
RULES_VERSION = "rules-" + hashlib.sha256(json.dumps(
    [[s.get("id", ""), s["name"], s["pattern"], list(s.get("mitre") or []), s.get("severity", ""),
      s.get("confidence", ""), list(s.get("languages") or [])] for s in SIGNATURES],
    sort_keys=True).encode("utf-8")).hexdigest()[:12]
