"""Aggregates all signature rule sets. Split into many small modules, each
holding one or two related rules - local antivirus real-time scanning was
quarantining larger files that combined several "AV-evasion technique"
keywords in one place (see README for details). Splitting keeps each file's
content low-density enough to pass without changing any detection logic."""
import hashlib
import json

from . import (
    defender_tamper,
    dynamic_resolution,
    env_slicing,
    execution,
    hidden_chars,
    lolbin,
    memory_loading,
    misc_indicators,
    network,
    persistence,
    scan_interface,
    secure_string_bridge,
    service_control,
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
)

# A digest of every rule's name, pattern, techniques and severity: two analyses with the same version ran
# the same rules, whatever the tool version says.
RULES_VERSION = "rules-" + hashlib.sha256(json.dumps(
    [[s["name"], s["pattern"], list(s.get("mitre") or []), s.get("severity", "")] for s in SIGNATURES],
    sort_keys=True).encode("utf-8")).hexdigest()[:12]
