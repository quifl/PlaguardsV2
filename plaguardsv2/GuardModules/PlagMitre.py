"""MITRE ATT&CK in a report: names for the technique IDs the findings use, the tactics each belongs to, and the
matrix that lists tactic, technique and the evidence for it.

A bare "T1105" tells a reader nothing; "T1105 - Ingress Tool Transfer" under "Command and Control", with the
values that show it, does. The tables follow ATT&CK for Enterprise.
"""
from __future__ import annotations

TECHNIQUE_NAMES = {
    "T1003": "OS Credential Dumping",
    "T1016": "System Network Configuration Discovery",
    "T1021.002": "Remote Services: SMB/Windows Admin Shares",
    "T1021.006": "Remote Services: Windows Remote Management",
    "T1027": "Obfuscated Files or Information",
    "T1027.009": "Obfuscated Files or Information: Embedded Payloads",
    "T1027.010": "Obfuscated Files or Information: Command Obfuscation",
    "T1027.013": "Obfuscated Files or Information: Encrypted/Encoded File",
    "T1033": "System Owner/User Discovery",
    "T1036.002": "Masquerading: Right-to-Left Override",
    "T1047": "Windows Management Instrumentation",
    "T1053.005": "Scheduled Task/Job: Scheduled Task",
    "T1055": "Process Injection",
    "T1056.001": "Input Capture: Keylogging",
    "T1059.001": "Command and Scripting Interpreter: PowerShell",
    "T1070.001": "Indicator Removal: Clear Windows Event Logs",
    "T1071": "Application Layer Protocol",
    "T1082": "System Information Discovery",
    "T1090.003": "Proxy: Multi-hop Proxy",
    "T1095": "Non-Application Layer Protocol",
    "T1102": "Web Service",
    "T1105": "Ingress Tool Transfer",
    "T1112": "Modify Registry",
    "T1113": "Screen Capture",
    "T1136.001": "Create Account: Local Account",
    "T1140": "Deobfuscate/Decode Files or Information",
    "T1197": "BITS Jobs",
    "T1218.005": "System Binary Proxy Execution: Mshta",
    "T1218.010": "System Binary Proxy Execution: Regsvr32",
    "T1218.011": "System Binary Proxy Execution: Rundll32",
    "T1490": "Inhibit System Recovery",
    "T1497": "Virtualization/Sandbox Evasion",
    "T1543.003": "Create or Modify System Process: Windows Service",
    "T1546.003": "Event Triggered Execution: Windows Management Instrumentation Event Subscription",
    "T1546.012": "Event Triggered Execution: Image File Execution Options Injection",
    "T1546.015": "Event Triggered Execution: Component Object Model Hijacking",
    "T1547.001": "Boot or Logon Autostart Execution: Registry Run Keys",
    "T1547.004": "Boot or Logon Autostart Execution: Winlogon Helper DLL",
    "T1548.002": "Abuse Elevation Control Mechanism: Bypass User Account Control",
    "T1562.001": "Impair Defenses: Disable or Modify Tools",
    "T1562.004": "Impair Defenses: Disable or Modify System Firewall",
    "T1564.003": "Hide Artifacts: Hidden Window",
    "T1567": "Exfiltration Over Web Service",
    "T1572": "Protocol Tunneling",
    "T1620": "Reflective Code Loading",
    "T1657": "Financial Theft",
}

# ATT&CK's own order of the tactics, which is the order of a matrix.
TACTIC_ORDER = (
    "Initial Access", "Execution", "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
    "Discovery", "Lateral Movement", "Collection", "Command and Control", "Exfiltration", "Impact",
)

_EVADE, _EXEC, _PERSIST, _ESCALATE = "Defense Evasion", "Execution", "Persistence", "Privilege Escalation"
_C2, _DISCOVER, _LATERAL, _EXFIL, _IMPACT = "Command and Control", "Discovery", "Lateral Movement", "Exfiltration", "Impact"
_CRED, _COLLECT = "Credential Access", "Collection"
# A technique can serve several tactics; it is listed under each.
TACTICS = {
    "T1003": (_CRED,),
    "T1016": (_DISCOVER,),
    "T1021": (_LATERAL,),
    "T1027": (_EVADE,),
    "T1033": (_DISCOVER,),
    "T1036": (_EVADE,),
    "T1047": (_EXEC,),
    "T1053": (_EXEC, _PERSIST, _ESCALATE),
    "T1055": (_EVADE, _ESCALATE),
    "T1056": (_COLLECT, _CRED),
    "T1059": (_EXEC,),
    "T1070": (_EVADE,),
    "T1071": (_C2,),
    "T1082": (_DISCOVER,),
    "T1090": (_C2,),
    "T1095": (_C2,),
    "T1102": (_C2,),
    "T1105": (_C2,),
    "T1112": (_EVADE,),
    "T1113": (_COLLECT,),
    "T1136": (_PERSIST,),
    "T1140": (_EVADE,),
    "T1197": (_EVADE, _PERSIST),
    "T1218": (_EVADE,),
    "T1490": (_IMPACT,),
    "T1497": (_EVADE, _DISCOVER),
    "T1543": (_PERSIST, _ESCALATE),
    "T1546": (_ESCALATE, _PERSIST),
    "T1547": (_PERSIST, _ESCALATE),
    "T1548": (_ESCALATE, _EVADE),
    "T1562": (_EVADE,),
    "T1564": (_EVADE,),
    "T1567": (_EXFIL,),
    "T1572": (_C2,),
    "T1620": (_EVADE,),
    "T1657": (_IMPACT,),
}
# How many values one matrix row shows; the row says how many findings there are in all.
MATRIX_EVIDENCE = 5


def describe(technique_id: str) -> str:
    name = TECHNIQUE_NAMES.get(technique_id)
    return f"{technique_id} - {name}" if name else technique_id


def tactics_of(technique_id: str) -> tuple[str, ...]:
    """The tactics a technique serves, in ATT&CK's order; a sub-technique has its parent's. Empty when unknown."""
    found = TACTICS.get(technique_id) or TACTICS.get(technique_id.split(".", 1)[0]) or ()
    return tuple(sorted(found, key=TACTIC_ORDER.index))


def _field(finding, name, default=None):
    return finding.get(name, default) if isinstance(finding, dict) else getattr(finding, name, default)


def matrix(findings) -> list[dict]:
    """Rows of {tactic, technique, name, count, evidence} for the techniques the findings carry, in the order of
    ATT&CK's tactics and then of the technique's id. A technique with two tactics has a row under each.
    `evidence` holds the values of the first MATRIX_EVIDENCE findings, `count` how many there are. A finding
    the analyst marked a false positive is left out: the matrix says what the analyst stands behind."""
    by_technique: dict[str, list] = {}
    for finding in findings or ():
        if _field(finding, "triage_status") == "false_positive":
            continue
        for technique in _field(finding, "mitre") or ():
            values = by_technique.setdefault(technique, [])
            value = str(_field(finding, "value", ""))
            if value and value not in values:
                values.append(value)
    rows = []
    for technique, values in by_technique.items():
        for tactic in tactics_of(technique):
            rows.append({"tactic": tactic, "technique": technique, "name": TECHNIQUE_NAMES.get(technique, ""),
                         "count": len(values), "evidence": values[:MATRIX_EVIDENCE]})
    rows.sort(key=lambda r: (TACTIC_ORDER.index(r["tactic"]), r["technique"]))
    return rows
