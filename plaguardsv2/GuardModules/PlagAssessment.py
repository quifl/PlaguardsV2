"""A reading of an analysis for the analyst: the stages the input went through, what the script was seen to do, a
score with every factor that adds to it, what was not resolved, what to do next, and the analyst's own conclusion.

It is an aid, never a verdict. Everything in it is derived from what static analysis recorded (the layers, the
findings, the rules that matched, the lookups) and from the analyst's triage, and nothing is guessed: a behaviour
needs the evidence listed under it, and a factor needs the behaviour. A finding the analyst marked as a false
positive counts for nothing; a finding marked as a threat adds a factor of its own.
"""
from __future__ import annotations

from . import PlagBehaviour, PlagBinary, PlagTriage
from .PlagArtifact import Lang

LABEL = ("An aid for the analyst, not a verdict. It adds up what static analysis saw; it cannot know what the script "
         "was meant to do, and the analyst's own triage changes it.")
# The score from which each band starts, highest first.
BANDS = ((75, "critical"), (50, "high"), (25, "moderate"), (0, "low"))
CONFIRMED_POINTS = 15
MALICIOUS_POINTS = 25
SUSPICIOUS_POINTS = 10

# What the rules say they saw, by the name they report under (tests/test_r4_assessment_rules.py keeps these in step
# with the rule set).
RUNS_CODE = frozenset({"Invoke-Expression / IEX usage", "Reflective assembly/code loading",
                       "SecureString/Marshal execution bridge", "Dynamic cmdlet resolution via wildcard match"})

_EDGE_WORDS = {"HANDOFF": "handed off", "DECODE": "decoded", "DECOMPRESS": "decompressed", "DECRYPT": "decrypted",
               "EXTRACT": "extracted"}
# A stage reached this way was carried inside the text of its parent rather than named in it.
_HIDING_EDGES = frozenset({"DECODE", "DECOMPRESS"})

_BEHAVIOURS = PlagBehaviour.TABLE
_DOWNLOAD_AND_RUN = PlagBehaviour.DOWNLOAD_AND_RUN
_DOWNLOAD = PlagBehaviour.DOWNLOAD
_DYNAMIC_CODE = PlagBehaviour.DYNAMIC_CODE
_UPLOAD = PlagBehaviour.UPLOAD
_HIDDEN_STAGE = PlagBehaviour.HIDDEN_STAGE
_EMBEDDED_FILE = PlagBehaviour.EMBEDDED_FILE
_ENCRYPTED_STAGE = PlagBehaviour.ENCRYPTED_STAGE
BINARY = Lang.BINARY

# What to do next, by the kind of finding. Never a value: those belong to the evidence.
NEXT_STEPS = {
    "url": "Search proxy, DNS and endpoint logs for requests to these addresses, and block them if they are not part of normal use.",
    "ip": "Search firewall and flow logs for traffic to these addresses, and check who operates them.",
    "ip_port": "Search firewall and flow logs for connections to these endpoints, and check who operates them.",
    "ipv6_port": "Search firewall and flow logs for connections to these endpoints, and check who operates them.",
    "domain": "Search DNS and proxy logs for these names, and check when each was registered and where it points.",
    "email": "Search mail logs for these addresses as sender or recipient.",
    "hash_md5": "Search endpoint and file-share records for files with these hashes.",
    "hash_sha1": "Search endpoint and file-share records for files with these hashes.",
    "hash_sha256": "Search endpoint and file-share records for files with these hashes.",
    "payload_hash": "Search endpoint and file-share records for files with these hashes, and look them up with your own sources.",
    "embedded_file": "Take the file out of a copy of the script and examine it in an isolated environment; its hash is listed with the payload hashes.",
    "embedded_key": "Use this key to open other stages of the same family, and search your samples and detections for it: a key that is reused ties scripts to one author.",
    "registry_key": "Check whether the keys exist on the hosts that ran the script, and what each one holds.",
    "scheduled_task": "Look for these tasks on the hosts that ran the script, and review what they start.",
    "service_name": "Look for these services on the hosts that ran the script, and review what they start.",
    "mutex": "Search endpoint telemetry for these mutex names to find other affected hosts.",
    "file_path": "Look for these files on the hosts that ran the script, and collect them for analysis.",
    "unc_path": "Check which hosts reached these shares, and whether the shares are open to the network.",
    "named_pipe": "Search endpoint telemetry for these pipe names to find other affected hosts.",
    "user_agent": "Search proxy logs for these user agent strings.",
    "crypto_wallet": "Check these wallet addresses on a public block explorer for activity.",
    "onion_address": "These addresses need an anonymising network: check for such traffic from the hosts that ran the script.",
    "cve": "Check that the affected software is patched on the hosts that ran the script.",
    "url_template": "A URL was built at run time. Read the variables in the script to see which addresses it can produce.",
}
_NEXT_STEP_ORDER = tuple(NEXT_STEPS)


def _get(item, name, default=None):
    return item.get(name, default) if isinstance(item, dict) else getattr(item, name, default)


# Evidence points at a finding; the finding holds the whole value. A blob of a few megabytes is not evidence text.
EVIDENCE_CHARS = 200


def _short(value) -> str:
    text = str(value)
    return text if len(text) <= EVIDENCE_CHARS else text[:EVIDENCE_CHARS - 1] + "\u2026"


def _unique(values) -> list[str]:
    seen: dict[str, None] = {}
    for value in values:
        if value not in (None, ""):
            seen.setdefault(_short(value), None)
    return list(seen)


def _n(count: int, singular: str, plural: str | None = None) -> str:
    return f"{count} {singular if count == 1 else (plural or singular + 's')}"


def _stage_how(artifact: dict) -> str:
    edge = artifact.get("edge")
    if not edge:
        return "submitted input"
    how = _EDGE_WORDS.get(edge, str(edge).lower())
    return f"{how}: {artifact['edge_detail']}" if artifact.get("edge_detail") else how


def _file_evidence(stage: dict, facts: dict | None) -> str:
    """Which layer holds a carried file and what its own headers say it is."""
    said = PlagBinary.describe(facts) if facts and facts.get("label") else ""
    return f"layer {stage['id']}, {stage['how']}" + (f": {said}" if said else "")


def chain(analysis: dict) -> list[dict]:
    """The stages the input went through, parent before child, as {id, parent, language, how, depth}."""
    artifacts = (analysis.get("layers") or {}).get("artifacts") or []
    if not artifacts:
        return [{"id": 1, "parent": None, "language": "script", "how": "submitted input", "depth": 0}]
    return [{"id": art["id"], "parent": art.get("parent_id"), "language": art.get("language", "unknown"),
             "how": _stage_how(art), "depth": art.get("depth", 0), "edge": art.get("edge") or ""} for art in artifacts]


def _behaviours(live: list, stages: list[dict], layers: dict) -> list[dict]:
    """What the script was seen to do, each with the evidence for it. The rules say which techniques are there; the
    flows (PlagBehaviour) say whether what was fetched reaches code that runs it. An analysis made before flows were
    recorded has none, and falls back on the rules and roles alone."""
    by_technique: dict[str, list] = {}
    for finding in live:
        for technique in _get(finding, "mitre") or ():
            by_technique.setdefault(technique, []).append(finding)

    def seen(prefixes):
        found = [f for technique, items in by_technique.items() if technique.startswith(prefixes) for f in items]
        return found, sorted(t for t in by_technique if t.startswith(prefixes))

    found: list[dict] = []
    downloads = [f for f in live if _get(f, "role") == "download source" and _get(f, "type") != "signature"]
    cradles, cradle_techniques = seen(("T1105",))
    runs = [f for f in live if _get(f, "type") == "signature" and _get(f, "value") in RUNS_CODE]
    run_techniques = sorted(t for f in runs for t in _get(f, "mitre") or ())
    flows = layers.get("flows")
    fetched = [_get(f, "value") for f in downloads] + [_get(f, "value") for f in cradles]
    if flows:
        behaviour_id, statement, _points = _DOWNLOAD_AND_RUN
        found.append({"id": behaviour_id, "statement": statement,
                      "evidence": _unique(fetched + PlagBehaviour.flow_evidence(flows)),
                      "techniques": _unique(cradle_techniques + run_techniques)})
    elif downloads or cradles:
        if flows is None and runs:                       # no flows were recorded: the old reading, rules and roles
            behaviour_id, statement, _points = _DOWNLOAD_AND_RUN
            found.append({"id": behaviour_id, "statement": statement,
                          "evidence": _unique(fetched + [_get(f, "value") for f in runs]),
                          "techniques": _unique(cradle_techniques + run_techniques)})
        else:
            behaviour_id, statement, _points = _DOWNLOAD
            found.append({"id": behaviour_id, "statement": statement, "evidence": _unique(fetched),
                          "techniques": _unique(cradle_techniques)})
            if runs:
                found.append({"id": _DYNAMIC_CODE[0], "statement": _DYNAMIC_CODE[1],
                              "evidence": _unique(_get(f, "value") for f in runs), "techniques": _unique(run_techniques)})
    uploads = [f for f in live if _get(f, "role") == "upload destination"]
    exfil, exfil_techniques = seen(("T1567",))
    if uploads or exfil:
        found.append({"id": _UPLOAD[0], "statement": _UPLOAD[1],
                      "evidence": _unique([_get(f, "value") for f in uploads] + [_get(f, "value") for f in exfil]),
                      "techniques": _unique(["T1567"] + exfil_techniques)})
    hiding = [stage for stage in stages if stage["language"] != BINARY and (
        stage.get("edge") in _HIDING_EDGES or (stage.get("edge") == "HANDOFF" and "ncoded" in stage["how"]))]
    if hiding:
        found.append({"id": _HIDDEN_STAGE[0], "statement": _HIDDEN_STAGE[1],
                      "evidence": _unique(f"layer {s['id']} ({s['language']}), {s['how']}" for s in hiding),
                      "techniques": ["T1027", "T1140"]})
    encrypted = [stage for stage in stages if stage.get("edge") == "DECRYPT"]
    if encrypted:
        found.append({"id": _ENCRYPTED_STAGE[0], "statement": _ENCRYPTED_STAGE[1],
                      "evidence": _unique(f"layer {s['id']} ({s['language']}), {s['how']}" for s in encrypted),
                      "techniques": ["T1027.013", "T1140"]})
    carried = [stage for stage in stages if stage["language"] == BINARY]
    if carried:
        facts = {art.get("id"): art.get("binary") or {} for art in layers.get("artifacts") or []}
        found.append({"id": _EMBEDDED_FILE[0], "statement": _EMBEDDED_FILE[1],
                      "evidence": _unique(_file_evidence(stage, facts.get(stage["id"])) for stage in carried),
                      "techniques": ["T1027.009"]})
    for behaviour_id, statement, prefixes, _points in _BEHAVIOURS:
        items, techniques = seen(prefixes)
        if not items:
            continue
        found.append({"id": behaviour_id, "statement": statement, "evidence": _unique(_get(f, "value") for f in items),
                      "techniques": techniques})
    return found


_POINTS = PlagBehaviour.POINTS


def _verdicts(live: list, wanted: str) -> list[str]:
    return _unique(_get(f, "value") for f in live
                   if any(result.get("verdict") == wanted for result in (_get(f, "intel") or {}).values()))


def _score(behaviours: list[dict], live: list, all_findings: list) -> dict:
    factors = [{"factor": b["statement"].rstrip("."), "points": _POINTS[b["id"]], "evidence": b["evidence"],
                "behaviour": b["id"]} for b in behaviours]
    malicious, suspicious = _verdicts(live, "malicious"), _verdicts(live, "suspicious")
    if malicious:
        factors.append({"factor": f"A provider reports {len(malicious)} value(s) as malicious",
                        "points": MALICIOUS_POINTS, "evidence": malicious, "behaviour": ""})
    elif suspicious:
        factors.append({"factor": f"A provider reports {len(suspicious)} value(s) as suspicious",
                        "points": SUSPICIOUS_POINTS, "evidence": suspicious, "behaviour": ""})
    confirmed = [_get(f, "value") for f in all_findings if _get(f, "triage_status") == "confirmed_threat"]
    if confirmed:
        factors.append({"factor": f"Analyst confirmed {len(confirmed)} finding(s) as a threat",
                        "points": CONFIRMED_POINTS, "evidence": _unique(confirmed), "behaviour": ""})
    value = min(100, sum(f["points"] for f in factors))
    band = next(name for start, name in BANDS if value >= start)
    return {"value": value, "band": band, "factors": factors, "scale": 100}


def _unresolved(live: list, layers: dict) -> list[dict]:
    """What the analysis could not read, in words."""
    notes = []
    blobs = layers.get("residual_blobs") or []
    if blobs:
        total = sum(int(b.get("length") or 0) for b in blobs)
        notes.append({"kind": "residual-blob", "text": f"Left as written: {_n(len(blobs), 'block')} of high-entropy "
                      f"content ({total:,} characters in all), which looks like encoded or encrypted data the tool could not open."})
    templates = [f for f in live if _get(f, "type") == "url_template"]
    if templates:
        notes.append({"kind": "url-template", "text": f"Not resolved: {_n(len(templates), 'address', 'addresses')} built at "
                      "run time from variables the tool could not read, so the real value is not known."})
    partial = [f for f in live if _get(f, "partial") and _get(f, "type") != "url_template"]
    if partial:
        notes.append({"kind": "partial", "text": f"Incomplete: {_n(len(partial), 'value')} could only be resolved in part."})
    for hit in layers.get("limits_hit") or []:
        notes.append({"kind": "limit", "text": f"Limit reached ({hit.get('limit')}): {hit.get('detail') or 'the run stopped there'}."})
    if layers.get("rejected"):
        notes.append({"kind": "rejected", "text": f"Left as written: {_n(len(layers['rejected']), 'transform or stage', 'transforms or stages')} "
                      "rejected by a safety gate."})
    if layers.get("needs_review"):
        notes.append({"kind": "needs-review", "text": f"Check against the original: {_n(len(layers['needs_review']), 'transform')} "
                      "applied with moderate confidence."})
    unchecked = [f for f in live if any(r.get("verdict") == "not_checked" for r in (_get(f, "intel") or {}).values())]
    if unchecked:
        notes.append({"kind": "unchecked-lookup", "text": f"Not checked by at least one provider: {_n(len(unchecked), 'value')} "
                      "(a limit, a missing key or a type it does not take)."})
    return notes


def _next_steps(live: list) -> list[dict]:
    kinds = {_get(f, "type") for f in live}
    return [{"type": kind, "text": NEXT_STEPS[kind]} for kind in _NEXT_STEP_ORDER if kind in kinds]


def _conclusion(analysis: dict) -> dict:
    counts = dict.fromkeys((status for status, _label in PlagTriage.STATUSES), 0)
    for finding in analysis.get("findings") or []:
        status = _get(finding, "triage_status") or PlagTriage.DEFAULT
        counts[status if status in counts else PlagTriage.DEFAULT] += 1
    return {"counts": counts, "note": str(analysis.get("note") or ""), "by": str(analysis.get("note_by") or ""),
            "at": analysis.get("note_at")}


def assess(analysis: dict) -> dict:
    """The assessment of one analysis (a fresh result or a stored one)."""
    findings = analysis.get("findings") or []
    live = [f for f in findings if _get(f, "triage_status") != "false_positive"]
    layers = analysis.get("layers") or {}
    stages = chain(analysis)
    behaviours = _behaviours(live, stages, layers)
    return {
        "label": LABEL,
        "chain": [{k: v for k, v in stage.items() if k != "edge"} for stage in stages],
        "chain_text": " > ".join(stage["language"] for stage in stages),
        "behaviours": behaviours,
        "score": _score(behaviours, live, findings),
        "unresolved": _unresolved(live, layers),
        "next_steps": _next_steps(live),
        "conclusion": _conclusion(analysis),
    }
