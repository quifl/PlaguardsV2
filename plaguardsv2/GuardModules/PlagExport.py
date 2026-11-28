"""Exports of one analysis for other tools: the canonical JSON, a STIX 2.1 bundle, a MISP event, a plain list of
indicators, and every layer as a text file in a zip.

The same analysis always gives the same bytes: nothing in an export is the time it was made. Values are exact
here (a report defangs them; a tool that reads an export wants the real thing), except in the indicator list when
a defanged list is asked for. A finding the analyst marked as a false positive is never exported as an indicator,
and neither is a partial value; a finding the scanner doubts is marked as doubtful where the format has a place
for that. An indicator found in a script is a lead, not a verdict, and the exports say so.
"""
from __future__ import annotations

import io
import json
import uuid
import zipfile
from datetime import datetime, timezone

from .. import __version__
from . import PlagAssessment, PlagGrep, PlagMethod, PlagSanitize

SCHEMA = "plaguardsv2/analysis/1"
# Identifiers are UUIDv5 of what they stand for under these namespaces: the same indicator has the same id in
# every bundle, and the same analysis the same bundle.
_NAMESPACE = uuid.UUID("5f7d1e4a-6c3b-4a9e-9d2b-3c8f6a1b7e10")
_STIX_SCO_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")

# The kinds of finding that are values worth putting in a block list or a TIP. A rule's name, a CVE (a reference),
# a partial hash and a URL that was never resolved are not.
IOC_TYPES = frozenset({
    "url", "domain", "ip", "ip_port", "ipv6_port", "email", "hash_md5", "hash_sha1", "hash_sha256", "payload_hash",
    "sample_hash", "user_agent", "registry_key", "mutex", "file_path", "unc_path", "scheduled_task", "service_name",
    "named_pipe", "crypto_wallet", "onion_address"})


def _get(item, name, default=None):
    return item.get(name, default) if isinstance(item, dict) else getattr(item, name, default)


def to_json(obj) -> str:
    """JSON that is the same for the same data: sorted keys, readable, non-ASCII kept as it is."""
    return json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False, default=str) + "\n"


def _exportable(analysis: dict, confidences=("high", "medium", "low")) -> list:
    """The findings that may leave as indicators: of a kind that is an indicator, not cleared by the analyst, not partial."""
    return [f for f in analysis.get("findings") or []
            if _get(f, "type") in IOC_TYPES and _get(f, "triage_status") != "false_positive"
            and not _get(f, "partial") and (_get(f, "confidence") or "medium") in confidences]


# ---- the canonical JSON ----------------------------------------------------------------------------

def _finding_record(finding) -> dict:
    keys = ("type", "value", "severity", "confidence", "partial", "conditional", "role", "line", "occurrences", "sources", "how",
            "layer", "mitre", "description", "context", "defanged", "triage_status", "triage_note", "triage_by",
            "triage_at", "intel")
    return {key: _get(finding, key) for key in keys}


def canonical(analysis: dict) -> dict:
    """Everything the analysis holds, exact: the evidence, the findings with their values as written, the layers,
    the transforms, the assessment and the method, and the text of the input and of the result."""
    method = PlagMethod.facts(analysis)
    keep = ("tool_version", "rules_version", "pipeline", "intel_mode", "limits_hit", "canonical_sha256", "duration_ms",
            "lookups_last_epoch", "providers_answered")
    return {
        "schema": SCHEMA,
        "tool": {"name": "PlaguardsV2", "version": __version__},
        "analysis": {key: analysis.get(key) for key in (
            "id", "filename", "source_kind", "status", "started_at", "completed_at", "duration_ms", "pipeline",
            "truncated", "enrich_status")},
        "evidence": analysis.get("evidence"),
        "method": {key: method[key] for key in keep},
        "findings": [_finding_record(f) for f in analysis.get("findings") or []],
        "layers": analysis.get("layers"),
        "pass_log": list(analysis.get("pass_log") or []),
        "resolved_vars": analysis.get("resolved_vars") or {},
        "assessment": PlagAssessment.assess(analysis),
        "original_text": analysis.get("original") or "",
        "deobfuscated_text": analysis.get("deobfuscated_raw") or analysis.get("deobfuscated") or "",
    }


# ---- the indicator list ----------------------------------------------------------------------------

def indicator_list(analysis: dict, defanged: bool = False) -> str:
    """One indicator per line, `type<TAB>value`, sorted by type and once each. Doubted (low-confidence) values are
    left out as well as the partial ones and what the analyst cleared."""
    name = PlagSanitize.visible(str(analysis.get("filename") or "pasted-script"))
    lines = {f"{_get(f, 'type')}\t{PlagGrep.defang(str(_get(f, 'value')), _get(f, 'type')) if defanged else _get(f, 'value')}"
             for f in _exportable(analysis, ("high", "medium"))}
    head = [f"# PlaguardsV2 indicators for {name} (analysis {analysis.get('id')})",
            (f"# {'Defanged' if defanged else 'Raw'} values, one per line: type, a tab, value. "
             "Left out: findings marked false positive, partial values and values the scanner doubts.")]
    return "\n".join(head + sorted(lines, key=lambda line: (line.split("\t")[0], line))) + "\n"


# ---- STIX 2.1 --------------------------------------------------------------------------------------

_CONFIDENCE = {"high": 85, "medium": 50, "low": 15}
_HIVES = {"HKCU": "HKEY_CURRENT_USER", "HKLM": "HKEY_LOCAL_MACHINE", "HKCR": "HKEY_CLASSES_ROOT", "HKU": "HKEY_USERS",
          "HKCC": "HKEY_CURRENT_CONFIG"}


def _stix_time(epoch) -> str:
    moment = datetime.fromtimestamp(float(epoch or 0), tz=timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


def _quote(value: str) -> str:
    """A value inside a STIX pattern string: backslash and quote are escaped."""
    return "'" + str(value).replace("\\", "\\\\").replace("'", "\\'") + "'"


def _registry_key(value: str) -> str:
    head, sep, rest = value.partition("\\")
    return _HIVES.get(head.rstrip(":").upper(), head) + sep + rest


def _split_path(value: str) -> tuple[str, str]:
    cut = max(value.rfind("\\"), value.rfind("/"))
    return (value[:cut], value[cut + 1:]) if cut > 0 else ("", value)


def _pattern(kind: str, value: str) -> str | None:
    """The STIX pattern for a value, or None for a kind STIX has no object for."""
    if kind == "url":
        return f"[url:value = {_quote(value)}]"
    if kind in ("domain", "onion_address"):
        return f"[domain-name:value = {_quote(value)}]"
    if kind == "ip":
        return f"[{'ipv6-addr' if ':' in value else 'ipv4-addr'}:value = {_quote(value)}]"
    if kind in ("ip_port", "ipv6_port"):
        host, _sep, port = value.rpartition(":")
        host = host.strip("[]")
        if not port.isdigit():
            return None
        return f"[{'ipv6-addr' if ':' in host else 'ipv4-addr'}:value = {_quote(host)} AND network-traffic:dst_port = {port}]"
    if kind == "email":
        return f"[email-addr:value = {_quote(value)}]"
    if kind in ("hash_md5", "hash_sha1", "hash_sha256", "payload_hash", "sample_hash"):
        algorithm = {"hash_md5": "MD5", "hash_sha1": "'SHA-1'"}.get(kind, "'SHA-256'")
        return f"[file:hashes.{algorithm} = {_quote(value)}]"
    if kind == "registry_key":
        return f"[windows-registry-key:key = {_quote(_registry_key(value))}]"
    if kind == "mutex":
        return f"[mutex:name = {_quote(value)}]"
    if kind == "file_path":
        directory, name = _split_path(value)
        if directory:
            return f"[file:parent_directory_ref.path = {_quote(directory)} AND file:name = {_quote(name)}]"
        return f"[file:name = {_quote(name)}]"
    if kind == "unc_path":
        return f"[directory:path = {_quote(value)}]"
    if kind == "user_agent":
        return f"[network-traffic:extensions.'http-request-ext'.request_header.'User-Agent' = {_quote(value)}]"
    return None


def stix(analysis: dict) -> dict:
    """A STIX 2.1 bundle: the producer, the analysed file, one indicator for each exportable finding and a note that
    says what the analysis is. Identifiers and times come from the analysis, so the same one gives the same bundle."""
    from .PlagReport import TYPE_LABEL

    evidence = analysis.get("evidence") or {}
    when = _stix_time(analysis.get("completed_at") or analysis.get("started_at"))
    name = str(analysis.get("filename") or "pasted-script")
    seed = evidence.get("sha256") or f"analysis-{analysis.get('id')}"
    identity = {"type": "identity", "spec_version": "2.1", "id": f"identity--{uuid.uuid5(_NAMESPACE, 'identity:PlaguardsV2')}",
                "created": when, "modified": when, "name": "PlaguardsV2", "identity_class": "system",
                "description": f"Static deobfuscation and indicator triage, version {__version__}."}
    sample = {"type": "file", "spec_version": "2.1", "name": name}
    hashes = {label: evidence[key] for label, key in (("SHA-256", "sha256"), ("SHA-1", "sha1"), ("MD5", "md5"))
              if evidence.get(key)}
    if hashes:
        sample["hashes"] = hashes
        sample["id"] = "file--" + str(uuid.uuid5(_STIX_SCO_NAMESPACE, json.dumps({"hashes": hashes}, sort_keys=True,
                                                                                separators=(",", ":"))))
    else:
        sample["id"] = f"file--{uuid.uuid5(_NAMESPACE, 'file:' + seed)}"
    if evidence.get("size_bytes") is not None:
        sample["size"] = evidence["size_bytes"]

    indicators: dict[str, dict] = {}
    for finding in _exportable(analysis):
        kind, value = _get(finding, "type"), str(_get(finding, "value"))
        pattern = _pattern(kind, value)
        if pattern is None or pattern in indicators:
            continue
        indicator = {
            "type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.uuid5(_NAMESPACE, 'indicator:' + pattern)}",
            "created": when, "modified": when, "created_by_ref": identity["id"],
            "name": f"{TYPE_LABEL.get(kind, kind)}: {value}"[:250],
            "description": (f"Found by static analysis of {name}"
                            + (f"; used as a {_get(finding, 'role')}" if _get(finding, "role") else "")
                            + ("; one of several values the script may use" if _get(finding, "conditional") else "")
                            + ". A value found in a script is a lead, not a verdict about the value."),
            "indicator_types": ["unknown"], "pattern": pattern, "pattern_type": "stix", "pattern_version": "2.1",
            "valid_from": when, "confidence": _CONFIDENCE.get(_get(finding, "confidence") or "medium", 50),
        }
        techniques = list(_get(finding, "mitre") or [])
        if techniques:
            indicator["external_references"] = [
                {"source_name": "mitre-attack", "external_id": t,
                 "url": "https://attack.mitre.org/techniques/" + t.replace(".", "/") + "/"} for t in techniques]
        indicators[pattern] = indicator

    assessment = PlagAssessment.assess(analysis)
    score = assessment["score"]
    content = (f"Static analysis of {name} by PlaguardsV2 {__version__}. {assessment['label']} "
               f"Score {score['value']} of {score['scale']} ({score['band']}). Stages: {assessment['chain_text']}.")
    if assessment["conclusion"]["note"]:
        content += f" Analyst conclusion: {assessment['conclusion']['note']}"
    note = {"type": "note", "spec_version": "2.1", "id": f"note--{uuid.uuid5(_NAMESPACE, 'note:' + seed)}",
            "created": when, "modified": when, "created_by_ref": identity["id"], "abstract": f"Analysis of {name}",
            "content": content, "object_refs": [sample["id"]]}
    objects = [identity, sample, *indicators.values(), note]
    return {"type": "bundle", "id": f"bundle--{uuid.uuid5(_NAMESPACE, 'bundle:' + seed)}", "objects": objects}


# ---- MISP ------------------------------------------------------------------------------------------

# kind -> (MISP attribute type, category, to_ids)
_MISP = {
    "url": ("url", "Network activity", True), "domain": ("domain", "Network activity", True),
    "onion_address": ("domain", "Network activity", True), "ip": ("ip-dst", "Network activity", True),
    "ip_port": ("ip-dst|port", "Network activity", True), "ipv6_port": ("ip-dst|port", "Network activity", True),
    "email": ("email-src", "Payload delivery", True), "hash_md5": ("md5", "Payload delivery", True),
    "hash_sha1": ("sha1", "Payload delivery", True), "hash_sha256": ("sha256", "Payload delivery", True),
    "payload_hash": ("sha256", "Payload delivery", True), "sample_hash": ("sha256", "Payload delivery", True),
    "user_agent": ("user-agent", "Network activity", True), "registry_key": ("regkey", "Persistence mechanism", True),
    "mutex": ("mutex", "Artifacts dropped", True), "file_path": ("filename", "Artifacts dropped", False),
    "unc_path": ("filename", "Artifacts dropped", False), "scheduled_task": ("windows-scheduled-task", "Persistence mechanism", True),
    "service_name": ("windows-service-name", "Persistence mechanism", True), "named_pipe": ("named pipe", "Artifacts dropped", True),
    "crypto_wallet": ("btc", "Financial fraud", True),
}


def misp(analysis: dict) -> dict:
    """A MISP event: one attribute for each exportable finding, marked for detection (to_ids) unless the scanner
    doubts it. The date and the ids come from the analysis."""
    evidence = analysis.get("evidence") or {}
    moment = datetime.fromtimestamp(float(analysis.get("completed_at") or analysis.get("started_at") or 0), tz=timezone.utc)
    name = str(analysis.get("filename") or "pasted-script")
    seed = evidence.get("sha256") or f"analysis-{analysis.get('id')}"
    attributes = []
    for finding in _exportable(analysis):
        kind, value = _get(finding, "type"), str(_get(finding, "value"))
        if kind not in _MISP:
            continue
        attribute_type, category, to_ids = _MISP[kind]
        if kind in ("ip_port", "ipv6_port"):
            host, _sep, port = value.rpartition(":")
            value = f"{host.strip('[]')}|{port}"
        comment = "analysed sample" if kind == "sample_hash" else "; ".join(part for part in (
            _get(finding, "role"), f"confidence {_get(finding, 'confidence') or 'medium'}",
            "conditional: one of several values the script may use" if _get(finding, "conditional") else "",
            f"layer {_get(finding, 'layer')}" if _get(finding, "layer") else "") if part)
        attributes.append({
            "uuid": str(uuid.uuid5(_NAMESPACE, f"misp:{seed}:{attribute_type}:{value}")), "type": attribute_type,
            "category": category, "value": value, "comment": comment,
            "to_ids": bool(to_ids and (_get(finding, "confidence") or "medium") != "low")})
    score = PlagAssessment.assess(analysis)["score"]
    return {"Event": {
        "uuid": str(uuid.uuid5(_NAMESPACE, f"misp-event:{seed}")),
        "info": f"PlaguardsV2: {name} (static analysis, score {score['value']} of {score['scale']}; an aid, not a verdict)",
        "date": moment.strftime("%Y-%m-%d"), "threat_level_id": "4", "analysis": "2", "distribution": "0",
        "Attribute": attributes}}


# ---- the layers ------------------------------------------------------------------------------------

_ZIP_TIME = (2000, 1, 1, 0, 0, 0)


def _layer_file(path: str) -> str:
    return f"layer-{path.replace('/', '-')}.txt"


def layers_zip(analysis: dict, layer_texts: dict[str, dict]) -> bytes:
    """Every layer as a text file (`layer-1.txt`, `layer-1-2.txt`) and an `index.txt` that says what each one is. An
    analysis from before layers were kept has the one text it has."""
    texts = layer_texts or {"1": {"language": "unknown", "truncated": False,
                                  "text": analysis.get("deobfuscated_raw") or analysis.get("deobfuscated") or ""}}
    stages = {a.get("layer_path"): a for a in ((analysis.get("layers") or {}).get("artifacts") or [])}
    index = [(f"PlaguardsV2 {__version__}: the layers of analysis {analysis.get('id')}, "
              f"{analysis.get('filename') or 'pasted-script'}"),
             "Each file is the text of one layer as the passes left it, exactly. Layer 1 is the submitted input.", ""]
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for path, layer in texts.items():
            info = zipfile.ZipInfo(_layer_file(path), _ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, layer["text"].encode("utf-8", "replace"))
            stage = stages.get(path) or {}
            how = (f"{stage['edge'].lower()}: {stage['edge_detail']}" if stage.get("edge") and stage.get("edge_detail")
                   else (stage.get("edge") or "submitted input").lower())
            index.append(f"{_layer_file(path)}  layer {path}, {layer['language']}, {how}, {len(layer['text']):,} characters"
                         + (", cut at the storage limit" if layer.get("truncated") else ""))
        info = zipfile.ZipInfo("index.txt", _ZIP_TIME)
        info.compress_type = zipfile.ZIP_DEFLATED
        archive.writestr(info, ("\n".join(index) + "\n").encode("utf-8"))
    return out.getvalue()

