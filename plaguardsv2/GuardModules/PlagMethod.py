"""What produced a report: the tool and rule-pack versions, the pipeline, the lookups, the limits the run hit and
the hash of the canonical JSON.

The report prints this as "Method and limits", the JSON export carries it and the command line can print it, so a
reader of any of them can tell how far to trust what they hold. A value an older analysis never recorded reads
"not recorded"; nothing is guessed.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone

from . import PlagConfig, PlagSanitize, PlagVerdict

NOT_RECORDED = "not recorded"

_LABELS = {p["id"]: p["label"] for p in PlagConfig.PROVIDERS}

LEGACY_NOTE = (
    "This analysis was made with the legacy pipeline. It is frozen so that earlier results stay reproducible, and "
    "it has known defects that the layered pipeline fixes: a compound assignment such as += is ignored, a "
    "variable can be substituted where it is only being assigned or declared, and an expression it cannot read "
    "in full can give the value of its first part. Read the values it folded against the original input, or "
    "analyse the input again with the layered pipeline."
)

_LOOKUP_STATE = {
    "queued": "The lookups had not started when this report was made. Verdicts are those answered so far.",
    "running": "The lookups were still running when this report was made. Verdicts are those answered so far.",
    "partial": "The lookup budget ended before every value was checked. Values left out read \"Not checked\".",
    "failed": "The lookups failed. Values read \"Not checked\" or \"Lookup failed\".",
}


def canonical_sha256(layers: dict | None) -> str:
    """SHA-256 of the layered result as canonical JSON (sorted keys, no spaces), or "" when there is none.

    The same bytes the canonical export carries, so a report and its export can be matched."""
    if not layers:
        return ""
    canonical = json.dumps(layers, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def moment_text(epoch: float, utc_offset: float = 0.0) -> str:
    """A time as the reports print it: "2026-11-06 21:20 (UTC+0)"."""
    moment = datetime.fromtimestamp(epoch, tz=timezone.utc) + timedelta(hours=utc_offset)
    return f"{moment.strftime('%Y-%m-%d %H:%M')} ({PlagConfig.format_utc_offset(utc_offset)})"


def limit_notes(layers: dict | None) -> list[str]:
    """The limits a layered run reached, one line each; empty when it reached none."""
    notes = []
    for hit in (layers or {}).get("limits_hit") or []:
        where = f" (layer {hit['artifact_id']})" if hit.get("artifact_id") else ""
        notes.append(PlagSanitize.visible(f"{hit.get('limit', 'limit')}{where}: {hit.get('detail', '')}"))
    return notes


def _duration_text(milliseconds) -> str:
    if not isinstance(milliseconds, (int, float)):
        return NOT_RECORDED
    return f"{milliseconds:.0f} ms" if milliseconds < 1000 else f"{milliseconds / 1000:.1f} s"


def _intel_of(finding) -> dict:
    intel = finding.get("intel") if isinstance(finding, dict) else getattr(finding, "intel", None)
    return intel or {}


def _lookup_facts(findings) -> tuple[list[str], float | None]:
    """The providers that gave any finding an answer, and when the latest answer came."""
    answered: set[str] = set()
    latest: float | None = None
    for finding in findings:
        for source, result in _intel_of(finding).items():
            if source == "scope" or result.get("verdict") not in PlagVerdict.ANSWERS:
                continue
            answered.add(_LABELS.get(source, source))
            if result.get("checked_at") and (latest is None or result["checked_at"] > latest):
                latest = result["checked_at"]
    return sorted(answered), latest


def facts(analysis: dict, utc_offset: float = 0.0) -> dict:
    """The method of one analysis, as the report prints it."""
    evidence = analysis.get("evidence") or {}
    layers = analysis.get("layers") or None
    pipeline = analysis.get("pipeline") or "legacy"
    providers, latest = _lookup_facts(analysis.get("findings") or ())
    return {
        "tool_version": evidence.get("tool_version") or NOT_RECORDED,
        "rules_version": evidence.get("rules_version") or NOT_RECORDED,
        "pipeline": pipeline,
        "legacy_note": LEGACY_NOTE if pipeline == "legacy" else "",
        "intel_mode": evidence.get("intel_mode") or NOT_RECORDED,
        "lookup_state_note": _LOOKUP_STATE.get(analysis.get("enrich_status") or "", ""),
        "limits_hit": limit_notes(layers),
        "canonical_sha256": canonical_sha256(layers),
        "duration_ms": analysis.get("duration_ms"),
        "duration_text": _duration_text(analysis.get("duration_ms")),
        "lookups_last_epoch": latest,
        "lookups_last_at": moment_text(latest, utc_offset) if latest else "",
        "providers_answered": providers,
    }
