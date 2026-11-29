"""Orchestrates the full triage pipeline: deobfuscate -> resolve variables
-> extract IOCs -> enrich with threat intel -> persist. Shared by both the
CLI and the web app so behavior never drifts between the two front ends.
"""
from __future__ import annotations

import bisect
import dataclasses
import json
import re
import sqlite3
import time
from itertools import accumulate

from .. import __version__
from . import (
    PlagBehaviour,
    PlagBinary,
    PlagBinding,
    PlagConfig,
    PlagDecrypt,
    PlagDeobfus,
    PlagEncode,
    PlagEnrich,
    PlagEval,
    PlagEvidence,
    PlagGrep,
    PlagIngredients,
    PlagInterpJs,
    PlagInterpVbs,
    PlagJobs,
    PlagLayered,
    PlagPayloads,
    PlagRouter,
    PlagStore,
    PlagTrace,
)
from .PlagArtifact import DEFAULT_LIMITS, Edge, Lang
from .PlagRules import RULES_VERSION

PIPELINES = ("layered", "legacy")
# Layered since its Phase 1 exit criteria passed; "legacy" remains selectable
# (CLI --legacy-pipeline) and reproduces the pre-layering engine byte for byte.
DEFAULT_PIPELINE = "layered"


@dataclasses.dataclass
class Extracted:
    findings: list
    variables: dict
    revealed: list
    # Layered only: indicators that are pieces of a split value (see _drop_fragments).
    suppressed: list = dataclasses.field(default_factory=list)
    # Layered only: original-only indicators the fragment search ran out of budget before checking.
    unchecked_fragments: int = 0
    # Layered only: layers the run's time budget ended before (their indicators were not extracted).
    unscanned_layers: int = 0


def deobfuscate(text: str, pipeline: str | None = None, max_depth: int | None = None,
                filename: str | None = None, max_run_seconds: float | None = None):
    """(DeobfuscationResult, LayeredResult or None) for the chosen pipeline.

    "legacy" is exactly PlagDeobfus.run; "layered" builds the artifact tree,
    and its DeobfuscationResult is the tree rendered as one text. The file
    name only gives the layered root a weak language prior. `max_run_seconds`
    is the layered run's cooperative time budget (None: no limit).
    """
    pipeline = pipeline or DEFAULT_PIPELINE
    if pipeline not in PIPELINES:
        raise ValueError(f"unknown pipeline {pipeline!r}")
    if pipeline == "legacy":
        return PlagDeobfus.run(text), None
    limits = DEFAULT_LIMITS
    if max_depth is not None:
        limits = dataclasses.replace(limits, max_layer_depth=max_depth)
    if max_run_seconds is not None:
        limits = dataclasses.replace(limits, max_run_seconds=max_run_seconds)
    layered = PlagLayered.run(text, mode="layered", limits=limits, prior=PlagRouter.prior_for(filename))
    return layered.view, layered


# Stages that start a new process and so do not see the parent's variables.
_NEW_PROCESS_EDGES = PlagBinding.NEW_PROCESS_EDGES
_MARKER_RE = re.compile(r"<<layer (\d+)>>")


def _in_process_children(layered) -> dict[int, list]:
    """Each PowerShell layer's PowerShell children that run in its own scope (not a new powershell.exe)."""
    by_parent: dict[int, list] = {}
    for art in layered.artifacts[1:]:
        by_parent.setdefault(art.parent_id, []).append(art)
    return {parent.id: [c for c in by_parent.get(parent.id, ())
                        if parent.language in Lang.PS_LIKE and c.language in Lang.PS_LIKE
                        and c.edge_detail not in _NEW_PROCESS_EDGES and isinstance(parent.final, str)]
            for parent in layered.artifacts}


def _child_effects(layered) -> dict[int, set]:
    """The variables each layer may change in the script that runs it, its own nested layers included: what a
    parent has to forget after the statement that runs the layer. "*" stands for a variable it cannot name."""
    children = _in_process_children(layered)
    effects: dict[int, set] = {}
    for art in reversed(layered.artifacts):
        names: set = set()
        if art.language not in Lang.PS_LIKE or art.edge_detail in _NEW_PROCESS_EDGES:
            effects[art.id] = names                 # another interpreter or another process: not this script's variables
            continue
        if isinstance(art.final, str):
            writes = PlagBinding.writes_in(art.final)
            names |= writes.names
            # Invoke-Expression of a layer is that layer, which is read below; anything else it runs is not known.
            if writes.wild or (writes.opaque and not writes.explained):
                names.add("*")
        for child in children.get(art.id, ()):
            names |= effects.get(child.id, set())
        effects[art.id] = names
    return effects


def _scope_states(layered, effects=None) -> dict[int, dict]:
    """The variables each in-process PowerShell stage starts from: its
    parent's, as they stand at the statement that runs it (`iex` of a literal,
    a decoded script). A nested powershell -enc / -Command starts empty."""
    states: dict[int, dict] = {}
    in_process = _in_process_children(layered)
    for parent in layered.artifacts:
        children = in_process.get(parent.id, [])
        if not children:
            continue
        wanted = {c.id for c in children}
        before = dict(states.get(parent.id, {}))
        for statement, _name, _value, variables, _sep in PlagTrace.walk(parent.final, states.get(parent.id), effects):
            for m in _MARKER_RE.finditer(statement):
                child_id = int(m.group(1))
                if child_id in wanted and child_id not in states:
                    states[child_id] = dict(before)
            before = dict(variables)
    return states


# One time budget covers a whole run. Reading the layers gets this share of it; extracting indicators runs
# until the budget ends, and always reads the first layer, so a run that timed out still reports.
DEOBFUSCATION_SHARE = 0.8


def extract(deob, layered=None, deadline: float | None = None) -> Extracted:
    """Trace variables and scan for indicators: once for the legacy result,
    once per layer for a layered one. An indicator belongs to the layer whose
    scan produced it, the deepest whose own text holds it when several did;
    a stage run in its parent's scope is traced with the parent's variables.
    Past `deadline` (time.monotonic) no further layer is scanned."""
    if layered is None:
        traced = PlagTrace.trace(deob.deobfuscated)
        findings = PlagGrep.scan(deob.original, deob.deobfuscated, PlagTrace.enrichment_text(traced))
        return Extracted(findings, traced.variables, list(traced.revealed_strings))
    # The variables are traced as the layered run folded the text, with the same evaluator, so the resolved
    # table and the readable script cannot disagree about a value.
    with PlagEval.extended():
        return _extract_layered(layered, deadline)


def _add_script_variables(traced, art) -> None:
    """A JScript or VBScript layer's variables that a loop, a function or an array method set, as the bounded interpreter
    holds them at the layer's end: they are listed as resolved values and read for indicators like a traced variable."""
    if not isinstance(art.final, str):
        return
    if art.language == Lang.JAVASCRIPT:
        found = PlagInterpJs.resolved_variables(art.final)
    elif art.language == Lang.VBSCRIPT:
        found = PlagInterpVbs.resolved_variables(art.final, art.parent_id is None or art.origin_edge == Edge.EXTRACT)
    else:
        return
    for name, value in found.items():
        traced.variables.setdefault(name, value)


def _extract_layered(layered, deadline: float | None = None) -> Extracted:
    effects = _child_effects(layered)
    states = _scope_states(layered, effects)
    groups, variables, revealed = [], {}, []
    partial: set = set()
    revealed_seen: set = set()
    producers: dict[tuple[str, str], list] = {}
    lines: dict[tuple[int, str, str], int] = {}
    sources: dict[tuple[str, str], set] = {}
    unscanned = 0
    for art in layered.artifacts:
        decryption = (art.facts or {}).get("decryption")
        if decryption and art.parent_id is not None:
            key = PlagDecrypt.key_finding(decryption, layered.layer_path(art.id))
            groups.append([key])
            producers.setdefault((key.type, key.value.lower()), []).append(layered.artifact(art.parent_id))
            lines[(art.parent_id, key.type, key.value.lower())] = 0
            sources.setdefault((key.type, key.value.lower()), set()).add("original")
        if isinstance(art.content, bytes):
            group = PlagBinary.scan(art.content)        # a file the script carried: described, and its strings read
            if group:
                groups.append(group)
                for f in group:
                    producers.setdefault((f.type, f.value.lower()), []).append(art)
                    lines[(art.id, f.type, f.value.lower())] = 0
                    sources.setdefault((f.type, f.value.lower()), set()).add("resolved")
            continue
        if deadline is not None and art.id > 1 and time.monotonic() > deadline:
            unscanned += 1
            if unscanned == 1:
                layered.limits_hit.append({"limit": "time_budget", "artifact_id": art.id,
                                           "detail": "indicator extraction stopped here: the run's time budget ended"})
            continue
        inherited = states.get(art.id)
        with PlagEval.work_budget(len(art.final)):
            traced = PlagTrace.trace(art.final, inherited, effects)
            _add_script_variables(traced, art)
        if inherited:
            # The parent's values were scanned with the parent; keep what this layer made.
            traced.variables = {k: v for k, v in traced.variables.items()
                                if inherited.get(PlagBinding.normalize(k)) != v}
        found_in: dict = {}
        # The pieces a value is built from are blanked for the scan: they are not values the script uses.
        masked = PlagIngredients.mask(art.final, art.content, art.language,
                                      [v for v in traced.variables.values() if isinstance(v, str)])
        partial |= masked.partial
        group = PlagGrep.scan(art.content, masked.text, PlagTrace.enrichment_text(traced, masked.hidden),
                              sources_out=found_in, trim_escapes=True, signature_blocks=True, language=art.language)
        # What only one of several values a variable may hold would give: reported, and marked conditional.
        alternatives = PlagTrace.conditional_text(traced)
        if alternatives:
            have = {(f.type, f.value.lower()) for f in group}
            for f in PlagGrep.scan("", "", alternatives, sources_out=found_in, trim_escapes=True, language=art.language):
                if (f.type, f.value.lower()) not in have:
                    f.conditional = True
                    group.append(f)
        if masked.text is not art.final:
            for f in group:             # a path that ran into a blanked edge ends in the blanks: not part of it
                if f.type in ("file_path", "unc_path"):
                    f.value = f.value.rstrip()
        for key, labels in found_in.items():
            sources.setdefault(key, set()).update(labels)
        groups.append(group)
        for f in group:
            producers.setdefault((f.type, f.value.lower()), []).append(art)
            lines[(art.id, f.type, f.value.lower())] = f.line
        for name, value in traced.variables.items():
            key = name if name not in variables or variables[name] == value else f"{name}@layer{art.id}"
            variables.setdefault(key, value)
        fresh = [s for s in traced.revealed_strings if s not in revealed_seen]
        revealed += fresh
        revealed_seen.update(fresh)
    findings = PlagGrep.merge(groups)
    lowered: dict[int, str] = {}
    for f in findings:
        arts = producers.get((f.type, f.value.lower())) or [layered.root]
        if len(arts) == 1:
            chosen = arts[0]
        else:
            needles = {f.value.lower(), PlagGrep.refang(f.value).lower()}
            for a in arts:
                if a.id not in lowered:
                    lowered[a.id] = a.final.lower()
            holding = [a for a in arts if any(n in lowered[a.id] for n in needles)]
            chosen = (max(holding, key=lambda a: (a.depth, a.id)) if holding
                      else min(arts, key=lambda a: (a.depth, a.id)))
        f.layer = layered.layer_path(chosen.id)
        # The line is the one in the layer the finding is attributed to, not in the first layer that showed it.
        f.line = lines.get((chosen.id, f.type, f.value.lower()), f.line)
        f.how = _how(layered, chosen, f)
    unchecked: list = []
    findings, suppressed = _drop_fragments(findings, sources, unchecked, partial)
    return Extracted(findings, variables, revealed, suppressed, sum(unchecked), unscanned)


def _layer_texts(layered) -> list[tuple[str, str, str]]:
    """(layer path, language, text) of each layer the run opened, as the passes left it. A binary layer has no
    text to keep, and a legacy run has no layers."""
    if layered is None:
        return []
    texts = []
    for art in layered.artifacts:
        if isinstance(art.content, bytes):
            continue
        final = art.final if isinstance(art.final, str) else ""
        texts.append((layered.layer_path(art.id), art.language, art.final_raw or final or art.content))
    return texts


def _how(layered, art, finding) -> str:
    """The steps from the input to the layer that holds a finding, then how the value showed in that layer:
    `handoff (powershell -EncodedCommand) > decode (Base64) > resolved by folding`."""
    steps = []
    node = art
    while node.parent_id is not None:
        steps.append((node.origin_edge or "stage").lower() + (f" ({node.edge_detail})" if node.edge_detail else ""))
        node = layered.artifact(node.parent_id)
    steps.reverse()
    if isinstance(art.content, bytes):
        steps.append("a string in the file" if finding.type != "embedded_file" else "the file itself")
    elif "original" in finding.sources:
        steps.append("as written")
    elif "deobfuscated" in finding.sources:
        steps.append("resolved by folding")
    elif getattr(finding, "conditional", False):
        steps.append("one of several values of a traced variable")
    else:
        steps.append("value of a traced variable")
    return " > ".join(steps)


# Indicators of one family can be pieces of each other; an address is never a piece of a name.
_FAMILY = {"url": "name", "domain": "name", "email": "name", "ip": "address", "ip_port": "address",
           "ipv6_port": "address"}


# Characters of indicator text one run may read looking for the whole that holds a piece.
# At about 2.4 GB/s this is a few seconds; it is enough to check some 20,000 split
# indicators exactly, and past it the rest stay in the findings (see unchecked_fragments).
FRAGMENT_SCAN_BUDGET = 8_000_000_000
_NUL = "\x00"


class _Wholes:
    """The whole indicators of one family, shortest first, as one string. A piece
    that occurs in it first occurs inside the shortest whole that holds it, which is
    the whole it is reported as a piece of."""

    def __init__(self, group: list):
        keyed = sorted((len(g.value), g.value.lower(), k) for k, g in enumerate(group))
        self.group = [group[k] for _n, _v, k in keyed]
        self.values = [v for _n, v, _k in keyed]
        self.text = _NUL.join(self.values)
        self.starts = list(accumulate((len(v) + 1 for v in self.values), initial=0))

    def parent_of(self, needle: str) -> tuple:
        """(the shortest whole holding `needle`, or None; characters read to find out)."""
        if _NUL in needle:
            return next(((g, len(self.text)) for g, v in zip(self.group, self.values) if needle in v),
                        (None, len(self.text)))
        at = self.text.find(needle)
        if at < 0:
            return None, len(self.text)
        return self.group[bisect.bisect_right(self.starts, at) - 1], at + len(needle)


def _spellings(value: str) -> list:
    """`value`, and what it is once the escape characters of cmd.exe and PowerShell are taken out: a caret or a
    backtick inside a URL is how the script spells it, not part of it."""
    plain = value.replace("^", "").replace("`", "")
    return [value] if plain == value else [value, plain]


def _drop_fragments(findings: list, sources: dict, unchecked_out: list | None = None,
                    partial: frozenset = frozenset()) -> tuple[list, list]:
    """Pieces of a split indicator, taken out of the findings.

    The original text of each layer is scanned too, so `'http://ex' + 'ample.com'`
    yields `http://ex` beside the whole `http://example.com`, and a provider
    would be asked about both. A network indicator that only an original text
    produced (in every layer that produced it) and that sits inside a whole
    one of the same family a resolved or deobfuscated text produced is a
    fragment. One that also appears as a complete match in resolved or
    deobfuscated text is never one. Returns (kept, suppressed records). The
    search reads at most FRAGMENT_SCAN_BUDGET characters; an indicator it did
    not get to stays in the findings, and their number is appended to
    `unchecked_out`."""
    by_family: dict[str, list] = {}
    for f in findings:
        family = _FAMILY.get(f.type)
        if family and sources.get((f.type, f.value.lower()), set()) - {"original"}:
            by_family.setdefault(family, []).append(f)
    wholes = {family: _Wholes(group) for family, group in by_family.items()}
    kept, suppressed = [], []
    budget, unchecked = FRAGMENT_SCAN_BUDGET, 0
    for f in findings:
        family = _FAMILY.get(f.type)
        labels = sources.get((f.type, f.value.lower()))
        if family is None or not labels or labels - {"original"}:
            kept.append(f)
            continue
        if family not in wholes:
            if (f.type, f.value.lower()) in partial:
                suppressed.append({"type": f.type, "value": f.value, "fragment_of": "", "layer_path": f.layer or "1",
                                   "unresolved": True})
            else:
                kept.append(f)
            continue
        if budget <= 0:
            unchecked += 1
            kept.append(f)
            continue
        parent = None
        for spelling in _spellings(f.value.lower()):
            parent, read = wholes[family].parent_of(spelling)
            budget -= read
            if parent is not None:
                break
        if parent is None:
            if (f.type, f.value.lower()) in partial:
                # The operand of a construction that did not resolve: an unfinished value, listed, never looked up.
                suppressed.append({"type": f.type, "value": f.value, "fragment_of": "", "layer_path": f.layer or "1",
                                   "unresolved": True})
            else:
                kept.append(f)
            continue
        suppressed.append({"type": f.type, "value": f.value, "fragment_of": parent.value,
                           "layer_path": f.layer or "1"})
    suppressed.sort(key=lambda s: (s["type"], s["value"].lower()))
    if unchecked and unchecked_out is not None:
        unchecked_out.append(unchecked)
    return kept, suppressed


def deobfuscate_view(text: str, pipeline: str | None = None, filename: str | None = None) -> dict:
    """Everything an analyst would see for `text`, flattened for tools/eval.py
    and tools/coverage.py: never stored, never sent anywhere."""
    deob, layered = deobfuscate(text, pipeline, filename=filename)
    found = extract(deob, layered)
    decoded = []
    for value in found.variables.values():
        payload = PlagEncode.decode_payload(str(value))
        if payload:
            decoded.append(payload[1])
    recovered = "\n".join([
        deob.deobfuscated,
        "\n".join(str(v) for v in found.variables.values()),
        "\n".join(found.revealed),
        "\n".join(f.value for f in found.findings),
        "\n".join(decoded),
    ])
    artifacts = layered.artifacts if layered else []
    deepest = max(artifacts, key=lambda a: (a.depth, a.id)) if artifacts else None
    return {
        "recovered": recovered,
        "finding_values": {f.value for f in found.findings},
        "findings": found.findings,
        "artifact_count": len(artifacts) or 1,
        "final_language": deepest.language if deepest else "",
        "assumed": any(t.assumed for t in deob.transforms),
        "deob": deob,
        "layered": layered,
    }


def run_analysis(
    text: str,
    filename: str | None = None,
    skip_intel: bool = False,
    conn: sqlite3.Connection | None = None,
    use_cache: bool = True,
    source_kind: str = "pasted",
    batch_id: int | None = None,
    prune: bool = True,
    pipeline: str | None = None,
    max_depth: int | None = None,
    max_run_seconds: float | None = None,
    defer_intel: bool = False,
    intel_budget_seconds: float | None = None,
    intel_max: int | None = None,
    evidence: dict | None = None,
) -> dict:
    """Deobfuscate, extract, look up and store one script.

    `evidence` is what PlagEvidence says about the bytes `text` was decoded from (their hashes, size,
    encoding); without it only the text is known, and the record says the hash is the text's.

    `defer_intel` (the dashboard) stores the analysis as soon as extraction ends and queues its lookups
    as a job (PlagJobs): the caller gets the stored analysis at once and the answers arrive on it later.
    Without it (the command line) the lookups run here, within `intel_budget_seconds` and `intel_max`
    values per provider when those are given."""
    # perf_counter times the run (monotonic, immune to clock changes); time.time()
    # stamps when, as PlagStore does. Both are call-local, so safe under concurrency.
    perf_start = time.perf_counter()
    started_at = time.time()
    pipeline = pipeline or DEFAULT_PIPELINE

    deadline = time.monotonic() + max_run_seconds if max_run_seconds is not None else None
    share = max_run_seconds * DEOBFUSCATION_SHARE if max_run_seconds is not None else None
    deob, layered = deobfuscate(text, pipeline, max_depth, filename, share)

    # Statically resolve variable values so IOCs assembled at runtime
    # (concatenation, base64, -join/-split/-replace) become visible.
    found = extract(deob, layered, deadline)
    # The file's own hash and the hashes of files decoded from it (T4): looked up like any file hash.
    evidence = dict(evidence) if evidence else PlagEvidence.of_text(text)
    findings = PlagPayloads.combine(found.findings, evidence, deob, layered, found.variables)

    pass_log = list(deob.pass_log)
    if found.variables:
        pass_log.append(
            f"Variable tracing: statically resolved {len(found.variables)} variable "
            f"value(s) by folding literals through concatenation/encoding operations"
        )
    if found.revealed:
        pass_log.append(
            f"Variable tracing: reconstructed {len(found.revealed)} interpolated "
            f"string(s) once their variables were known"
        )
    if found.suppressed:
        pass_log.append(
            f"Fragments: {len(found.suppressed)} piece(s) of a split indicator left out of the findings "
            f"and never looked up: " + ", ".join(
                f"{s['value']} (of {s['fragment_of']})" if s["fragment_of"] else f"{s['value']} (unfinished: the rest "
                f"is not known statically)" for s in found.suppressed[:6])
            + (" ..." if len(found.suppressed) > 6 else "")
        )
    if found.unscanned_layers:
        pass_log.append(
            f"Time budget reached during indicator extraction: {found.unscanned_layers} layer(s) were not scanned, "
            f"so the findings are partial"
        )
    if found.unchecked_fragments:
        pass_log.append(
            f"Fragments: the search for pieces of split indicators reached its limit; "
            f"{found.unchecked_fragments} indicator(s) found only in the original text were not checked and stay "
            f"in the findings"
        )
    layers = PlagLayered.canonical(layered, findings, found.suppressed) if layered is not None else None
    if layers is not None:
        layers["flows"] = PlagBehaviour.flows(layered)          # a fetched value that reaches code that runs it

    # The IOC check is part of the analysis: every indicator is looked up unless
    # the analyst opted out for an offline run.
    geo: dict = {}
    deferred = defer_intel and not skip_intel and conn is not None
    if skip_intel:
        pass_log.append("Threat-intel and geolocation lookups skipped at your request")
        enrich_status = "skipped"
    elif deferred:
        # Stored first, looked up after: a slow provider can no longer cost the analysis.
        enrich_status = "queued"
    else:
        outcome = PlagEnrich.run(findings, conn, use_cache=use_cache, budget_seconds=intel_budget_seconds,
                                 max_per_provider=intel_max)
        pass_log += outcome.notes
        geo = outcome.geo
        enrich_status = outcome.status

    evidence.update(tool_version=__version__, rules_version=RULES_VERSION,
                    intel_mode=PlagEnrich.mode(conn, skip_intel, deferred))

    # Stops before the database write: persistence time (disk I/O, WAL
    # checkpoints) would make the engine's own cost noisy.
    duration_ms = (time.perf_counter() - perf_start) * 1000
    completed_at = time.time()

    analysis_id = None
    if conn is not None:
        analysis_id = PlagStore.save_analysis(
            conn,
            filename or "pasted-script",
            deob.original,
            deob.deobfuscated,
            pass_log,
            deob.truncated,
            findings,
            source_kind=source_kind,
            resolved_vars=found.variables,
            deobfuscated_raw=deob.deobfuscated_raw,
            batch_id=batch_id,
            status="completed",
            started_at=started_at,
            completed_at=completed_at,
            duration_ms=duration_ms,
            pipeline=pipeline,
            layers_json=json.dumps(layers) if layers else "",
            enrich_status=enrich_status,
            evidence=evidence,
        )
        # Where the addresses were when this ran: reports and exports print the stored record.
        PlagStore.save_geo(conn, analysis_id, geo)
        PlagStore.save_layer_texts(conn, analysis_id, _layer_texts(layered))
        if deferred:
            PlagJobs.enqueue(conn, analysis_id)
        if prune:
            PlagStore.prune_old_history(conn, PlagConfig.get_history_limit(conn))

    return {
        "id": analysis_id,
        "filename": filename or "pasted-script",
        "source_kind": source_kind,
        "original": deob.original,
        "deobfuscated": deob.deobfuscated,
        "deobfuscated_raw": deob.deobfuscated_raw,
        "pass_log": pass_log,
        "resolved_vars": found.variables,
        "revealed_strings": found.revealed,
        "geo": geo,
        "enrich_status": enrich_status,
        "evidence": evidence,
        "truncated": deob.truncated,
        "findings": findings,
        "started_at": started_at,
        "completed_at": completed_at,
        "duration_ms": duration_ms,
        "status": "completed",
        "pipeline": pipeline,
        "layers": layers,
        "suppressed_fragments": found.suppressed,
    }


FAILURE_REASON_CHARS = 500


def failure_reason(exc: BaseException) -> str:
    """What an analysis that raised says about itself: the kind of error and its message, kept short."""
    text = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
    return text if len(text) <= FAILURE_REASON_CHARS else text[:FAILURE_REASON_CHARS - 1] + "\u2026"


def analyse_or_record(text: str, filename: str, conn: sqlite3.Connection | None, **kwargs) -> dict:
    """`run_analysis` for one input that keeps its own failure.

    A script that makes the engine raise used to answer a batch's file with a failed row and a lone paste or
    upload with a 500 and nothing stored. Here the failure is stored the same way for both: a failed analysis
    with the reason, the text that was sent and its hashes. The result has `status` "failed" and `error`.
    Without a database there is nowhere to keep it, and the exception goes on."""
    started_at, perf_start = time.time(), time.perf_counter()
    try:
        return run_analysis(text, filename=filename, conn=conn, **kwargs)
    except Exception as exc:  # recorded, then reported to the caller
        if conn is None:
            raise
        reason = failure_reason(exc)
        evidence = kwargs.get("evidence") or getattr(text, "evidence", None) or PlagEvidence.of_text(str(text))
        analysis_id = PlagStore.save_failed_analysis(
            conn, filename, reason, source_kind=kwargs.get("source_kind", "file"), batch_id=kwargs.get("batch_id"),
            started_at=started_at, completed_at=time.time(),
            duration_ms=(time.perf_counter() - perf_start) * 1000,
            evidence={**evidence, "tool_version": __version__, "rules_version": RULES_VERSION},
            original_text=str(text))
        return {"id": analysis_id, "filename": filename, "status": "failed", "error": reason, "findings": []}


def run_batch_analysis(
    batch: list[tuple[str, str]],
    batch_label: str,
    conn: sqlite3.Connection,
    skip_intel: bool = False,
    use_cache: bool = True,
    max_run_seconds: float | None = None,
    request_budget_s: float | None = None,
    defer_intel: bool = False,
) -> dict:
    """Analyze several files as one batch, tracking batch- and file-level
    timing throughout. Returns {"batch_id", "created_ids", "failed_count",
    "skipped", "partial"}.

    `max_run_seconds` is each file's cooperative deobfuscation budget and
    `request_budget_s` the time the whole call may spend starting files: a
    file is given the smaller of its own budget and what is left of the
    request's, and a file that cannot be started in time is stored as skipped,
    with the reason, and the batch is marked partial. Nothing is lost.

    A submission that resolves to exactly one file is not actually a batch -
    it is analyzed the ordinary way and `batch_id` comes back None, so a
    single-file upload stays indistinguishable in storage from before this
    function existed, and shows up in History as a normal row rather than a
    one-file "batch".

    One file failing does not abort the rest: each is isolated in its own
    try/except so a bad file still gets a row recording its filename, status
    and the duration up to the point of failure, instead of taking the whole
    submission down with it. If something OTHER than a single file's analysis
    goes wrong - interrupting the loop itself - the batch is finalized as
    "cancelled" with whatever completed so far, and the original exception is
    still raised.
    """
    if len(batch) <= 1:
        results = [
            analyse_or_record(text, name, conn, skip_intel=skip_intel, use_cache=use_cache, source_kind="file",
                              defer_intel=defer_intel, evidence=getattr(text, "evidence", None),
                              max_run_seconds=_file_budget(max_run_seconds, request_budget_s, 0.0))
            for name, text in batch
        ]
        return {"batch_id": None, "created_ids": [r["id"] for r in results],
                "failed_count": sum(1 for r in results if r.get("status") == "failed"),
                "skipped": [], "partial": False}

    perf_start = time.perf_counter()
    batch_id = PlagStore.create_batch(conn, batch_label, time.time())

    created_ids: list[int] = []
    skipped: list[str] = []
    failed_count = 0
    cancelled = False
    try:
        for name, text in batch:
            file_perf_start = time.perf_counter()
            file_started_at = time.time()
            elapsed = file_perf_start - perf_start
            if request_budget_s is not None and elapsed >= request_budget_s:
                PlagStore.save_skipped_analysis(
                    conn, filename=name, source_kind="file", batch_id=batch_id, started_at=file_started_at,
                    evidence=getattr(text, "evidence", None),
                    reason=f"not started: the upload's {request_budget_s:g}-second time budget was spent "
                           f"after {len(created_ids) + failed_count} file(s). Upload it again, alone or in a "
                           f"smaller batch.")
                skipped.append(name)
                continue
            try:
                result = run_analysis(
                    text, filename=name, skip_intel=skip_intel, conn=conn,
                    use_cache=use_cache, source_kind="file",
                    batch_id=batch_id, prune=False, defer_intel=defer_intel,
                    evidence=getattr(text, "evidence", None),
                    max_run_seconds=_file_budget(max_run_seconds, request_budget_s, elapsed),
                )
                created_ids.append(result["id"])
            except Exception as exc:  # noqa: BLE001 - isolates one bad file
                failed_count += 1
                PlagStore.save_failed_analysis(
                    conn, filename=name, error=str(exc), source_kind="file",
                    batch_id=batch_id, started_at=file_started_at,
                    completed_at=time.time(),
                    duration_ms=(time.perf_counter() - file_perf_start) * 1000,
                    evidence=getattr(text, "evidence", None), original_text=str(text),
                )
    except BaseException:
        cancelled = True
        raise
    finally:
        PlagStore.finish_batch(
            conn, batch_id, completed_at=time.time(),
            duration_ms=(time.perf_counter() - perf_start) * 1000,
            total_files=len(batch), successful_files=len(created_ids),
            failed_files=failed_count,
            status="cancelled" if cancelled else "partial" if skipped else "completed",
        )

    PlagStore.prune_old_history(conn, PlagConfig.get_history_limit(conn))
    return {"batch_id": batch_id, "created_ids": created_ids, "failed_count": failed_count,
            "skipped": skipped, "partial": bool(skipped)}


def _file_budget(per_file: float | None, request: float | None, elapsed: float) -> float | None:
    """A file's deobfuscation budget: its own, or what is left of the request's if that is less."""
    if request is None:
        return per_file
    left = max(0.0, request - elapsed)
    return left if per_file is None else min(per_file, left)
