"""Command-line interface for fast, scriptable IR triage."""
from __future__ import annotations

import dataclasses
import json
import os
import sys

import click

from .GuardModules import (
    PlagAi,
    PlagAiClient,
    PlagAiProfiles,
    PlagAssessment,
    PlagConfig,
    PlagEngine,
    PlagEvidence,
    PlagExport,
    PlagReport,
    PlagSanitize,
    PlagStore,
    PlagVerdict,
)

SEVERITY_COLOR = {"high": "red", "medium": "yellow", "low": "green", "info": "white"}
VERDICT_COLOR = {
    "malicious": "red", "suspicious": "yellow", "clean": "green",
    "unknown": "white", "not_checked": "bright_black", "error": "bright_black",
}


@click.group()
def cli():
    """PlaguardsV2: static deobfuscation and IOC triage for PowerShell, VBScript, JScript and batch scripts."""


@cli.command()
@click.argument("path", type=click.Path(exists=True, dir_okay=False, allow_dash=True), required=False)
@click.option("--no-intel", is_flag=True, help="Skip all threat-intel provider lookups.")
@click.option("--no-cache", is_flag=True, help="Bypass the local threat-intel cache.")
@click.option("--no-store", is_flag=True, help="Don't persist this analysis to the local database.")
@click.option("--triage", is_flag=True, help="Interactively mark each finding as threat/false-positive.")
@click.option("--pdf", "pdf_path", type=click.Path(dir_okay=False), default=None, help="Write a PDF report to this path.")
@click.option("--json", "json_path", type=click.Path(dir_okay=False), default=None, help="Write JSON results to this path.")
@click.option("--redact-iocs", is_flag=True,
              help="Replace every indicator value in the PDF with a token (a redacted copy). The key that maps the "
                   "tokens back is written next to the PDF.")
@click.option("--export-dir", "export_dir", type=click.Path(file_okay=False), default=None,
              help="Write the exports of the analysis into this folder: the canonical JSON, STIX 2.1, a MISP event, "
                   "the indicator lists (raw and defanged) and the layers as text.")
@click.option("--exact-text", is_flag=True,
              help="Print the exact text of the input in the PDF's appendices, indicators as written and live.")
@click.option("--db-path", type=click.Path(dir_okay=False), default=None, help="SQLite DB path (default: data/plaguardsv2.db).")
@click.option("--pipeline", type=click.Choice(PlagEngine.PIPELINES), default=None,
              help=f"Deobfuscation pipeline (default: {PlagEngine.DEFAULT_PIPELINE}).")
@click.option("--legacy-pipeline", is_flag=True, help="Same as --pipeline legacy: the single-text engine.")
@click.option("--max-depth", type=click.IntRange(0, 64), default=None,
              help="Deepest layer the layered pipeline opens (default: 12).")
@click.option("--time-budget", "time_budget", type=click.FloatRange(min=0, min_open=True), default=None,
              help="Stop reading layers after this many seconds and report what was found (default: no limit).")
@click.option("--intel-budget", "intel_budget", type=click.FloatRange(min=0, min_open=True), default=None,
              help="Stop the threat-intel lookups after this many seconds; the rest are marked not checked "
                   "(default: no limit).")
@click.option("--intel-max", "intel_max", type=click.IntRange(min=1), default=None,
              help="Send each provider at most this many values (default: no limit).")
@click.option("--emulation", is_flag=True, help="Opt-in emulation of extracted functions (not available yet).")
@click.option("--explain", is_flag=True, help="Print the layer tree and the provenance JSON.")
def analyze(path, no_intel, no_cache, no_store, triage, pdf_path, json_path, redact_iocs, export_dir, exact_text, db_path,
            pipeline, legacy_pipeline, max_depth, time_budget, intel_budget, intel_max, emulation, explain):
    """Analyze PATH, or stdin when PATH is omitted or '-'. Provider keys come
    from the dashboard's Settings page, or from .env."""
    if emulation:
        raise click.UsageError("--emulation is not available in this version; nothing was run.")
    if legacy_pipeline:
        if pipeline not in (None, "legacy"):
            raise click.UsageError("--legacy-pipeline contradicts --pipeline " + pipeline)
        pipeline = "legacy"
    pipeline = pipeline or PlagEngine.DEFAULT_PIPELINE
    if (max_depth is not None or explain or time_budget is not None) and pipeline != "layered":
        raise click.UsageError("--max-depth, --time-budget and --explain need the layered pipeline")

    # The bytes are hashed as they arrive (PlagEvidence), then decoded honouring their byte-order mark.
    if path and path != "-":
        with open(path, "rb") as fh:
            text = PlagEvidence.receive(fh.read())
        # The name only: a full path would put the analyst's folder layout on the report cover.
        filename = os.path.basename(path)
    else:
        # Bytes, decoded like a file: `analyze - < script.ps1` may well be UTF-16.
        stream = getattr(sys.stdin, "buffer", None)
        if stream is not None:
            text = PlagEvidence.receive(stream.read())
        else:
            plain = sys.stdin.read()
            text = PlagEvidence.Received(plain, PlagEvidence.of_text(plain))
        filename = "stdin"

    conn = None
    if not no_store:
        conn = PlagStore.get_conn(db_path)

    result = PlagEngine.run_analysis(
        text,
        filename=filename,
        skip_intel=no_intel,
        conn=conn,
        use_cache=not no_cache,
        pipeline=pipeline,
        max_depth=max_depth,
        max_run_seconds=time_budget,
        intel_budget_seconds=intel_budget,
        intel_max=intel_max,
        evidence=text.evidence,
    )

    _print_summary(result)
    if explain and result.get("layers"):
        _print_explain(result["layers"])

    # The stored copy carries triage verdicts; the in-memory result never does.
    stored = PlagStore.get_analysis(conn, result["id"]) if conn is not None and result.get("id") else None
    if triage:
        _interactive_triage(conn, result)
        if conn is not None and result.get("id"):
            stored = PlagStore.get_analysis(conn, result["id"])

    if json_path:
        payload = _json_safe(result)
        # The assessment follows the analyst's triage, so it is read from the stored copy when there is one.
        payload["assessment"] = PlagAssessment.assess(stored or result)
        if stored:
            # Matched by indicator, since the database returns findings sorted by severity.
            verdicts = {(f["type"], f["value"]): f.get("triage_status") for f in stored["findings"]}
            for finding in payload["findings"]:
                finding["triage_status"] = verdicts.get((finding["type"], finding["value"]), "unreviewed")
        with open(json_path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, default=str)
        click.echo(f"\nJSON written to {json_path}")

    if export_dir:
        _write_exports(export_dir, stored or result, conn)

    if pdf_path:
        analyst_name = PlagConfig.get_analyst_name(conn)
        pdf_bytes = PlagReport.render_pdf(
            stored or result, analyst_name=analyst_name, utc_offset=PlagConfig.get_utc_offset(conn),
            redact_iocs=redact_iocs, conn=conn, exact_text=exact_text,
        )
        with open(pdf_path, "wb") as fh:
            fh.write(pdf_bytes)
        click.echo(f"PDF report written to {pdf_path}")
        if redact_iocs:
            # The tokens mean nothing without it, and it must not travel with the report.
            key_path = os.path.splitext(pdf_path)[0] + ".redaction-key.json"
            with open(key_path, "w", encoding="utf-8") as fh:
                json.dump({"tokens": PlagReport.redaction_key(stored or result)}, fh, indent=2, ensure_ascii=False)
            click.echo(f"Redaction key written to {key_path}. Keep it apart from the report.")

    if conn is not None:
        conn.close()


@cli.command(name="list")
@click.option("--db-path", type=click.Path(dir_okay=False), default=None, help="SQLite DB path (default: data/plaguardsv2.db).")
@click.option("--limit", default=25, show_default=True)
def list_analyses(db_path, limit):
    """List past analyses stored in the local database."""
    conn = PlagStore.get_conn(db_path)
    rows = PlagStore.list_analyses(conn, limit=limit)
    conn.close()
    if not rows:
        click.echo("No analyses stored yet.")
        return
    for r in rows:
        click.echo(f"#{r['id']:<4} {r['filename']:<30} findings={r['finding_count']:<3} high={r['high_count'] or 0}")


def _print_summary(result: dict) -> None:
    click.echo(click.style(f"\n== {result['filename']} ==", bold=True))
    if result["pass_log"]:
        click.echo(click.style(f"Deobfuscation applied {len(result['pass_log'])} transform(s):", bold=True))
        for entry in result["pass_log"]:
            click.echo(f"  - {PlagSanitize.visible(str(entry))}")
    elif result["findings"]:
        click.echo(
            "No further static rewrites could be safely applied. The findings below list "
            "obfuscation techniques that were detected but not fully resolved."
        )
    else:
        click.echo("No deobfuscation transforms were needed; the input already appears to be plaintext.")

    click.echo(click.style("\n--- Deobfuscated script ---", bold=True))
    # Sample text acts on a terminal (escape sequences) or hides in one (bidirectional controls): shown as text.
    click.echo(PlagSanitize.visible(result["deobfuscated"]))

    resolved = result.get("resolved_vars") or {}
    if resolved:
        click.echo(click.style(f"\n--- {len(resolved)} statically resolved variable(s) ---", bold=True))
        for name, value in resolved.items():
            click.echo(f"  ${PlagSanitize.visible(str(name))} = {PlagSanitize.visible(str(value))}")

    findings = result["findings"]
    click.echo(click.style(f"\n--- {len(findings)} finding(s) ---", bold=True))
    for f in findings:
        sev_color = SEVERITY_COLOR.get(f.severity, "white")
        mitre = ",".join(f.mitre) if f.mitre else "-"
        intel_bits = []
        for source, r in f.intel.items():
            if r.get("verdict") == "not_checked":
                continue
            color = VERDICT_COLOR.get(r.get("verdict"), "white")
            intel_bits.append(f"{source}={click.style(r.get('verdict'), fg=color)}")
        intel_str = f"verdict={PlagVerdict.summarise(f.intel)['verdict']}" + (
            " " + " ".join(intel_bits) if intel_bits else "")
        # What the script uses the value for, and a warning where the scanner doubts it is an indicator at all.
        notes = (f' role="{f.role}"' if getattr(f, "role", "") else "") + (
            " confidence=low" if getattr(f, "confidence", "") == "low" else "")
        click.echo(
            f"[{click.style(f.severity.upper(), fg=sev_color)}] "
            f"{f.type:<11} {PlagSanitize.visible(f.value)[:60]:<60} mitre={mitre}{notes} {intel_str}"
        )
    _print_assessment(PlagAssessment.assess(result))


def _write_exports(directory: str, analysis: dict, conn) -> None:
    """The exports the dashboard offers, written to a folder. The layers come from the database when the analysis is
    stored there; without one the archive holds the single text the analysis has."""
    os.makedirs(directory, exist_ok=True)
    texts = PlagStore.get_layer_texts(conn, analysis["id"]) if conn is not None and analysis.get("id") else {}
    files = {
        "analysis.json": PlagExport.to_json(PlagExport.canonical(analysis)),
        "stix.json": PlagExport.to_json(PlagExport.stix(analysis)),
        "misp.json": PlagExport.to_json(PlagExport.misp(analysis)),
        "indicators.txt": PlagExport.indicator_list(analysis),
        "indicators-defanged.txt": PlagExport.indicator_list(analysis, defanged=True),
    }
    for name, body in files.items():
        with open(os.path.join(directory, name), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(body)
    with open(os.path.join(directory, "layers.zip"), "wb") as fh:
        fh.write(PlagExport.layers_zip(analysis, texts))
    click.echo(f"Exports written to {directory}: {', '.join([*files, 'layers.zip'])}")


def _print_assessment(assessment: dict) -> None:
    score = assessment["score"]
    click.echo(click.style("\n--- Assessment (an aid, not a verdict) ---", bold=True))
    click.echo(f"Score {score['value']} of {score['scale']} ({score['band']}). Stages: {assessment['chain_text']}")
    for factor in score["factors"]:
        click.echo(f"  +{factor['points']:<3} {PlagSanitize.visible(factor['factor'])}")
    for note in assessment["unresolved"]:
        click.echo(f"  not resolved: {PlagSanitize.visible(note['text'])}")


def _print_explain(layers: dict) -> None:
    """The layer tree, then the full provenance JSON."""
    click.echo(click.style("\n--- Layer tree ---", bold=True))
    children: dict = {}
    for art in layers["artifacts"]:
        children.setdefault(art["parent_id"], []).append(art)

    def walk(parent_id, indent):
        for art in children.get(parent_id, []):
            how = f" via {art['edge']}: {art['edge_detail']}" if art["edge"] else ""
            flags = f" [{', '.join(art['flags'])}]" if art["flags"] else ""
            click.echo(f"{'  ' * indent}layer {art['id']} {art['language']} "
                       f"({art['size']} bytes, {art['rounds']} round(s)){how}{flags}")
            walk(art["id"], indent + 1)

    walk(None, 0)
    for key in ("limits_hit", "needs_review", "rejected", "notes"):
        if layers.get(key):
            click.echo(f"{key}: {len(layers[key])}")
    click.echo(click.style("\n--- Provenance (canonical JSON) ---", bold=True))
    click.echo(json.dumps(layers, indent=2, default=str))


def _interactive_triage(conn, result: dict) -> None:
    if conn is None:
        click.echo("\n--triage requires storage; re-run without --no-store.", err=True)
        return
    analysis_id = result["id"]
    stored = PlagStore.get_analysis(conn, analysis_id)
    click.echo(click.style("\n--- Interactive triage ---", bold=True))
    for f in stored["findings"]:
        click.echo(f"\n{f['type']} : {PlagSanitize.visible(f['value'])}")
        click.echo(f"  context: {PlagSanitize.visible(f['context'] or '')}")
        choice = click.prompt(
            "  Mark as [t]hreat / [f]alse-positive / [u]ndetermined / [s]kip",
            type=click.Choice(["t", "f", "u", "s"], case_sensitive=False),
            default="s",
        )
        status_map = {"t": "confirmed_threat", "f": "false_positive", "u": "unknown"}
        if choice.lower() in status_map:
            PlagStore.update_triage(conn, f["id"], status_map[choice.lower()], by=PlagConfig.get_analyst_name(conn))


def _json_safe(result: dict) -> dict:
    out = dict(result)
    out["findings"] = [
        dataclasses.asdict(f) if dataclasses.is_dataclass(f) else f
        for f in result["findings"]
    ]
    for finding in out["findings"]:
        # The headline the dashboard and the report print for the same answers.
        finding["intel_headline"] = PlagVerdict.summarise(finding.get("intel"))["verdict"]
    return out


# ---- the AI assistant ---------------------------------------------------------------------------------------

_DB_OPTION = click.option("--db-path", type=click.Path(dir_okay=False), default=None,
                          help="SQLite DB path (default: data/plaguardsv2.db).")
AI_LABEL = "AI answer (not verified: it is not part of the findings, the score or the exports)"


@cli.group()
def ai():
    """The optional AI assistant: a model that explains an analysis in words. Off until a profile is added."""


@ai.command(name="presets")
def ai_presets():
    """The providers and local servers a profile can start from."""
    for key, label in PlagAiProfiles.CATEGORIES:
        click.echo(click.style(label, bold=True))
        for preset in (p for p in PlagAiProfiles.PRESETS if p.category == key):
            click.echo(f"  {preset.id:<18} {preset.label}" + (f"  [{preset.base_url}]" if preset.base_url else ""))


@ai.command(name="profiles")
@_DB_OPTION
def ai_profiles(db_path):
    """The profiles set up here (their keys are never shown)."""
    conn = PlagStore.get_conn(db_path)
    try:
        profiles, default = PlagAiProfiles.load(conn), PlagAiProfiles.default_id(conn)
        if not profiles:
            click.echo("No profile yet. Start one with: ai add PRESET (see: ai presets).")
        for profile in profiles:
            where = "this computer or network" if PlagAiProfiles.is_local(profile.base_url) else "the internet"
            key = PlagAiProfiles.key_source(conn, profile)
            click.echo(f"{profile.id:<18} {profile.label}  model={profile.model or '-'}  {PlagAiProfiles.destination(profile)} ({where})  "
                       f"sees={profile.share}  key={key or 'none'}" + ("  [used first]" if profile.id == default else ""))
    finally:
        conn.close()


@ai.command(name="add")
@click.argument("preset")
@click.option("--id", "profile_id", default=None, help="The profile's id (default: the preset's).")
@click.option("--label", default=None)
@click.option("--url", "base_url", default=None, help="Replace the preset's address.")
@click.option("--model", default=None)
@click.option("--share", type=click.Choice(list(PlagAiProfiles.SHARES)), default=None, help="How much of an analysis the model may see.")
@click.option("--key-env", default=None, help="Read the key from this environment variable.")
@click.option("--key-stdin", is_flag=True, help="Read the key from the first line of standard input and save it.")
@_DB_OPTION
def ai_add(preset, profile_id, label, base_url, model, share, key_env, key_stdin, db_path):
    """Add a profile from a preset (see: ai presets)."""
    if preset not in PlagAiProfiles.PRESET_BY_ID:
        raise click.ClickException(f"No such preset: {preset}. See: ai presets")
    conn = PlagStore.get_conn(db_path)
    try:
        profile = PlagAiProfiles.from_preset(preset, {p.id for p in PlagAiProfiles.load(conn)})
        changes = {"id": profile_id, "label": label, "base_url": base_url, "model": model, "share": share, "key_env": key_env}
        profile = PlagAiProfiles.from_dict({**profile.public(), **{k: v for k, v in changes.items() if v}})
        if share is None and base_url:
            profile.share = PlagAiProfiles.default_share(profile.base_url)
        found = PlagAiProfiles.upsert(conn, profile)
        if found:
            raise click.ClickException(" ".join(found))
        if key_stdin:
            PlagAiProfiles.set_api_key(conn, profile.id, click.get_text_stream("stdin").readline().strip())
        click.echo(f"Added {profile.id}: {PlagAiProfiles.destination(profile)}, model {profile.model or '(none yet)'}.")
    finally:
        conn.close()


@ai.command(name="remove")
@click.argument("profile_id")
@_DB_OPTION
def ai_remove(profile_id, db_path):
    """Remove a profile and its saved key."""
    conn = PlagStore.get_conn(db_path)
    try:
        click.echo("Removed." if PlagAiProfiles.remove(conn, profile_id) else "No such profile.")
    finally:
        conn.close()


@ai.command(name="test")
@click.argument("profile_id", required=False)
@_DB_OPTION
def ai_test(profile_id, db_path):
    """Ask a profile's model one fixed question, to see that the address, the key and the model work. No analysis is sent."""
    conn = PlagStore.get_conn(db_path)
    try:
        profile = PlagAiProfiles.get(conn, profile_id or PlagAiProfiles.default_id(conn) or "")
        if profile is None:
            raise click.ClickException("No such profile.")
        try:
            reply = PlagAiClient.ping(profile, PlagAiProfiles.api_key(conn, profile))
        except PlagAiClient.AiError as exc:
            raise click.ClickException(exc.message) from None
        click.echo(f"{reply.model or profile.model} answered in {reply.seconds:g} s: {PlagSanitize.visible(' '.join(reply.text.split()))[:120]}")
    finally:
        conn.close()


@ai.command(name="ask")
@click.argument("analysis_id", type=int)
@click.option("--profile", "profile_id", default=None, help="The profile to ask (default: the one used first).")
@click.option("--mode", type=click.Choice(["explain", "review", "ask"]), default="explain", show_default=True)
@click.option("--question", default="", help="With --mode ask: the question.")
@click.option("--yes", is_flag=True, help="Confirm sending to a model on the internet without asking.")
@_DB_OPTION
def ai_ask(analysis_id, profile_id, mode, question, yes, db_path):
    """Ask a model about a stored analysis. The answer is kept with it as a note."""
    conn = PlagStore.get_conn(db_path)
    try:
        mode = "ask" if question and mode == "explain" else mode
        try:
            _profile, _key, prompt = PlagAi.prepare(conn, analysis_id, profile_id, mode, question, confirmed=True)
            if not prompt.local and not yes and not click.confirm(
                    f"Send {prompt.sent_chars:,} characters of analysis #{analysis_id} to {prompt.destination}? ({PlagAiProfiles.SHARES[prompt.share]})"):
                raise click.Abort()
            reply = PlagAi.ask(conn, analysis_id, profile_id, mode, question, confirmed=True)
        except PlagAi.RequestError as exc:
            raise click.ClickException(exc.message) from None
        except PlagAiClient.AiError as exc:
            raise click.ClickException(exc.message) from None
        click.echo(click.style(AI_LABEL, fg="yellow"))
        click.echo(PlagSanitize.visible(reply.text))
    finally:
        conn.close()


if __name__ == "__main__":
    cli()
