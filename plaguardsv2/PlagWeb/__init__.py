"""PlagWeb - the Flask dashboard. Thin web layer over the shared
GuardModules pipeline."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime
from pathlib import Path

from flask import (
    Flask,
    Response,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)

from ..GuardModules import (
    PlagAssessment,
    PlagBatch,
    PlagConfig,
    PlagDiff,
    PlagEngine,
    PlagEvidence,
    PlagExport,
    PlagFilter,
    PlagGeo,
    PlagGrep,
    PlagIntel,
    PlagJobs,
    PlagLinks,
    PlagMagic,
    PlagReport,
    PlagSanitize,
    PlagScope,
    PlagStore,
    PlagTable,
    PlagTriage,
)
from . import ai, cyberchef, security

VALID_STATUSES = PlagTriage.VALID
# What the dashboard says when the engine raised on a paste or an upload: the failed analysis is kept.
_FAILED_MESSAGE = "The analysis failed. It is saved in History with the reason and the text that was sent."
MAX_NOTE_CHARS = 2000
# The analyst's conclusion about a whole analysis can run longer than a note on one finding.
MAX_CONCLUSION_CHARS = 10_000


def _ids(values) -> list[int]:
    """Analysis ids from a form list or a comma-separated string, junk dropped."""
    if isinstance(values, str):
        values = values.split(",")
    return [int(v) for v in values if str(v).strip().isdigit()]


def _redact_argument() -> dict:
    """The query arguments a report page hands on to its PDF: whether to redact the values, and whether the
    appendices print the exact text. Nothing else from the query string reaches url_for: an argument named
    like a route parameter (analysis_id) or like one of its own (_method) raised a 500, and the rest was never
    meant to be chosen by whoever built the link."""
    return {name: "1" for name in ("redact", "exact") if request.args.get(name) == "1"}


def _failure_of(analysis: dict) -> str:
    """The reason a failed analysis stored, or ""."""
    if analysis.get("status") != "failed":
        return ""
    prefix = "Analysis failed: "
    return next((str(line)[len(prefix):] for line in analysis.get("pass_log") or [] if str(line).startswith(prefix)), "")


def _type_options(findings: list[dict], label) -> list[dict]:
    """The kinds of finding an analysis holds, with how many of each, for the verdict-by-type selector."""
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding["type"]] = counts.get(finding["type"], 0) + 1
    return sorted(({"type": kind, "label": label(kind), "count": n} for kind, n in counts.items()),
                  key=lambda option: option["label"])


def _plural(count: int, noun: str, plural: str | None = None) -> str:
    return f"{count} {noun if count == 1 else (plural or noun + 's')}"
# The analysis page lists at most this many encoded runs.
MAX_ENCODED_RUNS = 25


# What the page itself prints of a long text; the rest is one request away (R10).
PANE_CHARS = 60_000
# A run longer than this is not put into a link to CyberChef: the link would be the size of the run.
CHEF_RUN_CHARS = 100_000


def _pane(text: str) -> dict:
    """What the page prints of a long text: the first part, cut at the end of a line, and how much there is."""
    if len(text) <= PANE_CHARS:
        return {"text": text, "total": len(text), "shown": len(text), "cut": False}
    end = text.rfind("\n", 0, PANE_CHARS)
    shown = text[:end if end > PANE_CHARS // 2 else PANE_CHARS]
    return {"text": shown, "total": len(text), "shown": len(shown), "cut": True}


def _layer_tabs(analysis: dict, stored: dict) -> list[dict]:
    """A tab for each layer whose text was kept, when the input had more than one."""
    artifacts = (analysis.get("layers") or {}).get("artifacts") or []
    if len(artifacts) < 2:
        return []
    return [{"path": art["layer_path"], "slug": art["layer_path"].replace("/", "-"), "language": art["language"],
             "pane": "layer-" + art["layer_path"].replace("/", "-")}
            for art in artifacts if art.get("layer_path") in stored]


def _encoded_runs(text: str) -> list[dict]:
    """Encoded runs left in the deobfuscated script, each with the recipe that
    opens it, for the analysis page's CyberChef panel."""
    rows = []
    for run, result in PlagMagic.survey(text)[:MAX_ENCODED_RUNS]:
        rows.append({
            "run": run if len(run) <= CHEF_RUN_CHARS else "",
            "chef": len(run) <= CHEF_RUN_CHARS,
            "preview": run if len(run) <= 56 else run[:56] + "…",
            "length": len(run),
            "label": result.label if result else "",
            "recipe": result.recipe() if result else None,
            # Defanged like every other value on the page.
            "output": PlagGrep.defang_text(result.output.strip()[:160]) if result else "",
        })
    return rows


def create_app(db_path: str | None = None) -> Flask:
    app = Flask(__name__)
    app.config["DB_PATH"] = db_path
    security.init_app(app, db_path)
    cyberchef.register(app)
    # Lookups run after an analysis is stored. A worker started here also takes up what a stopped
    # process left queued or half done.
    if PlagJobs.mode() == "thread":
        PlagJobs.start_worker(db_path)

    @app.errorhandler(404)
    def not_found(_error):
        return render_template("404.html"), 404

    app.add_template_filter(_plural, "plural")
    app.add_template_filter(PlagTriage.label, "triage_label")
    # Sample text is shown with its control and invisible characters written out (PlagSanitize).
    app.add_template_filter(PlagSanitize.visible, "visible")

    @app.template_filter("timestamp_to_str")
    def timestamp_to_str(ts, fmt: str = "%Y-%m-%d %H:%M"):
        """Epoch seconds -> the configured display timezone.

        `fmt` defaults to the app's original minute-precision format, used
        throughout History; the analysis/batch timing display needs seconds
        to tell "started" and "completed" apart when they land in the same
        minute, so it passes a finer one instead of a second filter
        duplicating this same offset lookup.
        """
        if ts is None:
            return "—"
        from datetime import timedelta, timezone
        offset = PlagConfig.get_utc_offset(get_db())
        moment = datetime.fromtimestamp(ts, tz=timezone.utc) + timedelta(hours=offset)
        return moment.strftime(fmt)

    @app.template_filter("duration_to_str")
    def duration_to_str(ms) -> str:
        """Milliseconds -> "3.33s" / "1m 25.03s", the compact form used
        everywhere timing is shown (Analysis Result, History, and the batch
        summary alike)."""
        if ms is None:
            return "—"
        seconds = ms / 1000
        if seconds < 60:
            return f"{seconds:.2f}s"
        minutes, remainder = divmod(seconds, 60)
        return f"{int(minutes)}m {remainder:.2f}s"

    @app.template_filter("type_label")
    def type_label(finding_type: str) -> str:
        """Human-readable name for an indicator type.

        Shares PlagReport's table so the dashboard and the PDF do not disagree
        about what a finding is called - the browser used to print the raw
        slug ("crypto_wallet", "unc_path") while the report said "Crypto
        wallet" and "UNC path" for the same finding.
        """
        return PlagReport.TYPE_LABEL.get(
            finding_type, str(finding_type).replace("_", " ").title()
        )

    def get_db():
        if "db" not in g:
            g.db = PlagStore.get_conn(app.config["DB_PATH"])
        return g.db

    @app.teardown_appcontext
    def close_db(_exc):
        conn = g.pop("db", None)
        if conn is not None:
            conn.close()

    ai.register(app, get_db)

    @app.context_processor
    def inject_latest_analysis():
        """The guided tour needs somewhere to point when it reaches the
        results-page steps."""
        try:
            rows = PlagStore.list_analyses(get_db(), limit=1)
        except Exception:
            rows = []
        return {
            "latest_analysis_id": rows[0]["id"] if rows else None,
            "batch_limits": PlagBatch.limits(),
            "lookup_types": PlagGrep.LOOKUP_TYPES,
        }

    @app.route("/health")
    def health():
        """For the container's health check, and for anyone asking whether it is up: no data, no database."""
        return jsonify({"status": "ok"})

    @app.route("/")
    def index():
        return render_template("index.html", lookup=None)

    @app.route("/analyze", methods=["POST"])
    def do_analyze():
        uploads = [f for f in request.files.getlist("file") if f and f.filename]
        skip_intel = request.form.get("skip_intel") == "on"
        conn = get_db()

        if uploads:
            try:
                batch, skipped = PlagBatch.collect(uploads)
            except PlagBatch.BatchError as exc:
                flash(str(exc), "error")
                return redirect(url_for("index"))

            if not batch:
                detail = f" Skipped: {', '.join(skipped)}." if skipped else ""
                flash("Nothing to analyze in that upload." + detail, "error")
                return redirect(url_for("index"))

            # A lone .zip names the batch; several files, possibly mixed with zips, have
            # no natural name, so they are described by count.
            if len(uploads) == 1 and PlagBatch.is_zip(uploads[0].filename):
                batch_label = PlagFilter.sanitize_filename(uploads[0].filename)
            else:
                batch_label = _plural(len(batch), "file")

            outcome = PlagEngine.run_batch_analysis(
                batch, batch_label, conn, skip_intel=skip_intel,
                max_run_seconds=PlagConfig.web_max_run_seconds(),
                request_budget_s=PlagConfig.web_request_budget_seconds(),
                defer_intel=True,
            )
            created = outcome["created_ids"]
            PlagJobs.kick(app.config["DB_PATH"])

            # Only a lone file that never became a batch goes straight to its result page.
            if outcome["batch_id"] is None and len(created) == 1:
                if outcome["failed_count"]:
                    flash(_FAILED_MESSAGE, "error")
                if skipped:
                    flash(f"Skipped {len(skipped)}: {', '.join(skipped[:6])}"
                          + (" …" if len(skipped) > 6 else ""), "error")
                return redirect(url_for("view_analysis", analysis_id=created[0]))

            # The combined report opens in a viewer page with no flash area, so a
            # message queued here would surface later on an unrelated page.
            if request.form.get("batch_report") == "combined" and created:
                return redirect(url_for("batch_report_view",
                                        ids=",".join(str(i) for i in created)))

            if skipped:
                flash(f"Skipped {len(skipped)}: {', '.join(skipped[:6])}"
                      + (" …" if len(skipped) > 6 else ""), "error")
            limit = PlagConfig.get_history_limit(conn)
            note = ""
            if len(created) > limit:
                note = (f" Only the {limit} most recent are kept; raise the history "
                        f"limit in Settings to keep more.")
            fail_note = f" {outcome['failed_count']} failed." if outcome["failed_count"] else ""
            running = "" if skip_intel else " Threat-intel lookups continue in the background; each file's page shows its progress."
            flash(f"Analyzed {_plural(len(created), 'file')}.{fail_note}{note}{running}", "success")
            if outcome.get("partial"):
                flash(f"The upload ran out of its time budget: {_plural(len(outcome['skipped']), 'file')} "
                      f"not started, listed as skipped in History. Upload them again in a smaller batch.", "error")
            return redirect(url_for("history", selected=",".join(str(i) for i in created)))

        text = request.form.get("script_text", "")
        if not text.strip():
            flash("Paste a script or choose a file first.", "error")
            return redirect(url_for("index"))
        if len(text.encode("utf-8")) > PlagBatch.MAX_ENTRY_BYTES:
            flash(f"That script is larger than the {PlagBatch.limits()['entry_mb']} MB limit. "
                  f"Analyze a smaller part of it, or split it into several files.", "error")
            return redirect(url_for("index"))

        result = PlagEngine.analyse_or_record(
            text, "pasted-script", conn, skip_intel=skip_intel,
            source_kind="pasted", max_run_seconds=PlagConfig.web_max_run_seconds(), defer_intel=True,
            evidence=PlagEvidence.of_text(text, PlagEvidence.BASIS_PASTE),
        )
        if result.get("status") == "failed":
            flash(_FAILED_MESSAGE, "error")
        else:
            PlagJobs.kick(app.config["DB_PATH"])
        return redirect(url_for("view_analysis", analysis_id=result["id"]))

    @app.route("/example", methods=["POST"])
    def run_example():
        """Analyze the bundled demo script so a new user can see a full
        result and report without having to find a sample first."""
        sample = Path(__file__).resolve().parents[2] / "samples" / "example-analysis.ps1"
        if not sample.exists():
            flash("The bundled example script is missing from samples/.", "error")
            return redirect(url_for("index"))

        conn = get_db()
        received = PlagEvidence.receive(sample.read_bytes())
        result = PlagEngine.analyse_or_record(
            received,
            "example-analysis.ps1",
            conn,
            evidence=received.evidence,
            # The IOC check is part of an analysis, so the demo runs it too;
            # ?intel=0 opts out for an offline walkthrough.
            skip_intel=request.args.get("intel", "1") == "0",
            source_kind="file",
            max_run_seconds=PlagConfig.web_max_run_seconds(), defer_intel=True,
        )
        if result.get("status") == "failed":
            flash(_FAILED_MESSAGE, "error")
        else:
            PlagJobs.kick(app.config["DB_PATH"])
            flash("Loaded the bundled example analysis.", "success")
        return redirect(url_for("view_analysis", analysis_id=result["id"]))

    @app.route("/lookup", methods=["POST"])
    def do_lookup():
        value = request.form.get("ioc_value", "").strip()
        if not value:
            flash("Enter a value to look up.", "error")
            return redirect(url_for("index"))

        requested = request.form.get("ioc_type", "auto")
        ioc_type, note = PlagGrep.resolve_lookup_type(value, requested)
        if ioc_type is None:
            lookup = {"value": value, "type": None, "requested": requested,
                      "note": note, "results": []}
        else:
            refanged = PlagGrep.refang(value)
            finding = PlagGrep.Finding(type=ioc_type, value=refanged)
            conn = get_db()
            PlagIntel.enrich([finding], conn=conn, use_cache=True)
            # Every provider supporting this type is shown; one with no key is "not
            # checked", not invisible. Checked providers sort first.
            scope = finding.intel.get("scope")
            results = [
                {
                    "label": PlagConfig.get_provider_label(source),
                    "url": PlagLinks.reference_url(source, ioc_type, refanged),
                    **r,
                }
                for source, r in sorted(
                    finding.intel.items(),
                    key=lambda item: (item[1].get("verdict") == "not_checked",
                                       PlagConfig.get_provider_label(item[0])),
                )
                if source != "scope"
            ]
            geo_rows = PlagGeo.describe(PlagGeo.locate(refanged, conn)) if ioc_type == "ip" else []
            lookup = {"value": refanged, "type": ioc_type, "requested": requested,
                      "note": note, "results": results,
                      "scope_note": scope.get("detail", "") if scope else "",
                      "geo_rows": geo_rows}
        return render_template("index.html", lookup=lookup)

    @app.route("/analysis/<int:analysis_id>")
    def view_analysis(analysis_id):
        conn = get_db()
        data = PlagStore.get_analysis(conn, analysis_id)
        if data is None:
            return render_template("404.html"), 404
        # Same rows as the report, so the dashboard and the PDF never differ.
        resolved_vars = data.get("resolved_vars") or {}
        resolved_display = [
            PlagReport._resolved_row(name, value)
            for name, value in list(resolved_vars.items())[:PlagReport.RESOLVED_ROWS]
        ]
        intel_labels = {p["id"]: p["label"] for p in PlagConfig.PROVIDERS}
        intel_labels["scope"] = "Scope check"
        # Reuse the report's summarising so the dashboard headline and the
        # PDF never disagree about a finding's verdict.
        for finding in data["findings"]:
            intel = finding.get("intel") or {}
            scope = intel.get("scope")
            finding["scope_note"] = scope.get("detail", "") if scope else ""
            finding["intel_display"] = [
                {
                    "label": intel_labels.get(source, source),
                    # Follow-through to the provider's own detail page.
                    "url": PlagLinks.reference_url(
                        source, finding.get("type"), finding.get("value") or ""
                    ),
                    **result,
                }
                for source, result in sorted(intel.items())
                if source != "scope" and result.get("verdict") != "not_checked"
            ]
            finding["intel_summary"] = PlagReport._summarise_intel(finding["intel_display"], scope)
        # The survey depends on the deobfuscated text only: found once, kept under that text's digest.
        deobfuscated = data.get("deobfuscated") or ""
        digest = hashlib.sha256(deobfuscated.encode("utf-8", "replace")).hexdigest()
        runs = PlagStore.get_survey(conn, analysis_id, digest)
        if runs is None:
            runs = _encoded_runs(deobfuscated)
            PlagStore.save_survey(conn, analysis_id, digest, runs)
        stored_layers = PlagStore.get_layer_texts(conn, analysis_id)
        return render_template(
            "result.html", analysis=data,
            resolved_display=resolved_display, resolved_total=len(resolved_vars), intel_labels=intel_labels,
            encoded_runs=runs,
            panes={"original": _pane(data.get("original") or ""), "deobfuscated": _pane(deobfuscated)},
            layer_tabs=_layer_tabs(data, stored_layers),
            # Split as the report splits them: a note about the run is not a transform.
            transforms=PlagReport._transform_entries(data.get("pass_log") or []),
            run_notes=PlagReport._status_entries(data.get("pass_log") or []),
            layer_rows=PlagReport.layer_rows(data.get("layers"), data["findings"]),
            layer_notes=PlagReport.layer_notes(data.get("layers")),
            evidence_label=PlagEvidence.label(data.get("evidence")),
            failure_reason=_failure_of(data),
            assessment=PlagAssessment.assess(data),
            ai_panel=ai.panel(conn, analysis_id),
            triage_choices=PlagTriage.CHOICES,
            type_options=_type_options(data["findings"], type_label),
            analyst_name=PlagConfig.get_analyst_name(conn),
        )

    @app.route("/analysis/<int:analysis_id>/text/<pane>")
    def analysis_text(analysis_id, pane):
        """The whole of one text of an analysis (the original, the deobfuscated script, or one layer), as plain
        text with its control and invisible characters written out. The page loads a long text from here."""
        conn = get_db()
        data = PlagStore.get_analysis(conn, analysis_id)
        if data is None:
            return render_template("404.html"), 404
        if pane == "original":
            text = data.get("original") or ""
        elif pane == "deobfuscated":
            text = data.get("deobfuscated") or ""
        elif re.fullmatch(r"layer-\d+(?:-\d+)*", pane):
            layer = PlagStore.get_layer_texts(conn, analysis_id).get(pane[len("layer-"):].replace("-", "/"))
            if layer is None:
                return render_template("404.html"), 404
            text = layer["text"]
        else:
            return render_template("404.html"), 404
        return Response(PlagSanitize.visible(text), mimetype="text/plain", headers={
            "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})

    @app.route("/analysis/<int:analysis_id>/compare")
    def compare_texts(analysis_id):
        """The original and the deobfuscated script side by side, with what changed marked."""
        data = PlagStore.get_analysis(get_db(), analysis_id)
        if data is None:
            return render_template("404.html"), 404
        diff = PlagDiff.side_by_side(data.get("original") or "", data.get("deobfuscated_raw") or "", with_summary=True)
        return render_template("compare.html", analysis=data, diff=diff, rows=PlagDiff.collapse(diff["rows"]))

    @app.route("/analysis/<int:analysis_id>/status")
    def analysis_status(analysis_id):
        """Where the lookups of an analysis stand; the result page asks until they are done."""
        state = PlagJobs.status(get_db(), analysis_id)
        if state is None:
            return jsonify({"error": "no such analysis"}), 404
        if state["active"]:
            # A page that is waiting makes sure someone is working: after a restart nothing else would.
            PlagJobs.kick(app.config["DB_PATH"])
        return jsonify(state)

    @app.route("/analysis/<int:analysis_id>/enrich", methods=["POST"])
    def enrich_analysis(analysis_id):
        """Queue the lookups of a stored analysis again: what a budget left out, or everything afresh."""
        conn = get_db()
        if PlagStore.get_analysis(conn, analysis_id) is None:
            return render_template("404.html"), 404
        refresh = request.form.get("mode") == "refresh"
        queued = PlagJobs.enqueue(conn, analysis_id, {"refresh": refresh})
        if queued is None:
            flash("Lookups for this analysis are already running.", "error")
        else:
            flash("Lookups queued. This page shows the answers when they are in.", "success")
            PlagJobs.kick(app.config["DB_PATH"])
        return redirect(url_for("view_analysis", analysis_id=analysis_id))

    @app.route("/analysis/<int:analysis_id>/finding/<int:finding_id>/triage", methods=["POST"])
    def triage_finding(analysis_id, finding_id):
        payload = request.get_json(silent=True) or request.form
        status = payload.get("status")
        note = payload.get("note")
        if status not in VALID_STATUSES:
            return jsonify({"error": "invalid status"}), 400
        if note is not None and len(str(note)) > MAX_NOTE_CHARS:
            return jsonify({"error": f"the note is limited to {MAX_NOTE_CHARS} characters"}), 400
        conn = get_db()
        finding = PlagStore.get_finding(conn, finding_id)
        # A finding of another analysis, or none at all, is not this page's to change.
        if finding is None or finding["analysis_id"] != analysis_id:
            return jsonify({"error": "not found"}), 404
        # No note in the request keeps the note already saved: a verdict change is not an erasure. The verdict
        # is recorded under the analyst named in Settings, whatever the request claims.
        PlagStore.update_triage(conn, finding_id, status, None if note is None else str(note).strip(),
                                by=PlagConfig.get_analyst_name(conn))
        saved = PlagStore.get_finding(conn, finding_id)
        return jsonify({"ok": True, "status": status, "label": PlagTriage.label(status),
                        "by": saved["triage_by"], "when": timestamp_to_str(saved["triage_at"]) if saved["triage_at"] else ""})

    @app.route("/analysis/<int:analysis_id>/triage-all", methods=["POST"])
    def triage_all(analysis_id):
        """Apply one verdict to the findings of an analysis at once: all of them, or those of one type."""
        payload = request.get_json(silent=True) or request.form
        status = payload.get("status")
        note = payload.get("note")
        if status not in VALID_STATUSES:
            return jsonify({"error": "invalid status"}), 400
        if note is not None and len(str(note)) > MAX_NOTE_CHARS:
            return jsonify({"error": f"the note is limited to {MAX_NOTE_CHARS} characters"}), 400
        conn = get_db()
        if not PlagStore.analysis_exists(conn, analysis_id):
            return jsonify({"error": "not found"}), 404
        updated = PlagStore.update_triage_by_type(
            conn, analysis_id, status, str(payload.get("type") or "") or None,
            None if note is None else str(note).strip(), by=PlagConfig.get_analyst_name(conn))
        return jsonify({"ok": True, "status": status, "updated": updated})

    @app.route("/analysis/<int:analysis_id>/note", methods=["POST"])
    def analysis_note(analysis_id):
        """The analyst's conclusion about the whole analysis. An empty note clears it."""
        payload = request.get_json(silent=True) or request.form
        note = str(payload.get("note") or "").strip()
        if len(note) > MAX_CONCLUSION_CHARS:
            return jsonify({"error": f"the conclusion is limited to {MAX_CONCLUSION_CHARS} characters"}), 400
        conn = get_db()
        if not PlagStore.set_analysis_note(conn, analysis_id, note, PlagConfig.get_analyst_name(conn)):
            return jsonify({"error": "not found"}), 404
        return jsonify({"ok": True})

    def _render_report_response(analysis_id: int, disposition: str):
        conn = get_db()
        # ?redact=1 replaces every indicator value by a token; ?exact=1 prints the appendices as written.
        redact_iocs = request.args.get("redact", "0") == "1"
        # Laid out once per analysis and set of options: asking again is served what was made.
        pdf_bytes = PlagReport.cached_pdf(conn, analysis_id, redact_iocs=redact_iocs,
                                          exact_text=request.args.get("exact", "0") == "1")
        if pdf_bytes is None:
            return render_template("404.html"), 404
        suffix = "-redacted" if redact_iocs else ""
        return Response(
            pdf_bytes,
            mimetype="application/pdf",
            headers={
                "Content-Disposition": f'{disposition}; filename="plaguardsv2-report-{analysis_id}{suffix}.pdf"'
            },
        )

    @app.route("/analysis/<int:analysis_id>/report/view")
    def view_report(analysis_id):
        """A wrapper page around the PDF.

        Serving the PDF straight from this URL leaves the browser to name the
        tab after the last path segment ("view") with its own generic icon;
        an HTML shell gets the report a real title and the Plaguards mark."""
        if PlagStore.get_analysis(get_db(), analysis_id) is None:
            return render_template("404.html"), 404
        return render_template(
            "report_view.html",
            report_title=f"Plaguards Report {analysis_id}",
            pdf_url=url_for("inline_report", analysis_id=analysis_id, **_redact_argument()),
        )

    @app.route("/analysis/<int:analysis_id>/report/pdf")
    def inline_report(analysis_id):
        return _render_report_response(analysis_id, "inline")

    @app.route("/analysis/<int:analysis_id>/report/download")
    def download_report(analysis_id):
        return _render_report_response(analysis_id, "attachment")

    @app.route("/analysis/<int:analysis_id>/report/html")
    def html_report(analysis_id):
        """The report as one self-contained HTML file, with the same options as the PDF."""
        conn = get_db()
        data = PlagStore.get_analysis(conn, analysis_id)
        if data is None:
            return render_template("404.html"), 404
        redact_iocs = request.args.get("redact", "0") == "1"
        page = PlagReport.render_html_export(
            data, analyst_name=PlagConfig.get_analyst_name(conn), utc_offset=PlagConfig.get_utc_offset(conn),
            redact_iocs=redact_iocs, conn=conn, exact_text=request.args.get("exact", "0") == "1")
        suffix = "-redacted" if redact_iocs else ""
        return Response(page, mimetype="text/html", headers={
            "Content-Disposition": f'attachment; filename="plaguardsv2-report-{analysis_id}{suffix}.html"'})

    @app.route("/analysis/<int:analysis_id>/report/redaction-key")
    def redaction_key(analysis_id):
        """Which value each token of a redacted report stands for. It is the analyst's to keep, apart from the
        report it belongs to."""
        data = PlagStore.get_analysis(get_db(), analysis_id)
        if data is None:
            return render_template("404.html"), 404
        body = json.dumps({"analysis": analysis_id, "tokens": PlagReport.redaction_key(data)},
                          indent=2, ensure_ascii=False)
        return Response(body, mimetype="application/json", headers={
            "Content-Disposition": f'attachment; filename="plaguardsv2-redaction-key-{analysis_id}.json"',
            "Cache-Control": "no-store"})

    @app.route("/analysis/<int:analysis_id>/table.<fmt>")
    def download_table(analysis_id, fmt):
        """Findings as a spreadsheet - the same data as the PDF, but sortable.

        Geolocation columns are filled in live, so an analysis run before a
        GeoIP source was configured still exports enriched rows.
        """
        if fmt not in ("csv", "xlsx"):
            return render_template("404.html"), 404

        conn = get_db()
        data = PlagStore.get_analysis(conn, analysis_id)
        if data is None:
            return render_template("404.html"), 404

        rows = PlagTable.build_rows(data, PlagReport.geo_for_findings(data["findings"], conn, analysis_id),
                                    PlagConfig.get_utc_offset(conn))
        stem = f"plaguardsv2-findings-{analysis_id}"
        if fmt == "csv":
            # Bare mimetype only: Flask appends "; charset=utf-8" to any
            # text/* itself, so spelling it out here sends it twice.
            payload, mimetype = PlagTable.to_csv(rows), "text/csv"
        else:
            if not PlagTable.xlsx_available():
                flash("Excel export needs openpyxl. Install it, or use CSV.", "error")
                return redirect(url_for("view_analysis", analysis_id=analysis_id))
            offset = PlagConfig.get_utc_offset(conn)
            extra = {"summary": PlagTable.summary_pairs(data, offset), "intel": PlagTable.intel_rows(data, offset),
                     "attack": PlagTable.attack_rows(data), "transforms": PlagTable.transform_rows(data)}
            payload = PlagTable.to_xlsx(rows, title=f"Analysis {analysis_id}",
                                        layers=PlagReport.layer_rows(data.get("layers"), data["findings"]), extra=extra)
            mimetype = ("application/vnd.openxmlformats-officedocument"
                        ".spreadsheetml.sheet")
        return Response(payload, mimetype=mimetype, headers={
            "Content-Disposition": f'attachment; filename="{stem}.{fmt}"'
        })

    @app.route("/analysis/<int:analysis_id>/export/<kind>")
    def export_analysis(analysis_id, kind):
        """The analysis for other tools: the canonical JSON, a STIX 2.1 bundle, a MISP event, a list of indicators,
        or every layer as text. The same analysis gives the same bytes."""
        if kind not in ("json", "stix", "misp", "iocs", "layers"):
            return render_template("404.html"), 404
        conn = get_db()
        data = PlagStore.get_analysis(conn, analysis_id)
        if data is None:
            return render_template("404.html"), 404
        if kind == "json":
            body, mimetype, name = PlagExport.to_json(PlagExport.canonical(data)), "application/json", f"plaguardsv2-analysis-{analysis_id}.json"
        elif kind == "stix":
            body, mimetype, name = PlagExport.to_json(PlagExport.stix(data)), "application/stix+json", f"plaguardsv2-stix-{analysis_id}.json"
        elif kind == "misp":
            body, mimetype, name = PlagExport.to_json(PlagExport.misp(data)), "application/json", f"plaguardsv2-misp-{analysis_id}.json"
        elif kind == "iocs":
            defanged = request.args.get("defanged") == "1"
            body, mimetype = PlagExport.indicator_list(data, defanged), "text/plain"
            name = f"plaguardsv2-indicators-{analysis_id}{'-defanged' if defanged else ''}.txt"
        else:
            body = PlagExport.layers_zip(data, PlagStore.get_layer_texts(conn, analysis_id))
            mimetype, name = "application/zip", f"plaguardsv2-layers-{analysis_id}.zip"
        return Response(body, mimetype=mimetype, headers={
            "Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"})

    @app.route("/history")
    def history():
        conn = get_db()
        # A search (?q=) narrows History to the analyses whose file name, indicators or hashes match it.
        query = (request.args.get("q") or "").strip()[:PlagStore.SEARCH_CHARS]
        hits = PlagStore.search_history(conn, query) if query else None
        rows = PlagStore.list_history(
            conn, limit=PlagStore.SEARCH_LIMIT if hits is not None else PlagConfig.get_history_limit(conn),
            only_ids={h["id"] for h in hits} if hits is not None else None)
        # After a batch run, the analyses that were just created come back
        # pre-ticked so the export/delete buttons act on exactly that batch.
        selected = {
            int(i) for i in (request.args.get("selected") or "").split(",") if i.isdigit()
        }
        # A batch just analyzed arrives with its member ids in `selected`, so its row
        # opens automatically.
        open_batches = {
            row["id"] for row in rows
            if row["kind"] == "batch" and any(f["id"] in selected for f in row["files"])
        }
        return render_template(
            "history.html", analyses=rows, selected=selected, open_batches=open_batches,
            history_limit=PlagConfig.get_history_limit(conn), query=query,
            matched={h["id"]: h["matched"] for h in hits or []}, hit_count=len(hits) if hits is not None else None,
        )

    @app.route("/history/report/view")
    def batch_report_view():
        """Wrapper page for the combined report; see view_report."""
        conn = get_db()
        # Checked here, not only in batch_report: the PDF route redirects to
        # History on failure, which would then render inside the viewer.
        ids = [i for i in _ids(request.args.get("ids") or "")
               if PlagStore.get_analysis(conn, i) is not None]
        if not ids:
            return render_template("404.html"), 404
        label = ", ".join(map(str, ids[:4])) + (" +" if len(ids) > 4 else "")
        return render_template(
            "report_view.html",
            report_title=f"Plaguards Report {label}",
            pdf_url=url_for("batch_report", ids=",".join(map(str, ids)), **_redact_argument()),
        )

    @app.route("/history/report")
    def batch_report():
        """One combined PDF for a list of ids, reachable by GET so a batch run
        can redirect straight to it."""
        conn = get_db()
        ids = _ids(request.args.get("ids") or "")
        analyses = [a for a in (PlagStore.get_analysis(conn, i) for i in ids) if a]
        if not analyses:
            flash("Nothing to report on.", "error")
            return redirect(url_for("history"))
        pdf_bytes = PlagReport.render_combined_pdf(
            analyses,
            analyst_name=PlagConfig.get_analyst_name(conn),
            utc_offset=PlagConfig.get_utc_offset(conn),
            redact_iocs=request.args.get("redact") == "1",
            conn=conn,
        )
        return Response(
            pdf_bytes, mimetype="application/pdf",
            headers={"Content-Disposition":
                     'inline; filename="plaguardsv2-combined-report.pdf"'},
        )

    @app.route("/history/bulk-delete", methods=["POST"])
    def bulk_delete():
        ids = _ids(request.form.getlist("analysis_id"))
        if not ids:
            flash("Select at least one analysis to delete.", "error")
            return redirect(url_for("history"))
        conn = get_db()
        removed = PlagStore.delete_analyses(conn, ids)
        flash(f"Deleted {_plural(removed, 'analysis', 'analyses')}.", "success")
        return redirect(url_for("history"))

    @app.route("/history/bulk-export", methods=["POST"])
    def bulk_export():
        import io
        import zipfile

        ids = _ids(request.form.getlist("analysis_id"))
        redact_iocs = request.form.get("redact", "0") == "1"
        conn = get_db()
        analyst_name = PlagConfig.get_analyst_name(conn)
        utc_offset = PlagConfig.get_utc_offset(conn)
        analyses = [a for a in (PlagStore.get_analysis(conn, i) for i in ids) if a]
        if not analyses:
            flash("Select at least one analysis to export.", "error")
            return redirect(url_for("history"))

        # One document covering everything selected, rather than a zip of
        # separate PDFs.
        if request.form.get("combined") == "1":
            pdf_bytes = PlagReport.render_combined_pdf(
                analyses, analyst_name=analyst_name, utc_offset=utc_offset,
                redact_iocs=redact_iocs, conn=conn,
            )
            return Response(
                pdf_bytes,
                mimetype="application/pdf",
                headers={"Content-Disposition":
                         'attachment; filename="plaguardsv2-combined-report.pdf"'},
            )

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            for data in analyses:
                pdf_bytes = PlagReport.render_pdf(
                    data, analyst_name=analyst_name, utc_offset=utc_offset,
                    redact_iocs=redact_iocs, conn=conn,
                )
                zf.writestr(f"plaguardsv2-report-{data['id']}.pdf", pdf_bytes)
        buf.seek(0)
        return Response(
            buf.getvalue(),
            mimetype="application/zip",
            headers={"Content-Disposition": 'attachment; filename="plaguardsv2-reports.zip"'},
        )

    @app.route("/tutorial")
    def tutorial():
        return render_template("tutorial.html")

    @app.route("/settings", methods=["GET", "POST"])
    def settings():
        conn = get_db()
        if request.method == "POST":
            form_type = request.form.get("form", "keys")
            if form_type == "general":
                limit = request.form.get("history_limit", "").strip()
                offset = request.form.get("utc_offset", "").strip()
                problems = []
                if not limit.isdigit() or not 1 <= int(limit) <= 1000:
                    problems.append("History limit must be a whole number from 1 to 1000.")
                try:
                    offset_value = float(offset) if offset else None
                except ValueError:
                    offset_value = None
                if offset and (offset_value is None or not -12 <= offset_value <= 14):
                    problems.append("UTC offset must be a number from -12 to +14.")
                # Nothing is saved from a form with a bad field, so the page never
                # says "saved" about a value it threw away.
                if problems:
                    for problem in problems:
                        flash(problem, "error")
                else:
                    PlagConfig.set_history_limit(conn, int(limit))
                    PlagConfig.set_analyst_name(conn, request.form.get("analyst_name", ""))
                    if offset_value is not None:
                        PlagConfig.set_utc_offset(conn, offset_value)
                    flash("General settings saved.", "success")
            elif form_type == "geoip":
                missing, refused = [], []
                for kind in PlagConfig.GEOIP_DB_KEYS:
                    path = request.form.get(f"geoip_{kind}_db", "").strip()
                    if path and PlagGeo.local_path(path) is None:
                        refused.append(kind)            # kept as it was: nothing is saved for this field
                        continue
                    PlagConfig.set_geoip_db_path(conn, kind, path)
                    if path and PlagGeo.resolve_database(path, kind) is None:
                        missing.append(kind)
                flash("Geolocation settings saved." if not refused else "Geolocation settings saved, except where noted.",
                      "success")
                for kind in refused:
                    flash(f"The {PlagGeo.DATABASE_LABELS[kind]} path was not saved: only a path on this computer is "
                          f"accepted, not a network share, a device or a drive root.", "error")
                for kind in missing:
                    flash(f"No GeoLite2 {PlagGeo.DATABASE_LABELS[kind]} database found at that path; "
                          f"addresses won't be located from it until one is.", "error")
            elif form_type == "lookups":
                url_policy = request.form.get("lookup_url_policy", "stripped")
                if url_policy not in PlagScope.URL_POLICIES:
                    flash("Choose one of the listed options for what is sent of a URL.", "error")
                else:
                    PlagConfig.set_lookup_policy(conn, url_policy, request.form.get("never_send", ""))
                    PlagConfig.set_reverse_dns(conn, request.form.get("reverse_dns") == "on")
                    flash("Lookup settings saved.", "success")
            elif form_type == "clear_history":
                PlagStore.delete_all_analyses(conn)
                flash("All analysis history cleared.", "success")
            else:
                saved = []
                for provider in PlagConfig.PROVIDERS:
                    value = request.form.get(provider["id"], "").strip()
                    if value:
                        PlagConfig.set_api_key(conn, provider["id"], value)
                        saved.append(provider["label"])
                removing = request.form.get("remove_key", "")
                if removing in {p["id"] for p in PlagConfig.PROVIDERS}:
                    PlagConfig.clear_api_key(conn, removing)
                    still = PlagConfig.key_source(conn, removing) == "env"
                    flash(f"Removed the saved {PlagConfig.get_provider_label(removing)} key."
                          + (" The key in .env still applies." if still else ""), "success")
                if saved:
                    flash(f"Saved {_plural(len(saved), 'key')}: {', '.join(saved)}.", "success")
                elif not removing:
                    flash("No keys entered, so nothing changed.", "error")
            return redirect(url_for("settings"))

        current_keys = PlagConfig.all_keys(conn)
        return render_template(
            "settings.html",
            providers=PlagConfig.PROVIDERS,
            current_keys=current_keys,
            key_sources={p["id"]: PlagConfig.key_source(conn, p["id"]) for p in PlagConfig.PROVIDERS},
            geoip_found={kind: PlagGeo.resolve_database(path, kind)
                         for kind, path in PlagConfig.get_geoip_db_paths(conn).items()},
            history_limit=PlagConfig.get_history_limit(conn),
            analyst_name=PlagConfig.get_analyst_name(conn),
            utc_offset=PlagConfig.get_utc_offset(conn),
            geoip_db_paths=PlagConfig.get_geoip_db_paths(conn),
            lookup_policy=PlagConfig.get_lookup_policy(conn),
            reverse_dns=PlagConfig.get_reverse_dns(conn),
            url_policy_choices=PlagConfig.URL_POLICY_CHOICES,
            internal_suffixes=PlagScope.INTERNAL_SUFFIXES,
        )

    return app
