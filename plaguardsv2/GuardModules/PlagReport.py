"""Renders an Analysis into a detailed, shareable PDF via a Jinja2 HTML
template and xhtml2pdf (pure-Python, no native/system dependencies - works
the same on Windows, Linux, and inside Docker)."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import logging
import re
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pypdf
from jinja2 import Environment, FileSystemLoader, select_autoescape
from xhtml2pdf import pisa

from .. import __version__
from . import (
    PlagAssessment,
    PlagBinary,
    PlagCharts,
    PlagConfig,
    PlagEncode,
    PlagEvidence,
    PlagExplain,
    PlagGeo,
    PlagGrep,
    PlagMethod,
    PlagMitre,
    PlagRedact,
    PlagSanitize,
    PlagStore,
    PlagTriage,
    PlagVerdict,
    PlagWatermark,
)

# Joining the front matter to the body makes pypdf compare annotation lists and warn ("Annotation sizes
# differ") on every report. The PDFs are made here, the warning says nothing about them, and left alone
# it prints on the server's console once per report.
logging.getLogger("pypdf").setLevel(logging.ERROR)

TEMPLATE_DIR = Path(__file__).parent / "report_templates"
LOGO_PATH = Path(__file__).parent.parent / "PlagWeb" / "static" / "assets" / "plaguard-logo.png"

# Shown on the report cover and in page footers.
TAGLINE = "PlaguardsV2 · Script deobfuscation & IOC triage for blue teams"

SEVERITY_ORDER = ["high", "medium", "low", "info"]
SEVERITY_LABEL = {
    "high": "High", "medium": "Medium", "low": "Low", "info": "Info",
}

TYPE_LABEL = {
    "ip": "IP address",
    "ip_port": "IP:port",
    "domain": "Domain",
    "url": "URL",
    "email": "Email",
    "hash_md5": "MD5 hash",
    "hash_sha1": "SHA-1 hash",
    "hash_sha256": "SHA-256 hash",
    "hash_partial": "Partial hash",
    "user_agent": "User-Agent",
    "registry_key": "Registry key",
    "mutex": "Mutex",
    "signature": "Signature",
    # Without an entry here a type falls back to type.replace("_"," ").title(),
    # which prints "Ipv6 Port" and "Unc Path" in an analyst-facing report.
    "ipv6_port": "IPv6:port",
    "crypto_wallet": "Crypto wallet",
    "file_path": "File path",
    "unc_path": "UNC path",
    "scheduled_task": "Scheduled task",
    "service_name": "Service name",
    "onion_address": "Onion address",
    "url_template": "URL template",
    "named_pipe": "Named pipe",
    "cve": "CVE",
    "sample_hash": "Sample SHA-256",
    "payload_hash": "Payload SHA-256",
    "embedded_file": "Embedded file",
    "embedded_key": "Embedded key",
}

_env = Environment(
    loader=FileSystemLoader(str(TEMPLATE_DIR)),
    autoescape=select_autoescape(["html"]),
)

_PROVIDER_LABELS = {p["id"]: p["label"] for p in PlagConfig.PROVIDERS}
_logo_data_uri_cache: str | None = None


# The cover prints the logo about 3.75 in wide; 1100 px is ~290 dpi there. The
# 2000 px source tripled every PDF and cost the renderer a second per report.
COVER_LOGO_PX = 1100

# What a report costs is bounded (R4). An appendix prints at most APPENDIX_LINES rows. Only DETAIL_TABLES findings,
# the most severe, get a table of their own, and a type with more than ROLLUP_THRESHOLD findings gets none: its
# findings are rows of a roll-up table, of which ROLLUP_TABLES are printed with ROLLUP_ROWS rows each. What is
# left out is in the export, and the report says so.
APPENDIX_LINES = 1_500
ROLLUP_THRESHOLD = 150
DETAIL_TABLES = 150
ROLLUP_ROWS = 300
ROLLUP_TABLES = 6
# A roll-up row is one line: a value longer than this is cut, and the whole value is in the export.
ROLLUP_VALUE_CHARS = 60
# The resolved-variables table, in the report and on the page, prints this many rows. A script can resolve a thousand
# values; each row costs a few milliseconds of layout in a PDF and a few hundred bytes in a page.
RESOLVED_ROWS = 200
# Change it when a template or the layout of a report changes: a render made before is not served after.
RENDER_VERSION = "r4-3"
# A combined report is laid out at about a second and a half for each analysis in it. More than this and the request
# would outlast a worker, so the rest are left out and the cover says how many.
COMBINED_MAX_ANALYSES = 30


def _logo_data_uri() -> str | None:
    global _logo_data_uri_cache
    if _logo_data_uri_cache is None and LOGO_PATH.exists():
        try:
            from PIL import Image

            image = Image.open(LOGO_PATH)
            if image.width > COVER_LOGO_PX:
                height = round(image.height * COVER_LOGO_PX / image.width)
                image = image.resize((COVER_LOGO_PX, height), Image.LANCZOS)
            buf = io.BytesIO()
            image.save(buf, format="PNG", optimize=True)
            data = buf.getvalue()
        except Exception:
            data = LOGO_PATH.read_bytes()
        _logo_data_uri_cache = "data:image/png;base64," + base64.b64encode(data).decode()
    return _logo_data_uri_cache


VALUE_WRAP_COLUMNS = 30
# The wide value column of a detail table, in 7.6pt Courier.
CONTEXT_WRAP_COLUMNS = 88
# The resolved-variables table gives its value column about two thirds.
RESOLVED_WRAP_COLUMNS = 74
# A backslash too: a registry key or a Windows path breaks between its parts, not in the middle of a word.
_VALUE_BREAK_AFTER = "/].-_:?&=,;\\"


def _wrap_value(value: str, width: int = VALUE_WRAP_COLUMNS) -> list[str]:
    """Break a long indicator into cell-sized chunks.

    xhtml2pdf will not split an unbroken token, so a long defanged URL runs
    straight past its cell border no matter what the column width says. The
    caller joins these with <br/>. Splitting just after a separator keeps each
    piece readable; a token with no separator is cut at the width.
    """
    if len(value) <= width:
        return [value]

    parts: list[str] = []
    rest = value
    while len(rest) > width:
        window = rest[:width]
        cut = max((window.rfind(c) for c in _VALUE_BREAK_AFTER), default=-1)
        # Only honour a separator in the back half, otherwise a URL scheme's
        # "//" would leave a three-character sliver on its own line.
        cut = cut + 1 if cut >= width // 2 else width
        parts.append(rest[:cut])
        rest = rest[cut:]
    if rest:
        parts.append(rest)
    return parts


# The detail table's value column, in 8.4pt Helvetica.
NOTE_WRAP_COLUMNS = 80


class _Text:
    """What a report does to text before it prints it.

    A redacted copy replaces every indicator value by its token (PlagRedact). Otherwise indicators are defanged,
    so nothing in the report can be clicked or resolved by accident. Either way, control and invisible characters
    are written out so a sample cannot act on the reader's screen. An appendix is the exact text of the input
    only when asked for, and never with a value the redactor holds."""

    def __init__(self, redactor=None, exact_text: bool = False):
        self.redactor = redactor
        self.exact_text = exact_text

    def inline(self, value) -> str:
        """For a table cell, a note, a log line."""
        shown = str(value if value is not None else "")
        if self.redactor is not None:
            shown = self.redactor.apply(shown)
        return PlagSanitize.visible(PlagGrep.defang_text(shown))

    def context(self, value) -> str:
        """For the snippet of script around a finding. In a redacted copy the partial word at each end of the
        snippet is dropped first: a window of 40 characters cuts a neighbouring value in two as often as not."""
        snippet = str(value if value is not None else "")
        if self.redactor is not None:
            snippet = PlagRedact.trim_edges(snippet)
        return self.inline(snippet)

    def plain(self, value) -> str:
        """For prose the tool wrote itself: redacted where a value slipped in, but not defanged, so that a
        dotted name in a description is not rewritten."""
        shown = str(value if value is not None else "")
        return PlagSanitize.visible(self.redactor.apply(shown) if self.redactor is not None else shown)

    def appendix(self, value: str) -> str:
        if self.redactor is not None:
            value = self.redactor.apply(value)
        return value if self.exact_text else PlagGrep.defang_text(value)


_PLAIN = _Text()


def _prose_lines(value, text: _Text = _PLAIN) -> list[str]:
    """Text an analyst wrote, as lines for a table cell: defanged like every other value, its own line breaks
    kept, and a word too long for the cell broken so that it cannot run past the border."""
    value = str(value or "")
    if not value.strip():
        return []
    lines = []
    for raw in text.inline(value).split("\n"):
        words: list[str] = []
        for word in raw.split(" "):
            words.extend(_wrap_value(word, NOTE_WRAP_COLUMNS) if len(word) > NOTE_WRAP_COLUMNS else [word])
        lines.append(" ".join(words))
    return lines


def _conclusion(analysis: dict, utc_offset: float, text: _Text = _PLAIN) -> dict | None:
    """The analyst's conclusion about the whole analysis, as the report prints it, or None."""
    lines = _prose_lines(analysis.get("note"), text)
    if not lines:
        return None
    by = text.inline(analysis.get("note_by") or "")
    when = PlagMethod.moment_text(analysis["note_at"], utc_offset) if analysis.get("note_at") else ""
    return {"lines": lines, "attribution": ", ".join(part for part in (by, when) if part)}


def _display_value(kind: str, value: str, redactor=None) -> str:
    """A value as the report prints it: its token in a redacted copy, otherwise defanged, and made visible."""
    token = redactor.token_for(kind, value) if redactor is not None else value
    return token if token != value else PlagSanitize.visible(PlagGrep.defang(value, kind))


def _as_dict(f, index: int, text: _Text | None = None) -> dict:
    text = text or _PLAIN
    if isinstance(f, dict):
        d = dict(f)
    else:
        d = {
            "type": f.type,
            "value": f.value,
            "context": f.context,
            "mitre": f.mitre,
            "severity": f.severity,
            "description": f.description,
            "defanged": f.defanged,
            "intel": f.intel,
            "layer": getattr(f, "layer", ""),
            "conditional": getattr(f, "conditional", False),
        }
    d.setdefault("triage_status", "unreviewed")
    d["layer"] = d.get("layer") or ""
    d.setdefault("triage_note", "")
    d.setdefault("intel", {})
    d["n"] = index
    kind, value = d.get("type", ""), str(d.get("value", ""))
    # Reports get shared around, so network-reachable indicators are defanged to make them non-clickable and
    # safe to paste into a ticket. A redacted copy prints the value's token instead.
    d["display_value"] = _display_value(kind, value, text.redactor)
    d["display_value_parts"] = _wrap_value(d["display_value"])
    d["display_value_short"] = (d["display_value"] if len(d["display_value"]) <= ROLLUP_VALUE_CHARS
                                else d["display_value"][:ROLLUP_VALUE_CHARS - 1] + "\u2026")
    # Context is usually one unbroken blob - pre-split it or it runs straight
    # off the edge of the table.
    d["context_parts"] = _wrap_value(text.context(d.get("context") or ""), CONTEXT_WRAP_COLUMNS)
    d["description"] = text.plain(d.get("description") or "")
    d["type_label"] = TYPE_LABEL.get(d.get("type"), d.get("type", "").replace("_", " ").title())
    d["severity_label"] = SEVERITY_LABEL.get(d.get("severity"), d.get("severity", ""))
    d["mitre_described"] = [PlagMitre.describe(t) for t in d.get("mitre") or []]
    intel = d["intel"]
    # The scope entry is a note about the indicator, not a verdict, so it gets its
    # own row rather than posing as one more source.
    scope = intel.get("scope")
    d["scope_note"] = text.inline(scope.get("detail", "")) if scope else ""
    # Every provider supporting this type is listed, so what wasn't checked shows
    # as plainly as what was. Checked ones sort first so answers aren't buried.
    d["intel_display"] = [
        {"label": _PROVIDER_LABELS.get(source, source), **result, "detail": text.inline(result.get("detail") or "")}
        for source, result in sorted(
            intel.items(),
            key=lambda item: (item[1].get("verdict") == "not_checked",
                               _PROVIDER_LABELS.get(item[0], item[0])),
        )
        if source != "scope"
    ]
    # One headline verdict, worst wins. Unchecked providers don't count, or an
    # all-unconfigured indicator would read "unknown" instead of "not checked".
    checked = [r for r in d["intel_display"] if r.get("verdict") != "not_checked"]
    d["intel_summary"] = _summarise_intel(checked, scope and {**scope, "detail": d["scope_note"]})
    d["verdict_label"] = PlagTriage.label(d.get("triage_status"))
    d["triage_by"] = text.inline(d.get("triage_by") or "")
    d["triage_note_lines"] = _prose_lines(d.get("triage_note"), text)
    return d


def _summarise_intel(intel_display: list[dict], scope: dict | None = None) -> dict:
    """Collapse per-provider results into one headline for the overview
    table - "cleanunknownerrorclean" told the reader nothing. The rules are
    PlagVerdict's, shared with the spreadsheet, the dashboard and the CLI."""
    return PlagVerdict.summarise_rows(intel_display, scope)


def _geo_host(finding: dict) -> str:
    value = str(finding.get("value", ""))
    return value.rsplit(":", 1)[0] if finding.get("type") == "ip_port" else value


def geo_for_findings(findings: list[dict], conn, analysis_id=None) -> dict[str, dict]:
    """Where each address among the findings is, without asking anyone.

    What was stored when the analysis was enriched is printed as it is. An
    address with nothing stored (lookups were skipped, or the analysis is
    older than this table) is read from the local GeoLite2 databases only.
    Building a report or an export never sends a DNS query or an HTTP request."""
    hosts = [_geo_host(f) for f in findings if f.get("type") in ("ip", "ip_port")]
    stored = PlagStore.get_geo(conn, analysis_id) if conn is not None and analysis_id else {}
    missing = [h for h in hosts if h not in stored]
    return {**PlagGeo.locate_many(missing, conn, network=False), **{h: stored[h] for h in hosts if h in stored}}


# The evidence column of the ATT&CK table is about two fifths of the page, in 7.6pt Courier.
ATTACK_WRAP_COLUMNS = 34


def _attack_rows(findings: list[dict]) -> list[dict]:
    """The ATT&CK matrix as the report prints it. The evidence is each finding's displayed value (defanged,
    made visible and, in a redacted copy, replaced by its token), wrapped to fit the column."""
    rows = PlagMitre.matrix([{**f, "value": f["display_value"]} for f in findings])
    for row in rows:
        row["label"] = PlagMitre.describe(row["technique"])
        row["evidence_wrapped"] = [_wrap_value(value, ATTACK_WRAP_COLUMNS) for value in row["evidence"]]
        row["more"] = row["count"] - len(row["evidence"])
    return rows


# The evidence column of the assessment's tables, in 7.6pt Courier.
ASSESSMENT_WRAP_COLUMNS = 52


def _evidence_lines(values, text: _Text, limit: int = 6) -> tuple[list[list[str]], int]:
    """Values as wrapped lines for a table cell, defanged or redacted like every other value, and how many more
    there were than the cell prints."""
    shown = [_wrap_value(text.inline(value), ASSESSMENT_WRAP_COLUMNS) for value in values[:limit]]
    return shown, max(0, len(values) - limit)


def _assessment_view(assessment: dict, conclusion: dict | None, text: _Text) -> dict:
    """The assessment as the report prints it: every value that came from the script goes through `text`."""
    behaviours = []
    for b in assessment["behaviours"]:
        lines, more = _evidence_lines(b["evidence"], text)
        behaviours.append({**b, "evidence_lines": lines, "evidence_more": more,
                           "techniques_described": [PlagMitre.describe(t) for t in b["techniques"]]})
    factors = []
    for f in assessment["score"]["factors"]:
        lines, more = _evidence_lines(f["evidence"], text)
        factors.append({**f, "evidence_lines": lines, "evidence_more": more})
    return {
        "label": assessment["label"],
        "chain": [{**stage, "how": text.inline(stage["how"])} for stage in assessment["chain"]],
        "chain_text": assessment["chain_text"],
        "behaviours": behaviours,
        "score": {**assessment["score"], "factors": factors},
        "unresolved": [{**u, "text": text.inline(u["text"])} for u in assessment["unresolved"]],
        "next_steps": [{**s, "type_label": TYPE_LABEL.get(s["type"], s["type"].replace("_", " ").title())}
                       for s in assessment["next_steps"]],
        "counts": assessment["conclusion"]["counts"],
        "triage_words": {status: label for status, label in PlagTriage.STATUSES},
        "conclusion": conclusion,
    }


def _resolved_row(name: str, value, text: _Text = _PLAIN) -> dict:
    """One row of the resolved-variables table.

    A resolved value can still be a stage rather than the payload - a list of
    character codes, or another Base64 blob. Decoding it here means the table
    shows what it holds instead of a wall of digits.
    """
    shown = text.inline(value)
    row = {
        "name": name,
        "value": shown,
        "value_parts": _wrap_value(shown, RESOLVED_WRAP_COLUMNS),
        "decoded": "",
        "decoded_parts": [],
        "decoded_how": "",
    }
    payload = PlagEncode.decode_payload(str(value))
    if payload:
        how, decoded_text = payload
        decoded = text.inline(decoded_text)
        row["decoded_how"] = how
        row["decoded"] = decoded
        row["decoded_parts"] = _wrap_value(decoded, RESOLVED_WRAP_COLUMNS)
    return row


def _severity_counts(findings: list[dict]) -> dict:
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        counts[f.get("severity", "info")] = counts.get(f.get("severity", "info"), 0) + 1
    return counts


def _triage_counts(findings: list[dict]) -> dict:
    counts = {"confirmed_threat": 0, "false_positive": 0, "unreviewed": 0, "unknown": 0}
    for f in findings:
        status = f.get("triage_status", "unreviewed")
        counts[status] = counts.get(status, 0) + 1
    return counts


CODE_WRAP_COLUMNS = 96


def _numbered_rows(value: str, transform=None, limit: int | None = None) -> tuple[list[dict], bool]:
    """Split into rows, hard-wrapping at a fixed column; stops at `limit` rows. Returns the rows and whether
    anything was left out.

    xhtml2pdf does not reliably break a long unbroken token, so an
    obfuscated one-liner would run off the page edge. Wrapping here
    guarantees it fits regardless of what the renderer supports.

    Nothing is numbered: an inline "12 | " gutter is what turns a wrapped
    one-liner into an unreadable wall, and the line numbers were never
    referenced from anywhere else in the report. `gutter` stays in the row
    shape (always empty) so the templates need no special-casing.

    `transform` (the redaction and defanging of an appendix) is applied to one line at a time and only to
    the lines that are printed, so a script of millions of characters costs what the limit allows.
    """
    rows: list[dict] = []
    cut = False
    # A line ends at "\r\n" or "\n" alike, as visible() reads it: a lone carriage return per line is not a character.
    for i, line in enumerate((value or "").replace("\r\n", "\n").split("\n")):
        if limit is not None and len(rows) >= limit:
            cut = True
            break
        if transform is not None:
            budget = None if limit is None else (limit - len(rows)) * CODE_WRAP_COLUMNS
            if budget is not None:
                # A value cut in half by the limit would not be recognised, so the line is read a little past it.
                reach = budget + PlagRedact.MAX_LENGTH
                cut = cut or len(line) > reach
                line = line[:reach]
            line = transform(line)
            if budget is not None:
                cut = cut or len(line) > budget
                line = line[:budget]
        line = PlagSanitize.visible(line)
        if not line:
            rows.append({"n": i + 1, "gutter": "", "text": ""})
            continue
        for offset in range(0, len(line), CODE_WRAP_COLUMNS):
            if limit is not None and len(rows) >= limit:
                cut = True
                break
            rows.append({
                "n": i + 1 if offset == 0 else "",
                "gutter": "",
                "text": line[offset:offset + CODE_WRAP_COLUMNS],
            })
    return rows, cut


def _numbered_lines(value: str) -> list[dict]:
    return _numbered_rows(value)[0]


# xhtml2pdf lays a block out in time that grows with the square of its length: 1,500 rows in one block took 19.8
# seconds, the same rows in blocks of 40 took 2.6. An appendix is therefore handed to the template as blocks.
CODE_BLOCK_ROWS = 40


def _blocks(rows: list[dict]) -> list[list[dict]]:
    return [rows[i:i + CODE_BLOCK_ROWS] for i in range(0, len(rows), CODE_BLOCK_ROWS)] or [[]]


def _row_count(value: str) -> int:
    """How many rows a text would take, counted without laying it out."""
    return sum(max(1, -(-len(line) // CODE_WRAP_COLUMNS)) for line in (value or "").replace("\r\n", "\n").split("\n"))


def _appendix(value: str, text: _Text) -> tuple[list[dict], dict | None]:
    """The rows of an appendix, and {"shown", "total"} when the limit left some out."""
    rows, cut = _numbered_rows(value, text.appendix, APPENDIX_LINES)
    return rows, ({"shown": len(rows), "total": _row_count(value)} if cut else None)


# Transforms are written "Pass N: ..." ("[layer 2] Pass N: ..." for a stage);
# anything else in pass_log is a caveat about the analysis, and counting it
# would present a caveat as a decode.
_TRANSFORM_RE = re.compile(r"^(?:\[layer \d+\] )?Pass ")


def _transform_entries(pass_log: list) -> list:
    return [e for e in pass_log if _TRANSFORM_RE.match(str(e))]


def _status_entries(pass_log: list) -> list:
    return [e for e in pass_log if not _TRANSFORM_RE.match(str(e))]


def layer_rows(layers: dict | None, findings: list, text: _Text = _PLAIN) -> list[dict]:
    """One row per layer for the report's Layers section; empty when the
    analysis has no stages (legacy pipeline, or nothing was handed off)."""
    if not layers or len(layers.get("artifacts") or []) < 2:
        return []
    counts: dict[str, int] = {}
    for f in findings:
        path = (f.get("layer") if isinstance(f, dict) else getattr(f, "layer", "")) or "1"
        counts[path] = counts.get(path, 0) + 1
    rows = []
    for art in layers["artifacts"]:
        how = art.get("edge") or "submitted input"
        if art.get("edge_detail"):
            how += f": {art['edge_detail']}"
        rows.append({
            "id": art["id"], "parent": art.get("parent_id") or "", "language": art["language"],
            "how": text.inline(how), "depth": art["depth"], "size": art["size"],
            "indicators": counts.get(art.get("layer_path", ""), 0),
            "flags": text.inline(", ".join(art.get("flags") or [])),
            "file": text.inline(PlagBinary.describe(art["binary"])) if art.get("binary", {}).get("label") else "",
        })
    return rows


def layer_notes(layers: dict | None, text: _Text = _PLAIN) -> list[str]:
    """Limits the layered run hit and what it left for review, in words."""
    if not layers:
        return []
    notes = [f"Limit reached ({hit['limit']}) in layer {hit['artifact_id']}: {hit['detail']}"
             for hit in layers.get("limits_hit") or []]
    if layers.get("needs_review"):
        notes.append(f"{len(layers['needs_review'])} transform(s) applied with moderate confidence; "
                     f"review them against the original")
    if layers.get("rejected"):
        notes.append(f"{len(layers['rejected'])} proposed transform(s) or stage(s) were rejected "
                     f"by a safety gate and left as written")
    return [text.inline(note) for note in notes]


def _source_line(analysis: dict) -> str:
    filename = analysis.get("filename") or "pasted-script"
    kind = analysis.get("source_kind")
    if kind is None:
        kind = "pasted" if filename == "pasted-script" else "file"
    return "Pasted script" if kind == "pasted" else f"File: {filename}"


def _rollups(rolled: dict[str, list[dict]], whole_types: set[str]) -> tuple[list[dict], dict | None]:
    """Roll-up tables for the findings that have no detail table, the biggest first. The findings of a type
    arrive most severe first. Returns the tables printed and what the table limit left out."""
    ordered = sorted(rolled.items(), key=lambda kv: -len(kv[1]))
    tables = []
    for kind, items in ordered[:ROLLUP_TABLES]:
        label = TYPE_LABEL.get(kind, kind.replace("_", " ").title())
        rows = items[:ROLLUP_ROWS]
        more_word = "" if kind in whole_types else "more "
        tables.append({"type": kind, "label": label, "count": len(items), "shown": len(rows),
                       "more": len(items) - len(rows), "rows": rows,
                       "title": f"{len(items):,} {more_word}{label} findings"})
    left = ordered[ROLLUP_TABLES:]
    omitted = {"count": sum(len(items) for _kind, items in left), "types": len(left)} if left else None
    return tables, omitted


def build_report_context(analysis: dict, analyst_name: str = "", utc_offset: float | None = None,
                          redact_iocs: bool = False, conn=None, exact_text: bool = False, redactor=None) -> dict:
    """Everything a report template prints. A combined report passes one `redactor` for all its analyses, so a value
    has the same token in each of them."""
    if utc_offset is None:
        utc_offset = PlagConfig.DEFAULT_UTC_OFFSET

    raw_findings = analysis.get("findings", [])
    if redact_iocs and redactor is None:
        redactor = PlagRedact.Redactor(raw_findings)
    text = _Text(redactor if redact_iocs else None, exact_text)
    findings = [_as_dict(f, i + 1, text) for i, f in enumerate(raw_findings)]
    # A verdict is true as of the moment the provider gave it; the report says when that was.
    for f in findings:
        for row in f["intel_display"]:
            if row.get("checked_at"):
                row["as_of"] = PlagMethod.moment_text(row["checked_at"], utc_offset)
        f["triage_when"] = PlagMethod.moment_text(f["triage_at"], utc_offset) if f.get("triage_at") else ""
    geo_map = geo_for_findings(findings, conn, analysis.get("id"))
    for f in findings:
        # The network block and the reverse name spell out where the address is, so a redacted copy leaves them out.
        f["geo_rows"] = ([{**row, "value": text.inline(row["value"])}
                          for row in PlagGeo.describe(geo_map.get(_geo_host(f)))
                          if text.redactor is None or row["label"] not in ("Network", "Reverse DNS")]
                         if f.get("type") in ("ip", "ip_port") else [])
    severity_counts = _severity_counts(findings)
    triage_counts = _triage_counts(findings)
    normalized = {**analysis, "findings": findings}

    # Thousands of detail tables are what made a report take minutes to lay out. The most severe findings get one;
    # the rest, and every finding of a type with very many, are rows of roll-up tables.
    type_counts: dict[str, int] = {}
    for f in findings:
        type_counts[f["type"]] = type_counts.get(f["type"], 0) + 1
    whole_types = {kind for kind, n in type_counts.items() if n > ROLLUP_THRESHOLD}
    rank = {severity: i for i, severity in enumerate(SEVERITY_ORDER)}
    by_severity = sorted(findings, key=lambda f: (rank.get(f.get("severity"), len(rank)), f["n"]))
    detail_numbers = {f["n"] for f in [f for f in by_severity if f["type"] not in whole_types][:DETAIL_TABLES]}
    detailed = [f for f in findings if f["n"] in detail_numbers]
    rolled: dict[str, list[dict]] = {}
    for f in by_severity:
        if f["n"] not in detail_numbers:
            rolled.setdefault(f["type"], []).append(f)
    rollups, rollup_omitted = _rollups(rolled, whole_types)
    glance_rows = detailed

    # Note: not called "items" - Jinja would resolve `group.items` to the
    # dict's built-in method rather than this key.
    grouped = [
        {"severity": sev, "label": SEVERITY_LABEL[sev],
         "entries": [f for f in detailed if f.get("severity") == sev]}
        for sev in SEVERITY_ORDER
    ]
    grouped = [g for g in grouped if g["entries"]]

    original_text = analysis.get("original") or ""
    # The hash of the bytes that arrived (PlagEvidence). A row stored before that was recorded only has
    # its text, and the report says the hash is the text's.
    input_evidence = analysis.get("evidence") if (analysis.get("evidence") or {}).get("sha256") else None
    original_sha256 = (input_evidence["sha256"] if input_evidence
                       else hashlib.sha256(original_text.encode("utf-8", "replace")).hexdigest())

    generated = datetime.now(timezone.utc) + timedelta(hours=utc_offset)
    tz_label = PlagConfig.format_utc_offset(utc_offset)
    # e.g. "08 August 2026 - 11:17:47 (UTC+7)"
    generated_display = f"{generated.strftime('%d %B %Y, %H:%M:%S')} ({tz_label})"
    generated_date = generated.strftime("%d %B %Y")
    generated_time = f"{generated.strftime('%H:%M:%S')} ({tz_label})"

    # Resolved values usually contain the payload's real IOCs, so they get
    # the same defanging treatment as the findings table.
    resolved_vars = analysis.get("resolved_vars") or {}
    resolved_display = [_resolved_row(name, value, text) for name, value in list(resolved_vars.items())[:RESOLVED_ROWS]]
    rows = layer_rows(analysis.get("layers"), findings, text)
    attack_rows = _attack_rows(findings)
    method = PlagMethod.facts(normalized, utc_offset)
    method["limits_hit"] = [text.inline(note) for note in method["limits_hit"]]
    conclusion = _conclusion(analysis, utc_offset, text)
    assessment = _assessment_view(PlagAssessment.assess(normalized), conclusion, text)

    original_rows, original_cut = _appendix(original_text, text)
    deobfuscated_source = analysis.get("deobfuscated_raw") or analysis.get("deobfuscated", "")
    raw_rows, raw_cut = _appendix(deobfuscated_source, text)
    appendix_truncated = {key: cut for key, cut in (("original", original_cut), ("deobfuscated", raw_cut)) if cut}

    return {
        "layer_rows": rows,
        "conclusion": conclusion,
        "assessment": assessment,
        "attack_rows": attack_rows,
        "method": method,
        "layer_notes": layer_notes(analysis.get("layers"), text) if rows else [],
        "analysis": normalized,
        "grouped_findings": grouped,
        "rollups": rollups,
        "rollup_omitted": rollup_omitted,
        "glance_rows": glance_rows,
        "glance_not_listed": len(findings) - len(glance_rows),
        "redact_iocs": redact_iocs,
        "exact_text": exact_text,
        "appendix_truncated": appendix_truncated,
        "generated_at": generated_display,
        "generated_date": generated_date,
        "generated_time": generated_time,
        "generated_tz": tz_label,
        "watermark_data_uri": PlagWatermark.watermark_data_uri(),
        "tagline": TAGLINE,
        "source_line": text.inline(_source_line(analysis)),
        "counts": severity_counts,
        "triage_counts": triage_counts,
        "total_findings": len(findings),
        "original_sha256": original_sha256,
        "input_evidence": input_evidence,
        "hash_basis": PlagEvidence.label(input_evidence),
        "original_lines": original_rows,
        "original_blocks": _blocks(original_rows),
        "deobfuscated_raw_blocks": _blocks(raw_rows),
        # Appendix A's own text is the unformatted one; this is the formatted version, kept for callers that ask.
        "deobfuscated_lines": _numbered_rows(analysis.get("deobfuscated", ""), text.appendix, APPENDIX_LINES)[0],
        "deobfuscated_raw_lines": raw_rows,
        "toc": _toc(bool(grouped) or bool(rollups), bool(rows), bool(attack_rows)),
        "resolved_vars": resolved_vars,
        "resolved_display": resolved_display,
        "resolved_total": len(resolved_vars),
        "pass_log_display": [
            {"entry": text.inline(entry), "why": text.plain(PlagExplain.explain(entry))}
            for entry in _transform_entries(analysis.get("pass_log", []))
        ],
        "analysis_notes": [text.inline(note) for note in _status_entries(analysis.get("pass_log", []))],
        "severity_chart": PlagCharts.severity_bar_chart(severity_counts) if findings else None,
        "triage_chart": PlagCharts.triage_pie_chart(triage_counts) if findings else None,
        "logo_data_uri": _logo_data_uri(),
        "analyst_name": analyst_name,
    }


# Rows of the table of what the files of a batch share: the table costs a few milliseconds a row to print.
CROSS_FILE_ROWS = 300
# A rule's name and the hash of the file itself are about one file by nature.
_PER_FILE_TYPES = frozenset({"signature", "sample_hash"})


def cross_file_rows(analyses: list[dict]) -> list[dict]:
    """What several files of a batch have in common: [{type, value, severity, seen_in, of, files}] for each value that
    is in more than one of them, the most shared first. Values compare without regard to case, and a finding the
    analyst marked as a false positive is not counted."""
    seen: dict[tuple, dict] = {}
    rank = {severity: i for i, severity in enumerate(SEVERITY_ORDER)}
    for analysis in analyses:
        name = str(analysis.get("filename") or f"analysis {analysis.get('id')}")
        for finding in analysis.get("findings") or []:
            get = finding.get if isinstance(finding, dict) else lambda key, default=None, finding=finding: getattr(finding, key, default)
            kind, value = get("type", ""), str(get("value", ""))
            if kind in _PER_FILE_TYPES or get("triage_status") == "false_positive":
                continue
            entry = seen.setdefault((kind, value.lower()), {"type": kind, "value": value, "files": [],
                                                           "severity": get("severity", "info")})
            if name not in entry["files"]:
                entry["files"].append(name)
            if rank.get(get("severity"), 9) < rank.get(entry["severity"], 9):
                entry["severity"] = get("severity")
    rows = [{**entry, "seen_in": len(entry["files"]), "of": len(analyses)} for entry in seen.values()
            if len(entry["files"]) > 1]
    rows.sort(key=lambda r: (-r["seen_in"], r["type"], r["value"].lower()))
    return rows


def redaction_key(analysis: dict) -> dict[str, str]:
    """Token -> the value it stands for, for the redacted copy of this analysis. It is the analyst's to keep and is
    never part of a report."""
    return PlagRedact.Redactor(analysis.get("findings", [])).key()


# Body sections in template order. `heading` is what _locate_sections matches
# in the rendered PDF, so it must track the templates' heading text.
_SECTIONS = [
    ("summary", "Analysis Summary", "Analysis Summary"),
    ("assessment", "Assessment", "Assessment"),
    ("indicators", "Indicators at a glance", "Indicators at a glance"),
    ("attack", "MITRE ATT&CK techniques observed", "MITRE ATT&CK techniques"),
    ("details", "Finding details", "Finding details"),
    ("deobfuscation", "Deobfuscation", "Deobfuscation"),
    ("layers", "Layers of the input", "Layers"),
    ("method", "Method and limits", "Method and limits"),
    ("appendix-a", "Appendix A", "Appendix A: Deobfuscated script"),
    ("appendix-b", "Appendix B", "Appendix B: Original input"),
]


def _sections_for(has_grouped_findings: bool, has_layers: bool = False, has_attack: bool = False):
    """Finding details only exists when there is something to detail, Layers only when the input held more
    than one, and the ATT&CK table only when a finding maps to a technique."""
    present = {"details": has_grouped_findings, "layers": has_layers, "attack": has_attack}
    return [s for s in _SECTIONS if present.get(s[0], True)]


def _toc(has_grouped_findings: bool, has_layers: bool = False, has_attack: bool = False) -> list[dict]:
    """Contents entries for a single-analysis report."""
    return [
        {
            "anchor": f"sec-{slug}", "heading": heading, "title": title,
            "number": str(i), "level": 1,
        }
        for i, (slug, heading, title) in enumerate(_sections_for(has_grouped_findings, has_layers, has_attack), 1)
    ]


def _combined_toc(sections: list[dict], has_cross: bool = False) -> list[dict]:
    """Contents for a combined report: each analysis, then its own sections.

    Headings repeat across analyses, which is fine - _locate_sections only ever
    searches forward, so the second "Finding details" resolves to the second
    analysis.
    """
    entries: list[dict] = []
    if has_cross:
        # What the files share comes first, before any of them: it is the overview of the batch.
        entries.append({"anchor": "sec-cross", "heading": "Indicators across files",
                        "title": "Indicators across files", "number": "", "level": 1})
    for i, section in enumerate(sections, 1):
        entries.append({
            "anchor": f"sec-{i}",
            # Matches the analysis' <h1> in the body.
            "heading": f"{i}. {section['source_line']}",
            "title": section["source_line"],
            "number": str(i), "level": 1,
        })
        # No "Analysis Summary" sub-entry: in a combined report the analysis heading
        # is the summary, so the entry would point at nothing.
        subs = [s for s in _sections_for(bool(section.get("grouped_findings")) or bool(section.get("rollups")),
                                         bool(section.get("layer_rows")), bool(section.get("attack_rows")))
                if s[0] != "summary"]
        for j, (slug, heading, title) in enumerate(subs, 1):
            entries.append({
                "anchor": f"sec-{i}-{slug}", "heading": heading, "title": title,
                "number": f"{i}.{j}", "level": 2,
            })
    return entries


def render_html(analysis: dict, analyst_name: str = "", utc_offset: float | None = None,
                 redact_iocs: bool = False, conn=None, exact_text: bool = False) -> str:
    template = _env.get_template("report.html")
    return template.render(**build_report_context(analysis, analyst_name, utc_offset, redact_iocs, conn, exact_text))


def render_html_export(analysis: dict, analyst_name: str = "", utc_offset: float | None = None,
                        redact_iocs: bool = False, conn=None, exact_text: bool = False) -> str:
    """The report as one self-contained HTML file: its styles, logo and watermark are inside it, it loads nothing
    and runs nothing, and a browser can read it without the PDF machinery."""
    template = _env.get_template("report.html")
    context = build_report_context(analysis, analyst_name, utc_offset, redact_iocs, conn, exact_text)
    return template.render(web=True, **context)


def render_combined_pdf(analyses: list[dict], analyst_name: str = "",
                         utc_offset: float | None = None, redact_iocs: bool = False,
                         conn=None, exact_text: bool = False) -> bytes:
    """One document covering several analyses - a shared cover and contents,
    then each analysis in full. Used when a batch is submitted and the
    analyst wants a single artefact to hand over."""
    if not analyses:
        raise ValueError("No analyses to combine")
    left_out = max(0, len(analyses) - COMBINED_MAX_ANALYSES)
    analyses = analyses[:COMBINED_MAX_ANALYSES]

    redactor = PlagRedact.Redactor([f for a in analyses for f in a.get("findings") or []]) if redact_iocs else None
    sections = [
        build_report_context(a, analyst_name, utc_offset, redact_iocs, conn, exact_text, redactor) for a in analyses
    ]
    text = _Text(redactor, exact_text)
    shared = cross_file_rows(analyses)
    cross_rows = [{**row, "type_label": TYPE_LABEL.get(row["type"], row["type"].replace("_", " ").title()),
                   "value_parts": _wrap_value(_display_value(row["type"], row["value"], redactor), 40),
                   "files_text": text.inline(", ".join(row["files"]))} for row in shared[:CROSS_FILE_ROWS]]
    totals = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for section in sections:
        for key in totals:
            totals[key] += section["counts"][key]

    first = sections[0]
    context = {
        "sections": sections,
        "toc": _combined_toc(sections, bool(cross_rows)),
        "cross_rows": cross_rows,
        "cross_more": max(0, len(shared) - len(cross_rows)),
        "counts": totals,
        "total_findings": sum(s["total_findings"] for s in sections),
        "generated_at": first["generated_at"],
        "generated_date": first["generated_date"],
        "generated_time": first["generated_time"],
        "logo_data_uri": _logo_data_uri(),
        "watermark_data_uri": PlagWatermark.watermark_data_uri(),
        "analyst_name": analyst_name,
        "tagline": TAGLINE,
        "redact_iocs": redact_iocs,
        "exact_text": exact_text,
        "included": len(analyses),
        "left_out": left_out,
    }
    ids = [a.get("id") for a in analyses if a.get("id")]
    label = ", ".join(str(i) for i in ids[:4]) + (" +" if len(ids) > 4 else "")
    return _render_split("report_combined.html", context, "combined PDF report",
                         title=f"Plaguards Report {label}" if ids else "Plaguards Report")


def render_pdf(analysis: dict, analyst_name: str = "", utc_offset: float | None = None,
                redact_iocs: bool = False, conn=None, exact_text: bool = False) -> bytes:
    context = build_report_context(analysis, analyst_name, utc_offset, redact_iocs, conn, exact_text)
    analysis_id = analysis.get("id")
    title = f"Plaguards Report {analysis_id}" if analysis_id else "Plaguards Report"
    return _render_split("report.html", context, "PDF report", title=title)


# One render of a given analysis at a time: a second request waits for the first and is served its result.
_RENDER_LOCKS: dict[int, threading.Lock] = {}
_RENDER_LOCKS_GUARD = threading.Lock()


def _render_lock(analysis_id: int) -> threading.Lock:
    with _RENDER_LOCKS_GUARD:
        return _RENDER_LOCKS.setdefault(analysis_id, threading.Lock())


def _render_key(analysis: dict, geo: dict, options: dict) -> str:
    """What a render depends on: the analysis as stored (findings, triage, notes, lookups), where the addresses
    are, the options, the template version and the tool version."""
    material = json.dumps({"render": RENDER_VERSION, "tool": __version__, "analysis": analysis, "geo": geo,
                           "options": options}, sort_keys=True, default=str)
    return hashlib.sha256(material.encode("utf-8", "replace")).hexdigest()


def cached_pdf(conn, analysis_id: int, analyst_name: str | None = None, utc_offset: float | None = None,
               redact_iocs: bool = False, exact_text: bool = False) -> bytes | None:
    """The PDF of a stored analysis: the render made before when nothing it depends on has changed, else a new
    one, kept. None when there is no such analysis. Asked for together, one analysis is laid out once."""
    analysis = PlagStore.get_analysis(conn, analysis_id)
    if analysis is None:
        return None
    if analyst_name is None:
        analyst_name = PlagConfig.get_analyst_name(conn)
    if utc_offset is None:
        utc_offset = PlagConfig.get_utc_offset(conn)
    key = _render_key(analysis, PlagStore.get_geo(conn, analysis_id),
                      {"analyst": analyst_name, "offset": utc_offset, "redact": redact_iocs, "exact": exact_text})
    with _render_lock(analysis_id):
        cached = PlagStore.get_cached_report(conn, key)
        if cached is not None:
            return cached
        pdf = render_pdf(analysis, analyst_name, utc_offset, redact_iocs, conn, exact_text)
        PlagStore.put_cached_report(conn, key, analysis_id, pdf)
        return pdf


def _render_one(template_name: str, context: dict, part: str, what: str) -> bytes:
    """Render one half of a report to PDF bytes."""
    html = _env.get_template(template_name).render(part=part, **context)
    buf = io.BytesIO()
    result = pisa.CreatePDF(src=html, dest=buf)
    if result.err:
        raise RuntimeError(f"Failed to render {what} ({part} matter)")
    return buf.getvalue()


def _render_split(template_name: str, context: dict, what: str,
                   title: str = "Plaguards Report") -> bytes:
    """Render the front matter and the body as separate documents, then join
    them.

    xhtml2pdf offers no way to offset or restart <pdf:pagenumber>, so a
    single-pass render would number the cover and contents. Rendering the body
    on its own makes its first page genuinely page 1, and the front matter is
    simply prepended - which is what "page numbers start after the contents"
    means in the finished file.

    The body goes first so the contents can carry real page numbers: the body
    is what defines them, and it does not depend on the front matter at all.
    """
    body = _render_one(template_name, context, "body", what)
    toc = context.get("toc") or []
    body_index = _locate_sections(_page_texts(body), toc)
    # strict: _locate_sections returns one index per contents entry. A
    # mismatch would silently shift every page number that follows it.
    for entry, index in zip(toc, body_index, strict=True):
        # Body page 0 prints as "Page 1", so the contents quote index + 1.
        entry["page"] = "" if index is None else str(index + 1)

    front = _render_one(template_name, context, "front", what)
    front_pages = len(pypdf.PdfReader(io.BytesIO(front)).pages)

    writer = pypdf.PdfWriter()
    for chunk in (front, body):
        writer.append(io.BytesIO(chunk))
    _link_contents(writer, front_pages, body_index)
    # Browsers and PDF readers name the window from /Title, so a report opened
    # straight from a URL is not called after the last path segment.
    writer.add_metadata({"/Title": title, "/Producer": "PlaguardsV2",
                         "/Creator": "PlaguardsV2"})

    out = io.BytesIO()
    writer.write(out)
    writer.close()
    return out.getvalue()


def _page_texts(pdf: bytes) -> list[str]:
    """The text of every page, used only to find where each section starts.

    pdfium reads a long report about eight times faster than pypdf, which
    was close to a tenth of every render; pypdf remains the fallback.
    """
    try:
        import pypdfium2
    except ImportError:
        pypdfium2 = None
    if pypdfium2 is not None:
        doc = pypdfium2.PdfDocument(pdf)
        texts = []
        try:
            for i in range(len(doc)):
                page = doc[i]
                textpage = page.get_textpage()
                texts.append(textpage.get_text_range())
                textpage.close()
                page.close()
        finally:
            doc.close()
        return texts
    return [p.extract_text() or "" for p in pypdf.PdfReader(io.BytesIO(pdf)).pages]


def _locate_sections(page_texts: list[str], toc: list[dict]) -> list[int | None]:
    """Body page index for each contents entry, in document order.

    The search moves forward only. Headings repeat in a combined report - every
    analysis has its own "Finding details" - so position, not just text, is what
    identifies a section.
    """
    found: list[int | None] = []
    cursor = 0
    for entry in toc:
        heading = entry["heading"]
        hit = None
        for i in range(cursor, len(page_texts)):
            # Anchored to a line start so a heading word appearing inside quoted
            # script text in an appendix cannot win the match.
            if any(line.strip().startswith(heading)
                   for line in page_texts[i].splitlines()):
                hit = i
                break
        found.append(hit)
        if hit is not None:
            cursor = hit
    return found


def _link_contents(writer, front_pages: int, body_index: list) -> None:
    """Point the Contents entries at the body pages they name.

    The two halves are rendered separately, so the links the renderer emitted
    on the Contents page resolve to placeholder anchors in the front matter.
    Their rectangles are already in the right places though, so re-aiming the
    destinations is enough - and cheaper than laying the links out by hand.

    Best-effort: if the shape of the document is not what we expect, the links
    are left pointing at the front matter rather than somewhere wrong.
    """
    if not body_index:
        return

    annots = []
    for page in writer.pages[:front_pages]:
        for ref in page.get("/Annots") or []:
            obj = ref.get_object()
            if obj.get("/Subtype") == "/Link" and "/Dest" in obj:
                annots.append(obj)
    if len(annots) != len(body_index):
        return

    for annot, index in zip(annots, body_index, strict=True):
        if index is None:
            continue
        target = front_pages + index
        annot[pypdf.generic.NameObject("/Dest")] = pypdf.generic.ArrayObject([
            writer.pages[target].indirect_reference,
            pypdf.generic.NameObject("/XYZ"),
            pypdf.generic.NullObject(),
            pypdf.generic.NullObject(),
            pypdf.generic.NullObject(),
        ])
