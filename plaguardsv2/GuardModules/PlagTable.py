"""Findings as a spreadsheet.

A PDF is for reading; a table is for pivoting, sorting and pasting into a
ticket. Same data as the report - every finding with its severity, MITRE
mapping, threat-intel verdict and analyst decision - plus the geolocation
columns for any address, in the spirit of HolmesGeo's enriched output.

CSV is written with the standard library. XLSX needs openpyxl and is simply
unavailable if it is not installed, rather than being a hard dependency.
"""
from __future__ import annotations

import csv
import hashlib
import io

from . import (
    PlagAssessment,
    PlagEvidence,
    PlagGeo,
    PlagGrep,
    PlagMethod,
    PlagMitre,
    PlagTriage,
    PlagVerdict,
)

COLUMNS = [
    ("n", "#"),
    ("severity", "Severity"),
    ("type", "Type"),
    ("value", "Value"),
    ("defanged_value", "Value (defanged)"),
    ("mitre", "MITRE ATT&CK"),
    ("description", "What it means"),
    ("intel_verdict", "Threat intel"),
    ("intel_detail", "Threat intel detail"),
    ("triage_status", "Analyst verdict"),
    ("triage_note", "Analyst note"),
    ("triage_by", "Decided by"),
    ("triage_at", "Decided at"),
    ("context", "Seen in context"),
    # HolmesGeo-style enrichment, populated for addresses only.
    ("geo_category", "IP category"),
    ("geo_city", "City"),
    ("geo_region", "Region"),
    ("geo_region_code", "Region code"),
    ("geo_postal_code", "Postal code"),
    ("geo_latitude", "City latitude"),
    ("geo_longitude", "City longitude"),
    # Pivoting on a coordinate without this column invites treating a
    # country-level guess as a street address.
    ("geo_accuracy_radius", "Accuracy radius (km)"),
    ("geo_time_zone", "Time zone"),
    ("geo_country", "Country"),
    ("geo_country_code", "Country code"),
    ("geo_registered_country", "Registered country"),
    ("geo_continent", "Continent"),
    ("geo_asn", "ASN number"),
    ("geo_organization", "ASN organization"),
    ("geo_network", "Network"),
    ("geo_network_flags", "Network type"),
    ("geo_reverse_dns", "Reverse DNS"),
]

MAX_CELL = 2000

# Leads that make a spreadsheet treat a cell as a formula. Every value here
# came out of a sample the analyst believes is hostile (CWE-1236).
_FORMULA_LEAD = ("=", "+", "-", "@", "\t", "\r")


def _is_number(value: str) -> bool:
    try:
        float(value)
    except (TypeError, ValueError):
        return False
    return True


def _csv_safe(value):
    """Neutralise a formula lead for CSV, where there is no cell type to set.

    A leading apostrophe is the only portable way to say "this is text" in a
    CSV, so it is added - but never to a genuine number, or every negative
    longitude in the geolocation columns would stop being a number.
    """
    if not isinstance(value, str) or not value.startswith(_FORMULA_LEAD):
        return value
    return value if _is_number(value) else "'" + value


def _intel_summary(intel: dict) -> tuple[str, str]:
    """The headline the report prints for the same finding (PlagVerdict), and who said what."""
    scored = {
        source: result for source, result in (intel or {}).items()
        if source != "scope" and result.get("verdict") != "not_checked"
    }
    headline = PlagVerdict.summarise(intel)["verdict"]
    detail = "; ".join(
        f"{source}: {result.get('verdict', '')}"
        + (f" ({result['detail']})" if result.get("detail") else "")
        for source, result in sorted(scored.items())
    )
    return headline.replace("_", " "), detail


def build_rows(analysis: dict, geo: dict | None = None, utc_offset: float = 0.0) -> list[dict]:
    """One row per finding, with geolocation filled in for addresses. Times are printed at `utc_offset`."""
    # The report's own labels, so a ticket and the PDF name a finding the same way.
    from .PlagReport import TYPE_LABEL

    geo = geo or {}
    rows = []
    for index, finding in enumerate(analysis.get("findings") or [], 1):
        get = finding.get if isinstance(finding, dict) \
            else lambda k, d=None, finding=finding: getattr(finding, k, d)
        value = str(get("value", "") or "")
        ftype = get("type", "") or ""
        verdict, detail = _intel_summary(get("intel", {}) or {})

        # Every geolocation column exists on every row, even for a finding
        # that is not an address, so the table stays rectangular.
        row = {f"geo_{field}": "" for field in PlagGeo.FIELDS if field != "ip"}
        row.update({
            "n": index,
            "severity": (get("severity", "") or "").capitalize(),
            "type": TYPE_LABEL.get(ftype, ftype.replace("_", " ").capitalize()),
            "value": value,
            "defanged_value": PlagGrep.defang(value, ftype),
            "mitre": "; ".join(PlagMitre.describe(t) for t in (get("mitre") or [])),
            "description": get("description", "") or "",
            "intel_verdict": verdict,
            "intel_detail": detail,
            "triage_status": PlagTriage.label(get("triage_status", "unreviewed")),
            "triage_note": (get("triage_note", "") or "")[:MAX_CELL],
            "triage_by": get("triage_by", "") or "",
            "triage_at": PlagMethod.moment_text(get("triage_at"), utc_offset) if get("triage_at") else "",
            "context": (get("context", "") or "")[:MAX_CELL],
        })

        host = value.rsplit(":", 1)[0] if ftype == "ip_port" else value
        record = geo.get(host)
        if record:
            for field in PlagGeo.FIELDS:
                if field == "ip":
                    continue
                row[f"geo_{field}"] = record.get(field, "")
        rows.append(row)
    return rows


def to_csv(rows: list[dict]) -> bytes:
    buf = io.StringIO(newline="")
    writer = csv.writer(buf)
    writer.writerow([label for _key, label in COLUMNS])
    for row in rows:
        writer.writerow([_csv_safe(row.get(key, "")) for key, _label in COLUMNS])
    # BOM so Excel opens a UTF-8 CSV without mangling non-ASCII values.
    return b"\xef\xbb\xbf" + buf.getvalue().encode("utf-8")


def xlsx_available() -> bool:
    try:
        import openpyxl  # noqa: F401
    except ImportError:
        return False
    return True


LAYER_COLUMNS = [
    ("id", "Layer"), ("parent", "From layer"), ("language", "Language"),
    ("how", "How it was reached"), ("depth", "Depth"), ("size", "Size (bytes)"),
    ("indicators", "Indicators"), ("flags", "Flags"), ("file", "File"),
]


INTEL_COLUMNS = [
    ("type", "Type"), ("value", "Value"), ("provider", "Provider"), ("verdict", "Verdict"), ("detail", "Detail"),
    ("checked_at", "Checked at"), ("raw", "Value (raw)"),
]
ATTACK_COLUMNS = [
    ("tactic", "Tactic"), ("technique", "Technique"), ("name", "Name"), ("count", "Findings"), ("evidence", "Evidence"),
]
TRANSFORM_COLUMNS = [
    ("layer", "Layer"), ("pass", "Pass"), ("kind", "Kind"), ("name", "Name"), ("detail", "Detail"),
    ("confidence", "Confidence"), ("before", "Before"), ("after", "After"),
]


def _get(item, name, default=None):
    return item.get(name, default) if isinstance(item, dict) else getattr(item, name, default)


def summary_pairs(analysis: dict, utc_offset: float = 0.0) -> list[tuple[str, object]]:
    """The Summary sheet: what the analysis is, as label and value."""
    evidence = analysis.get("evidence") or {}
    findings = analysis.get("findings") or []
    original = analysis.get("original") or ""
    method = PlagMethod.facts(analysis, utc_offset)
    assessment = PlagAssessment.assess(analysis)
    counts = {level: sum(1 for f in findings if _get(f, "severity") == level) for level in ("high", "medium", "low", "info")}
    score = assessment["score"]
    return [
        ("File", analysis.get("filename") or "pasted-script"),
        ("Analysis ID", analysis.get("id")),
        ("SHA-256", evidence.get("sha256") or hashlib.sha256(original.encode("utf-8", "replace")).hexdigest()),
        ("SHA-1", evidence.get("sha1") or ""),
        ("MD5", evidence.get("md5") or ""),
        ("Size (bytes)", evidence.get("size_bytes")),
        ("Encoding", evidence.get("encoding") or ""),
        ("Hash is of", PlagEvidence.label(evidence or None)),
        ("Pipeline", method["pipeline"]),
        ("Tool version", method["tool_version"]),
        ("Rule pack", method["rules_version"]),
        ("Lookups", method["intel_mode"]),
        ("Findings", len(findings)),
        ("High", counts["high"]), ("Medium", counts["medium"]), ("Low", counts["low"]), ("Info", counts["info"]),
        ("Score", f"{score['value']} of {score['scale']} ({score['band']})"),
        ("Stages", assessment["chain_text"]),
        ("Analyst conclusion", assessment["conclusion"]["note"]),
        ("Canonical JSON SHA-256", method["canonical_sha256"]),
        ("Note", assessment["label"]),
    ]


def intel_rows(analysis: dict, utc_offset: float = 0.0) -> list[dict]:
    """The Intel sheet: one row for each indicator and provider that was asked, values defanged."""
    from .PlagReport import TYPE_LABEL

    rows = []
    for finding in analysis.get("findings") or []:
        kind, value = _get(finding, "type", ""), str(_get(finding, "value", ""))
        for source, result in sorted((_get(finding, "intel") or {}).items()):
            if source == "scope":
                continue
            rows.append({
                "type": TYPE_LABEL.get(kind, kind), "value": PlagGrep.defang(value, kind), "provider": source,
                "verdict": result.get("verdict", ""), "detail": PlagGrep.defang_text(result.get("detail") or ""),
                "checked_at": PlagMethod.moment_text(result["checked_at"], utc_offset) if result.get("checked_at") else "",
                "raw": value})
    return rows


def attack_rows(analysis: dict) -> list[dict]:
    """The ATT&CK sheet: the matrix of the report, evidence defanged."""
    shown = [{**f, "value": PlagGrep.defang(str(f["value"]), f.get("type"))} if isinstance(f, dict)
             else {"mitre": f.mitre, "value": PlagGrep.defang(f.value, f.type), "triage_status": getattr(f, "triage_status", "")}
             for f in analysis.get("findings") or []]
    return [{"tactic": row["tactic"], "technique": row["technique"], "name": row["name"], "count": row["count"],
             "evidence": "; ".join(row["evidence"])} for row in PlagMitre.matrix(shown)]


def transform_rows(analysis: dict) -> list[dict]:
    """The Transforms sheet: each step that changed the text, with a preview of before and after (defanged)."""
    layers = analysis.get("layers") or {}
    paths = {a["id"]: a.get("layer_path", str(a["id"])) for a in layers.get("artifacts") or []}
    if layers.get("transforms"):
        return [{"layer": paths.get(t["artifact_id"], t["artifact_id"]), "pass": t.get("pass_id", ""), "kind": t.get("kind", ""),
                 "name": t.get("name", ""), "detail": PlagGrep.defang_text(str(t.get("detail") or "")),
                 "confidence": t.get("confidence", ""), "before": PlagGrep.defang_text(str(t.get("before_preview") or "")),
                 "after": PlagGrep.defang_text(str(t.get("after_preview") or ""))} for t in layers["transforms"]]
    # An analysis made with the legacy pipeline has only the log of what each pass did.
    return [{"layer": "1", "pass": "", "kind": "", "name": "", "detail": PlagGrep.defang_text(str(entry)),
             "confidence": "", "before": "", "after": ""}
            for entry in analysis.get("pass_log") or [] if str(entry).startswith(("Pass ", "[layer "))]


def to_xlsx(rows: list[dict], title: str = "Findings", layers: list[dict] | None = None,
            extra: dict | None = None) -> bytes:
    """The same table as a real spreadsheet - frozen header, filters, widths.
    `layers` (PlagReport.layer_rows) adds a Layers sheet for a layered analysis. `extra` adds the sheets of an
    analysis: {"summary": pairs, "intel": rows, "attack": rows, "transforms": rows}, the Summary first."""
    import openpyxl
    from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    def cell_text(value):
        # XML 1.0 forbids most control characters; a sample's text can carry them.
        return ILLEGAL_CHARACTERS_RE.sub("\ufffd", value) if isinstance(value, str) else value

    def put(sheet, row, column, value, wrap=False):
        value = cell_text(value)
        cell = sheet.cell(row=row, column=column, value=value)
        # openpyxl types a leading "=" as a formula, which Excel then evaluates. Pinning to text keeps the
        # value byte-for-byte.
        if isinstance(value, str) and value.startswith(_FORMULA_LEAD):
            cell.data_type = "s"
        cell.alignment = Alignment(vertical="top", wrap_text=wrap)
        return cell

    header_font = Font(bold=True, color="FFFFFF")
    header_fill = PatternFill("solid", start_color="0D1A2B")

    def table_sheet(book, name, columns, data, widths=None, wrap=()):
        sheet = book.create_sheet(name[:31])
        for column, (_key, label) in enumerate(columns, 1):
            cell = sheet.cell(row=1, column=column, value=label)
            cell.font = header_font
            cell.fill = header_fill
        for r, record in enumerate(data, 2):
            for c, (key, _label) in enumerate(columns, 1):
                put(sheet, r, c, record.get(key, ""), wrap=key in wrap)
        for column, (key, label) in enumerate(columns, 1):
            sheet.column_dimensions[get_column_letter(column)].width = (widths or {}).get(key, max(12, len(label) + 2))
        sheet.freeze_panes = "A2"
        sheet.auto_filter.ref = f"A1:{get_column_letter(len(columns))}{max(1, len(data) + 1)}"
        return sheet

    book = openpyxl.Workbook()
    sheet = book.active
    sheet.title = title[:31] or "Findings"

    if extra and extra.get("summary"):
        summary = book.create_sheet("Summary", 0)
        for r, (label, value) in enumerate(extra["summary"], 1):
            put(summary, r, 1, label).font = Font(bold=True)
            put(summary, r, 2, value, wrap=True)
        summary.column_dimensions["A"].width = 26
        summary.column_dimensions["B"].width = 90

    for column, (_key, label) in enumerate(COLUMNS, 1):
        cell = sheet.cell(row=1, column=column, value=label)
        cell.font = header_font
        cell.fill = header_fill
        cell.alignment = Alignment(vertical="center")

    severity_fill = {
        "high": PatternFill("solid", start_color="F6DBE0"),
        "medium": PatternFill("solid", start_color="FBEED3"),
        "low": PatternFill("solid", start_color="D9EFE2"),
        "info": PatternFill("solid", start_color="E6E9F0"),
    }
    for r, row in enumerate(rows, 2):
        for c, (key, _label) in enumerate(COLUMNS, 1):
            put(sheet, r, c, row.get(key, ""), wrap=(key == "context"))
        fill = severity_fill.get(str(row.get("severity", "")).lower())
        if fill:
            sheet.cell(row=r, column=2).fill = fill

    widths = {"value": 38, "defanged_value": 38, "mitre": 34, "description": 44,
              "intel_detail": 44, "context": 52, "triage_note": 40}
    for column, (key, label) in enumerate(COLUMNS, 1):
        sheet.column_dimensions[get_column_letter(column)].width = widths.get(key, max(12, len(label) + 2))

    sheet.freeze_panes = "A2"
    sheet.auto_filter.ref = f"A1:{get_column_letter(len(COLUMNS))}{max(1, len(rows) + 1)}"

    if extra:
        table_sheet(book, "Intel", INTEL_COLUMNS, extra.get("intel") or [], {"value": 40, "detail": 44, "raw": 40})
        table_sheet(book, "ATT&CK", ATTACK_COLUMNS, extra.get("attack") or [], {"technique": 14, "name": 46, "evidence": 70})
        table_sheet(book, "Transforms", TRANSFORM_COLUMNS, extra.get("transforms") or [],
                    {"detail": 50, "before": 50, "after": 50})

    if layers:
        extra_sheet = book.create_sheet("Layers")
        for column, (_key, label) in enumerate(LAYER_COLUMNS, 1):
            cell = extra_sheet.cell(row=1, column=column, value=label)
            cell.font = header_font
            cell.fill = header_fill
        for r, layer in enumerate(layers, 2):
            for c, (key, _label) in enumerate(LAYER_COLUMNS, 1):
                put(extra_sheet, r, c, layer.get(key, ""))
        extra_sheet.column_dimensions["D"].width = 48
        extra_sheet.column_dimensions["I"].width = 70
        extra_sheet.freeze_panes = "A2"

    out = io.BytesIO()
    book.save(out)
    return out.getvalue()
