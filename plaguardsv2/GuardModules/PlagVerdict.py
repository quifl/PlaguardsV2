"""One headline for a finding's threat-intel answers.

The dashboard, the PDF, the spreadsheet, the CSV, the command line and the
JSON all ask here, so one finding never reads "Clean" in one place and
"unknown" in another.

The rules:

* Any source saying malicious makes the headline malicious; else any saying
  suspicious makes it suspicious.
* "Clean" needs two sources that say clean and none that says worse. One
  clean answer next to a source with no data and a failed lookup is not a
  clean bill: the headline is "No data".
* A failed lookup never decides a headline while another source answered.
* The note says how many sources were checked and how many failed.
"""
from __future__ import annotations

TEXT = {
    "malicious": "Malicious",
    "suspicious": "Suspicious",
    "clean": "Clean",
    "unknown": "No data",
    "not_applicable": "Not applicable",
    "error": "Lookup failed",
    "info": "Context only",
    "not_checked": "Not checked",
}
# Sources needed to call a value clean.
CLEAN_SOURCES = 2
# The verdicts that mean a source answered; a failed or skipped lookup is not one.
ANSWERS = ("malicious", "suspicious", "clean", "unknown")


def _names(rows: list[dict], verdict: str) -> str:
    names = [str(r.get("label", "")) for r in rows if r.get("verdict") == verdict]
    return ", ".join(names[:3]) + (f" +{len(names) - 3} more" if len(names) > 3 else "")


def summarise_rows(rows: list[dict], scope: dict | None = None) -> dict:
    """The headline for per-source rows ({"label", "verdict", "detail"}); `scope` is the note written when
    an indicator was ruled out before any provider was asked.

    Returns {"verdict", "text", "note", "checked", "failed"}."""
    scored = [r for r in rows if r.get("verdict") not in ("info", "not_checked")]
    if not scored:
        if scope and scope.get("verdict") == "not_applicable":
            return {"verdict": "not_applicable", "text": TEXT["not_applicable"], "note": scope.get("detail", ""),
                    "checked": 0, "failed": 0}
        return {"verdict": "not_checked", "text": TEXT["not_checked"], "note": "", "checked": 0, "failed": 0}

    verdicts = [r.get("verdict", "unknown") for r in scored]
    failed = verdicts.count("error")
    answered = [v for v in verdicts if v in ANSWERS]
    clean = verdicts.count("clean")
    if "malicious" in verdicts:
        headline = "malicious"
    elif "suspicious" in verdicts:
        headline = "suspicious"
    elif clean >= CLEAN_SOURCES:
        headline = "clean"
    elif answered:
        headline = "unknown"
    elif "not_applicable" in verdicts:
        headline = "not_applicable"
    else:
        headline = "error"

    if headline == "not_applicable":
        note = next((r.get("detail", "") for r in scored if r.get("verdict") == "not_applicable"), "")
    elif headline == "unknown" and clean:
        note = (f"{clean} of {len(verdicts)} sources says clean ({_names(scored, 'clean')}); "
                f"{CLEAN_SOURCES} are needed to call it clean")
    else:
        note = f"{verdicts.count(headline)} of {len(verdicts)} sources: {_names(scored, headline)}"
    if failed and headline != "error":
        note += f". {len(verdicts)} checked, {failed} failed"
    text = "One source says clean" if headline == "unknown" and clean else TEXT.get(headline, headline)
    return {"verdict": headline, "text": text, "note": note, "checked": len(verdicts), "failed": failed}


def summarise(intel: dict | None, labels: dict | None = None) -> dict:
    """The headline for a finding's `intel` mapping ({source: {"verdict", "detail"}}, "scope" among them)."""
    intel = intel or {}
    labels = labels or {}
    rows = [{"label": labels.get(source, source), **result}
            for source, result in sorted(intel.items()) if source != "scope"]
    return summarise_rows(rows, intel.get("scope"))
