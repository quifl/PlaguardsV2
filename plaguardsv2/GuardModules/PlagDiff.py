"""The original and the deobfuscated text, side by side, line against line, with what changed marked.

Deobfuscation keeps the input's line structure, so most lines pair with themselves and the differences are the
points. The comparison is bounded: difflib's matcher takes time that grows with the square of the lines, so only the
first DIFF_LINES lines of each text are compared, and the result says when it stopped there.
"""
from __future__ import annotations

import difflib

# 3,000 lines take about a fifth of a second; 20,000 take nine.
DIFF_LINES = 3_000
MAX_ROWS = 2_000


def _lines(text: str) -> list[str]:
    # "\r\n" and "\n" end a line alike: a pasted script comes from a browser with the first, the result has the second.
    return text.replace("\r\n", "\n").split("\n") if text else []


def side_by_side(original: str, cleaned: str, max_rows: int = MAX_ROWS, with_summary: bool = False):
    """Rows of {state, left, right, n_left, n_right}: state is "same", "changed" (a line and what it became),
    "removed" (only on the left) or "added" (only on the right); the n are 1-based line numbers, None where a side has
    no line. Without `with_summary` the list of rows; with it a dict that also says whether the comparison was
    cut (`truncated`), how many rows the whole of it comes to (`total_rows`, at least) and the counts of each state."""
    left, right = _lines(original), _lines(cleaned)
    compared = (left[:DIFF_LINES], right[:DIFF_LINES])
    rows: list[dict] = []
    matcher = difflib.SequenceMatcher(None, *compared, autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            rows += [{"state": "same", "left": left[i], "right": right[j], "n_left": i + 1, "n_right": j + 1}
                     for i, j in zip(range(i1, i2), range(j1, j2), strict=True)]
            continue
        paired = min(i2 - i1, j2 - j1) if tag == "replace" else 0
        rows += [{"state": "changed", "left": left[i1 + k], "right": right[j1 + k], "n_left": i1 + k + 1, "n_right": j1 + k + 1}
                 for k in range(paired)]
        rows += [{"state": "removed", "left": left[i], "right": "", "n_left": i + 1, "n_right": None}
                 for i in range(i1 + paired, i2)]
        rows += [{"state": "added", "left": "", "right": right[j], "n_left": None, "n_right": j + 1}
                 for j in range(j1 + paired, j2)]
    uncompared = max(len(left), len(right)) - DIFF_LINES
    total = len(rows) + max(0, uncompared)
    truncated = len(rows) > max_rows or uncompared > 0
    shown = rows[:max_rows]
    if not with_summary:
        return shown
    counts = {state: sum(1 for r in rows if r["state"] == state) for state in ("same", "changed", "removed", "added")}
    return {"rows": shown, "truncated": truncated, "total_rows": total, "compared_lines": min(len(left), DIFF_LINES), **counts}


def collapse(rows: list[dict], context: int = 3, minimum: int = 8) -> list[dict]:
    """A page of the rows: a run of unchanged lines longer than `minimum` keeps `context` lines at each end and
    becomes one row, {"state": "skip", "skipped": n}, in the middle."""
    out: list[dict] = []
    i = 0
    while i < len(rows):
        if rows[i]["state"] != "same":
            out.append(rows[i])
            i += 1
            continue
        j = i
        while j < len(rows) and rows[j]["state"] == "same":
            j += 1
        run = rows[i:j]
        if len(run) > minimum:
            out += run[:context] + [{"state": "skip", "skipped": len(run) - 2 * context}] + run[-context:]
        else:
            out += run
        i = j
    return out
