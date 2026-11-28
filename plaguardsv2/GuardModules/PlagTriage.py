"""One vocabulary for the analyst's verdict on a finding.

The stored values stay what they were: unreviewed, confirmed_threat, false_positive and unknown. What a reader
sees comes from here, so the dashboard, the reports, the tables and the command line use the same words. The
stored "unknown" reads "Undetermined" everywhere: "unknown" is also what a threat-intel source says when it has
no data about a value, and the two must not be confused.
"""
from __future__ import annotations

STATUSES = (
    ("unreviewed", "Unreviewed"),
    ("confirmed_threat", "Confirmed threat"),
    ("false_positive", "False positive"),
    ("unknown", "Undetermined"),
)
DEFAULT = "unreviewed"
# The order the dashboard offers them in: the verdicts, then the way back.
CHOICES = STATUSES[1:] + STATUSES[:1]

_LABELS = dict(STATUSES)
VALID = frozenset(_LABELS)


def label(status) -> str:
    """The words for a stored status. A value nobody knows reads as unreviewed, never as an error."""
    return _LABELS.get(status, _LABELS[DEFAULT])
