"""Redaction for a report: every indicator value becomes a stable token, wherever and however it is spelled.

Black-on-black text is still text. It can be selected, copied and extracted, and the value stayed in clear in
the context snippets, the notes and both appendices. Here each value is replaced by a token such as
[REDACTED-URL-1] before the text is laid out, so the value is not in the document at all. The key that maps the
tokens back is a separate thing the analyst keeps (`Redactor.key`); it is never part of the report.

What counts as a spelling of a value: the value, its defanged forms, a URL without its scheme, in any letter
case. Where two values overlap, the longer one wins, so a URL is not left as its path behind the token of its
host.
"""
from __future__ import annotations

import re

from . import PlagGrep

# Findings that are not indicators of the sample's infrastructure and stay readable: the name of a detection
# rule, a public vulnerability id, and the hash of the sample itself, which the report prints as evidence.
KEEP = frozenset({"signature", "cve", "sample_hash"})
# A shorter value would shred ordinary words, and no indicator is shorter. A longer one is a blob, not an indicator.
MIN_LENGTH = 4
MAX_LENGTH = 4_096
TOKEN = "[REDACTED-{kind}-{n}]"
UNKNOWN_TOKEN = "[REDACTED]"


def _field(finding, name, default=""):
    return finding.get(name, default) if isinstance(finding, dict) else getattr(finding, name, default)


def _spellings(value: str, finding_type: str) -> set[str]:
    spellings = {value, PlagGrep.defang(value), PlagGrep.defang(value, finding_type), PlagGrep.defang_text(value)}
    if "://" in value:
        bare = value.split("://", 1)[1]
        spellings |= {bare, PlagGrep.defang(bare), PlagGrep.defang_text(bare)}
    return {s for s in spellings if MIN_LENGTH <= len(s) <= MAX_LENGTH}


def _alternation(words: list[str]) -> str:
    """A regular expression for a set of words that shares their prefixes (a trie), so scanning a text costs
    about its length however many words there are. Greedy optional endings make the longest word win."""
    root: dict = {}
    for word in words:
        node = root
        for char in word:
            node = node.setdefault(char, {})
        node[""] = {}

    def emit(node: dict) -> str:
        head = ""
        # A chain of single children is one run of characters, not a level of nesting.
        while len(node) == 1 and "" not in node:
            (char, node), = node.items()
            head += re.escape(char)
        ends = "" in node
        branches = [re.escape(char) + emit(child) for char, child in sorted(node.items()) if char]
        if not branches:
            return head
        body = branches[0] if len(branches) == 1 else "|".join(branches)
        return f"{head}(?:{body})" + ("?" if ends else "")

    return emit(root)


_DELIMITERS = " \t\r\n'\"<>(){},;|="


def trim_edges(snippet: str) -> str:
    """A snippet cut out of a longer text starts and ends in the middle of a word as often as not, and the half of
    a value left at an edge cannot be recognised as one. This drops the partial word at each end; the middle is
    untouched. A snippet with no break in it at all is dropped."""
    first = next((i for i, char in enumerate(snippet) if char in _DELIMITERS), None)
    if first is None:
        return ""
    last = next(i for i in range(len(snippet) - 1, -1, -1) if snippet[i] in _DELIMITERS)
    return snippet[first:last + 1]


class Redactor:
    """Tokens for the values among `findings`, and the replacement of every spelling of them in a text."""

    def __init__(self, findings):
        self._tokens: dict[tuple[str, str], str] = {}
        counts: dict[str, int] = {}
        for finding in findings or ():
            kind, value = str(_field(finding, "type")), str(_field(finding, "value"))
            if kind in KEEP or (kind, value) in self._tokens or not MIN_LENGTH <= len(value) <= MAX_LENGTH:
                continue
            counts[kind] = counts.get(kind, 0) + 1
            self._tokens[(kind, value)] = TOKEN.format(kind=kind.upper().replace("_", "-"), n=counts[kind])
        # Spelling (lower case) -> token. Two values that share a spelling keep the first one's token.
        self._by_spelling: dict[str, str] = {}
        for (kind, value), token in self._tokens.items():
            for spelling in _spellings(value, kind):
                self._by_spelling.setdefault(spelling.lower(), token)
        self._fast: re.Pattern | None = None
        self._careful: re.Pattern | None = None

    def key(self) -> dict[str, str]:
        """Token -> the value it stands for, in the order the tokens were given."""
        return {token: value for (_kind, value), token in self._tokens.items()}

    def token_for(self, finding_type: str, value: str) -> str:
        """The token of a finding's value; the value itself for a finding that is not redacted."""
        return self._tokens.get((str(finding_type), str(value)), str(value))

    def _pattern(self, careful: bool) -> re.Pattern:
        """The compiled spellings. The plain one reads lower-cased text, so its scan stays on literals; the
        case-insensitive one is only built for the rare text that changes length when lowered."""
        words = sorted(self._by_spelling)
        flags = re.IGNORECASE if careful else 0
        try:
            return re.compile(_alternation(words), flags)
        except (RecursionError, OverflowError, re.error):
            # Spellings that nest too deep for the compiler: a flat list, longest first, is slower but always compiles.
            return re.compile("|".join(re.escape(w) for w in sorted(words, key=len, reverse=True)), flags)

    def apply(self, text: str) -> str:
        """`text` with every spelling of every redacted value replaced by its token."""
        if not text or not self._by_spelling:
            return text
        lowered = text.lower()
        # Matching is done on the lower-cased text, which keeps the scan on plain literals. A few characters change
        # length when lowered; for those the case-insensitive pattern reads the text as it is.
        if len(lowered) == len(text):
            if self._fast is None:
                self._fast = self._pattern(careful=False)
            pattern, haystack = self._fast, lowered
        else:
            if self._careful is None:
                self._careful = self._pattern(careful=True)
            pattern, haystack = self._careful, text
        pieces, last = [], 0
        for match in pattern.finditer(haystack):
            pieces.append(text[last:match.start()])
            pieces.append(self._by_spelling.get(match.group(0).lower(), UNKNOWN_TOKEN))
            last = match.end()
        if not pieces:
            return text
        pieces.append(text[last:])
        return "".join(pieces)
