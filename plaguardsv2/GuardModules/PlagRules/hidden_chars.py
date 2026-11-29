"""Rule set: characters that change how text reads without showing.

Built from code points, so this file holds no invisible character itself.
"""

# Embeddings and overrides (U+202A to U+202E) and isolates (U+2066 to U+2069), then zero-width
# space, word joiner and the Mongolian vowel separator.
_BIDIRECTIONAL = "".join(chr(code) for code in (*range(0x202A, 0x202F), *range(0x2066, 0x206A)))
_ZERO_WIDTH = "".join(chr(code) for code in (0x200B, 0x2060, 0x180E))

RULES = [
    dict(id="PG-T1036-001", name="Hidden or bidirectional control characters", confidence="high", pattern="[" + _BIDIRECTIONAL + _ZERO_WIDTH + "]",
         mitre=["T1036.002", "T1027"], severity="medium",
         description="The text holds right-to-left overrides or zero-width characters, which make a name, a path "
                     "or a URL read as something it is not. This report shows each one as <U+XXXX>."),
]
