"""Rule set: miscellaneous low-signal indicators."""

RULES = [
    dict(id="PG-T1027-002", name="Compression-based obfuscation", confidence="low",
         keywords=("gzipstream", "deflatestream"), pattern=r"IO\.Compression\.(?:Gzip|Deflate)Stream",
         mitre=["T1027"], severity="low",
         description="Payload is compressed inline, likely to obscure a stage."),
    dict(id="PG-T1564-001", name="Hidden window creation", confidence="medium",
         keywords=("start-process",), pattern=r"\bStart-Process\b[^\n]{0,60}-WindowStyle\s+Hidden",
         mitre=["T1564.003"], severity="medium",
         description="Launches a process with a hidden window."),
]
