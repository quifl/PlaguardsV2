"""Rule set: erasing event logs."""

RULES = [
    dict(id="PG-T1070-001", name="Event log clearing", confidence="high",
         languages=("powershell", "batch", "vbscript", "text"),
         keywords=("wevtutil", "clear-eventlog", "remove-eventlog", "eventlogsession", "fsutil"),
         pattern=(r"\bwevtutil(?:\.exe)?\s+(?:cl|clear-log)\b|\bClear-EventLog\b|\bRemove-EventLog\b"
                  r"|EventLogSession[^\n]{0,80}ClearLog|\bfsutil(?:\.exe)?\s+usn\s+deletejournal\b"),
         mitre=["T1070.001"], severity="high",
         description="Clears Windows event logs or the change journal, which removes the trace of what ran."),
]
