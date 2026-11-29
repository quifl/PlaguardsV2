"""Rule set: persistence-mechanism patterns."""

RULES = [
    dict(id="PG-T1053-001", name="Scheduled task persistence", confidence="medium",
         keywords=("schtasks", "new-scheduledtask"), pattern=r"\bschtasks\b|New-ScheduledTask",
         mitre=["T1053.005"], severity="medium",
         description="Creates a scheduled task, a common persistence mechanism."),
    dict(id="PG-T1547-001", name="Registry Run-key persistence", confidence="medium",
         keywords=("currentversion", "set-itemproperty", "reg"),
         pattern=r"CurrentVersion\\Run|Set-ItemProperty[^\n]{0,60}\bRun\b|\breg(?:\.exe)?\s+add\b",
         mitre=["T1547.001", "T1112"], severity="medium",
         description="Writes to a registry Run key or otherwise edits the registry."),
]
