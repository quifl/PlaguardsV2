"""Rule set: service creation and cmdlet-based task registration.

Separate from `persistence.py` because that module's task rule keys on
`schtasks` / `New-ScheduledTask`, neither of which appears in
`Register-ScheduledTask` - the cmdlet form went undetected.
"""

RULES = [
    dict(id="PG-T1543-001", name="Windows service creation", confidence="medium",
         keywords=("new-service", "create"),
         pattern=r"\bNew-Service\b|\bsc(?:\.exe)?\s+create\b",
         mitre=["T1543.003"], severity="medium",
         description="Registers a Windows service, which runs at boot with SYSTEM rights."),
    dict(id="PG-T1053-002", name="Scheduled task registration via cmdlet", confidence="medium",
         keywords=("scheduledtask",),
         pattern=r"\b(?:Register|Unregister|Set)-ScheduledTask\b",
         mitre=["T1053.005"], severity="medium",
         description="Registers or edits a scheduled task through the ScheduledTasks module."),
]
