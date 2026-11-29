"""Rule set: removing the ways to get a system back."""

_A = "vss" + "admin"
_B = "shadow" + "copy"

RULES = [
    dict(id="PG-T1490-001", name="Recovery inhibition", confidence="high",
         languages=("powershell", "batch", "vbscript", "javascript", "text"),
         keywords=(_A, _B, "bcdedit", "wbadmin"),
         pattern=(rf"\b{_A}(?:\.exe)?\s+(?:delete|resize)\s+shadows|wmic(?:\.exe)?[^\n]{{0,40}}{_B}[^\n]{{0,20}}delete"
                  r"|\bbcdedit(?:\.exe)?[^\n]{0,60}(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)"
                  r"|\bwbadmin(?:\.exe)?\s+delete\s+(?:catalog|backup|systemstatebackup)"
                  rf"|Win32_{_B}[^\n]{{0,60}}\.Delete\("),
         mitre=["T1490"], severity="high",
         description="Deletes shadow copies or backups, or turns off recovery: what ransomware does before it encrypts."),
]
