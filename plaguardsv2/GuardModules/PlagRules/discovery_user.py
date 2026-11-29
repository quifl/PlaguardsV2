"""Rule set: learning who is logged on."""

RULES = [
    dict(id="PG-T1033-001", name="User discovery", confidence="medium",
         languages=("powershell", "batch", "vbscript", "javascript", "text"),
         keywords=("whoami", "query", "qwinsta", "username", "windowsidentity"),
         pattern=(r"\bwhoami(?:\.exe)?\b|\bquery\s+user\b|\bqwinsta\b|\[Environment\]::UserName"
                  r"|\[Security\.Principal\.WindowsIdentity\]::GetCurrent\b"),
         mitre=["T1033"], severity="low",
         description="Asks which user the script runs as or who is logged on."),
]
