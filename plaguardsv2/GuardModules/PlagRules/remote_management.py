"""Rule set: running commands on other hosts over WinRM."""

RULES = [
    dict(id="PG-T1021-006", name="Remote command over WinRM", confidence="medium",
         languages=("powershell", "batch", "vbscript", "text"),
         keywords=("enter-pssession", "new-pssession", "invoke-command", "winrs", "enable-psremoting", "winrm"),
         pattern=(r"\bEnter-PSSession\b|\bNew-PSSession\b|\bInvoke-Command\b[^\n]{0,80}-ComputerName\b|\bwinrs(?:\.exe)?\b"
                  r"|\bEnable-PSRemoting\b|\bwinrm(?:\.cmd)?\s+(?:quickconfig|set)\b"),
         mitre=["T1021.006"], severity="medium",
         description="Opens a remote session or runs a command on another host through Windows Remote Management."),
]
