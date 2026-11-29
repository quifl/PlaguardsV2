"""Rule set: starting a process through WMI."""

RULES = [
    dict(id="PG-T1047-001", name="Process creation through WMI", confidence="high",
         languages=("powershell", "batch", "vbscript", "javascript", "text"),
         keywords=("win32_process", "wmic"),
         pattern=(r"\bWin32_Process\b[^\n]{0,80}\bCreate\b|\bwmic(?:\.exe)?\b[^\n]{0,60}\bprocess\s+call\s+create\b"
                  r"|\bInvoke-(?:Wmi|Cim)Method\b[^\n]{0,80}Win32_Process|\[wmiclass\][^\n]{0,30}Win32_Process"),
         mitre=["T1047"], severity="medium",
         description="Starts a process through WMI, locally or on another host, so that the parent is not the script."),
]
