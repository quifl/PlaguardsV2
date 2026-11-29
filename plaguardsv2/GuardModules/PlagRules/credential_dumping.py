"""Rule set: reading credentials out of memory and the registry."""

_A = "mimi" + "katz"
_B = "seku" + "rlsa"
_C = "lsa" + "ss"

RULES = [
    dict(id="PG-T1003-001", name="Credential dumping tool", confidence="high",
         languages=("powershell", "batch", "javascript", "vbscript", "text"),
         keywords=(_A, _B, "lsadump::", "kerberos::list", "logonpasswords"),
         pattern=rf"\b(?:{_A}|Invoke-{_A}|{_B}::|lsadump::|kerberos::list|logonpasswords)\b|{_B}::\w+",
         mitre=["T1003"], severity="high",
         description="Names a tool or a command that reads credentials out of memory."),
    dict(id="PG-T1003-002", name="Credential store dump", confidence="medium",
         languages=("powershell", "batch", "vbscript", "text"),
         keywords=("comsvcs", "procdump", _C, "hklm", "hkey_local_machine", "ntdsutil"),
         pattern=(rf"comsvcs(?:\.dll)?[^\n]{{0,40}}MiniDump|procdump[^\n]{{0,60}}{_C}|{_C}[^\n]{{0,40}}\.dmp\b"
                  r"|\breg(?:\.exe)?\s+save\s+hk(?:lm|ey_local_machine)\\(?:sam|security|system)\b|ntdsutil[^\n]{0,60}\bifm\b"),
         mitre=["T1003"], severity="high",
         description="Dumps the process that holds logon secrets, or saves the registry hives that hold them."),
]
