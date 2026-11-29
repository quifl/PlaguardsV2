"""Rule set: code written into another process.

Every rule of this round carries an id, a confidence and the languages it reads (tests/test_r4_rules.py holds one
positive and one negative text for each).
"""

_A = "Create" + "RemoteThread"
_B = "Write" + "ProcessMemory"
_C = "Virtual" + "AllocEx"

RULES = [
    dict(id="PG-T1055-001", name="Process injection API", confidence="medium",
         languages=("powershell", "javascript", "vbscript", "text"),
         keywords=(_A.lower(), _B.lower(), _C.lower(), "ntcreatethreadex", "queueuserapc", "rtlcreateuserthread", "ntmapviewofsection"),
         pattern=rf"\b(?:{_A}|{_B}|{_C}|NtCreateThreadEx|QueueUserAPC|RtlCreateUserThread|NtMapViewOfSection)\b",
         mitre=["T1055"], severity="high",
         description="Names a Windows API that allocates or writes memory in another process or starts a thread there."),
]
