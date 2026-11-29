"""Rule set: new local accounts and administrator membership."""

RULES = [
    dict(id="PG-T1136-001", name="Local account creation", confidence="high",
         languages=("powershell", "batch", "vbscript", "text"),
         keywords=("/add", "new-localuser", "add-localgroupmember"),
         pattern=(r"\bnet1?(?:\.exe)?\s+user\s+\S+\s+\S+\s+/add\b|\bnet1?(?:\.exe)?\s+localgroup\s+administrators\b[^\n]{0,60}/add\b"
                  r"|\bNew-LocalUser\b|\bAdd-LocalGroupMember\b[^\n]{0,60}Administrators"),
         mitre=["T1136.001"], severity="high",
         description="Creates a local account or adds one to the administrators group."),
]
