"""Rule set: in-memory / reflective code loading."""

RULES = [
    dict(id="PG-T1620-001", name="Reflective assembly/code loading", confidence="medium",
         keywords=("reflection.assembly",),
         pattern=r"\[Reflection\.Assembly\]::Load|System\.Reflection\.Assembly",
         mitre=["T1620"], severity="high",
         description="Loads a .NET assembly directly into memory."),
]
