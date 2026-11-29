"""Rule set: resolving a cmdlet/command dynamically via wildcard matching."""

RULES = [
    dict(id="PG-T1027-004", name="Dynamic cmdlet resolution via wildcard match", confidence="high",
         keywords=("getcmdlets",),
         pattern=r"GetCmdlets\(\)[^\n]{0,120}-like\s*['\"][^'\"\n]*\*[^'\"\n]*['\"]",
         mitre=["T1027", "T1059.001"], severity="medium",
         description="Looks up a cmdlet by a wildcard name match instead of naming it directly, "
                      "likely to avoid a static string reference to the real command."),
]
