"""Rule set: building strings via environment-variable character indexing."""

RULES = [
    dict(id="PG-T1027-003", name="Environment-variable character-slicing", confidence="medium",
         keywords=("$env:",),
         pattern=r"\$env:\w+\[\d+\]",
         mitre=["T1027"], severity="medium",
         description="Builds a string by indexing characters out of an environment variable. "
                      "The resulting value is machine-specific and not decoded here."),
]
