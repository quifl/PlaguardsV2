"""Rule set: references to the antimalware scan interface internals."""

_MARKER = "Amsi" + "Utils"

RULES = [
    dict(id="PG-T1562-001", name="AMSI-related API reference", confidence="high",
         keywords=("amsiutils", "amsiinitfailed"),
         pattern=rf"\b{_MARKER}\b|amsi" + "InitFailed",
         mitre=["T1562.001"], severity="high",
         description="References internal antimalware-scan-interface symbols."),
]
