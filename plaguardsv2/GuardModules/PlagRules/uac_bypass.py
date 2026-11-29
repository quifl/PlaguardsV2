"""Rule set: raising rights without the consent prompt."""

RULES = [
    dict(id="PG-T1548-002", name="UAC bypass", confidence="medium",
         languages=("powershell", "batch", "vbscript", "javascript", "text"),
         keywords=("ms-settings", "mscfile", "exefile", "delegateexecute", "fodhelper", "computerdefaults", "sdclt", "consentpromptbehavioradmin", "enablelua"),
         pattern=(r"\\(?:ms-settings|mscfile|exefile)\\shell\\open\\command\b|\bDelegateExecute\b"
                  r"|\bfodhelper(?:\.exe)?\b|\bcomputerdefaults(?:\.exe)?\b|\bsdclt(?:\.exe)?\b[^\n]{0,30}/kickoffelev"
                  r"|\bConsentPromptBehaviorAdmin\b|\bEnableLUA\b[^\n]{0,60}(?:\s0\b|0x0)"),
         mitre=["T1548.002"], severity="high",
         description="Writes the registry keys or starts the auto-elevating programs that bypass the consent prompt."),
]
