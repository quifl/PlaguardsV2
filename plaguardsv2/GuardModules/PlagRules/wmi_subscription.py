"""Rule set: WMI event subscriptions."""

RULES = [
    dict(id="PG-T1546-003", name="WMI event subscription", confidence="high",
         languages=("powershell", "vbscript", "javascript", "text"),
         keywords=("__eventfilter", "eventconsumer", "__filtertoconsumerbinding", "register-wmievent"),
         pattern=(r"\b__EventFilter\b|\b(?:CommandLine|ActiveScript)EventConsumer\b|\b__FilterToConsumerBinding\b"
                  r"|\bRegister-WmiEvent\b[^\n]{0,120}-Action\b"),
         mitre=["T1546.003"], severity="high",
         description="Registers a WMI filter and consumer, which runs a command when a condition is met and survives a restart."),
]
