"""Rule set: switching the host firewall off or opening it."""

RULES = [
    dict(id="PG-T1562-004", name="Firewall disabled or opened", confidence="high",
         languages=("powershell", "batch", "vbscript", "text"),
         keywords=("netsh", "set-netfirewallprofile", "new-netfirewallrule", "disable-netfirewallrule"),
         pattern=(r"\bnetsh(?:\.exe)?\s+(?:adv)?firewall\s+set\s+\w+\s+(?:state|opmode)\s+(?:off|disable)\b"
                  r"|\bnetsh(?:\.exe)?\s+(?:adv)?firewall\s+add\s+(?:rule|portopening)[^\n]{0,100}(?:action=allow|enable=yes)"
                  r"|\bSet-NetFirewallProfile\b[^\n]{0,80}-Enabled\s+(?:False|0|\$false)"
                  r"|\bNew-NetFirewallRule\b[^\n]{0,100}-Action\s+Allow|\bDisable-NetFirewallRule\b"),
         mitre=["T1562.004"], severity="medium",
         description="Turns the Windows firewall off or adds a rule that lets traffic in."),
]
