"""Rule set: learning about the host and its network."""

RULES = [
    dict(id="PG-T1082-001", name="System information discovery", confidence="medium",
         languages=("powershell", "batch", "vbscript", "javascript", "text"),
         keywords=("systeminfo", "get-computerinfo", "win32_operatingsystem", "win32_computersystem", "win32_bios", "win32_processor", "osversion", "wmic"),
         pattern=(r"\bsysteminfo(?:\.exe)?\b|\bGet-ComputerInfo\b|\bWin32_(?:OperatingSystem|ComputerSystem|BIOS|Processor)\b"
                  r"|\[(?:System\.)?Environment\]::OSVersion|\bwmic(?:\.exe)?\s+(?:os|cpu|bios|computersystem)\s+get\b"),
         mitre=["T1082"], severity="low",
         description="Reads the operating system, hardware or machine details."),
    dict(id="PG-T1016-001", name="Network configuration discovery", confidence="medium",
         languages=("powershell", "batch", "vbscript", "javascript", "text"),
         keywords=("ipconfig", "get-netipconfiguration", "get-netipaddress", "get-dnsclientserveraddress", "arp", "route", "netstat", "nslookup"),
         pattern=(r"\bipconfig(?:\.exe)?\s+/all\b|\bGet-NetIPConfiguration\b|\bGet-NetIPAddress\b|\bGet-DnsClientServerAddress\b"
                  r"|\barp(?:\.exe)?\s+-a\b|\broute(?:\.exe)?\s+print\b|\bnetstat(?:\.exe)?\s+-\w*[ano]\w*\b|\bnslookup\b"),
         mitre=["T1016"], severity="low",
         description="Reads the host's addresses, routes or connections."),
]
