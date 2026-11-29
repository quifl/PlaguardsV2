"""Rule set: checking whether the script runs in a virtual machine or under a debugger."""

_A = "Is" + "DebuggerPresent"
_B = "Sbie" + "Dll"

RULES = [
    dict(id="PG-T1497-001", name="Virtual machine or debugger check", confidence="medium",
         languages=("powershell", "batch", "vbscript", "javascript", "text"),
         keywords=(_A.lower(), "checkremotedebuggerpresent", _B.lower(), "virtualbox", "vbox", "vmware", "qemu", "hyper-v", "vmtoolsd", "msacpi_thermalzonetemperature"),
         pattern=(rf"\b(?:{_A}|CheckRemoteDebuggerPresent|{_B}(?:\.dll)?)\b"
                  r"|Win32_(?:ComputerSystem|BIOS|BaseBoard)\b[^\n]{0,120}(?:VirtualBox|VMware|QEMU|VBox|Hyper-V)"
                  r"|\b(?:VBoxService|vmtoolsd|VBoxTray)\b|MSAcpi_ThermalZoneTemperature"),
         mitre=["T1497"], severity="medium",
         description="Looks for signs of a virtual machine, a sandbox or a debugger before it goes on."),
]
