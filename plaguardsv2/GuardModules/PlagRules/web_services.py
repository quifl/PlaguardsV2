"""Rule set: public web services used to host a stage or to take data out."""

RULES = [
    dict(id="PG-T1102-001", name="Content fetched from a public hosting service", confidence="medium",
         languages=("powershell", "batch", "javascript", "vbscript", "text"),
         keywords=("githubusercontent.com", "pastebin.com/raw", "hastebin.com/raw", "api.telegram.org/bot", "firebaseio.com", "docs.google.com/uc"),
         pattern=(r"\braw\.githubusercontent\.com\b|\bgist\.githubusercontent\.com\b|\bpastebin\.com/raw\b|\bhastebin\.com/raw\b"
                  r"|\bapi\.telegram\.org/bot\w|\bfirebaseio\.com\b|\bdocs\.google\.com/uc\b"),
         mitre=["T1102"], severity="low",
         description="Names a public service that serves raw text or files, which scripts use to host a next stage or a command."),
    dict(id="PG-T1567-001", name="Upload to a public service", confidence="medium",
         languages=("powershell", "batch", "javascript", "vbscript", "text"),
         keywords=("discord", "api.telegram.org/bot", "transfer.sh", "file.io", "anonfile", "gofile.io", "webhook.site"),
         pattern=(r"\bdiscord(?:app)?\.com/api/webhooks/\d|\bapi\.telegram\.org/bot[^\n]{0,80}send(?:Message|Document|Photo)\b"
                  r"|\btransfer\.sh\b|\bfile\.io\b|\banonfiles?\.com\b|\bgofile\.io\b|\bwebhook\.site\b"),
         mitre=["T1567"], severity="medium",
         description="Names a public service that takes uploads, which scripts use to send data out."),
]
