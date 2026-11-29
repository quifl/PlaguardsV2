"""Rule set: outbound-network / remote-staging patterns."""

RULES = [
    dict(id="PG-T1105-001", name="Remote download cradle", confidence="medium",
         keywords=("downloadstring", "downloadfile", "downloaddata", "net.webclient", "invoke-webrequest", "invoke-restmethod"),
         pattern=r"\b(?:DownloadString|DownloadFile|DownloadData|Net\.WebClient|Invoke-WebRequest|Invoke-RestMethod)\b",
         mitre=["T1105"], severity="high",
         description="Fetches remote content, often the next stage of a payload."),
    dict(id="PG-T1071-001", name="Raw socket networking", confidence="medium",
         keywords=("net.sockets.tcpclient",), pattern=r"Net\.Sockets\.TCPClient",
         mitre=["T1071", "T1095"], severity="high",
         description="Raw TCP socket creation, sometimes used for shells."),
]
