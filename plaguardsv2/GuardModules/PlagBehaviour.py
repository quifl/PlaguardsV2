"""What a script was seen to do: behaviours derived from the rules that matched and from how data moves.

A rule says a technique is there; this says what the script does with it. The table maps techniques to behaviours
(a behaviour needs the rule that matched, and the evidence is the values it matched). The flows are what a rule cannot
say: a value fetched from the network that reaches a point that runs code, in the same statement, through a variable,
or as a file that is downloaded and then started. They are read from each layer's own text, with bounded scans, and
recorded with the analysis (`layers["flows"]`), so that an assessment made later from the stored analysis has them.

Nothing here is run, and nothing is guessed: a flow needs the source and the sink in the text, tied together by the
statement or by the name that carries the value. A behaviour is an aid for the analyst, never a verdict.
"""
from __future__ import annotations

import re

from .PlagArtifact import Lang

MAX_FLOWS = 50
MAX_LAYER_CHARS = 2_000_000
MAX_STATEMENT_CHARS = 20_000
SNIPPET_CHARS = 110

# (id, statement, techniques that show it (prefixes), points). Order is the order the report lists them in.
TABLE = (
    ("persistence", "Sets itself up to run again: at logon, on a schedule or as a service.",
     ("T1547", "T1053", "T1543", "T1546"), 20),
    ("security-tampering", "Tries to weaken or switch off security tooling.", ("T1562",), 20),
    ("process-injection", "Writes code into another running process.", ("T1055",), 25),
    ("credential-access", "Reads credentials out of memory, the registry or a credential store.", ("T1003",), 25),
    ("recovery-inhibition", "Deletes backups or turns off recovery, as ransomware does before it encrypts.", ("T1490",), 30),
    ("log-clearing", "Clears event logs to remove what it left behind.", ("T1070",), 15),
    ("account-creation", "Creates a local account or adds one to the administrators group.", ("T1136",), 20),
    ("privilege-escalation", "Raises its rights without the consent prompt.", ("T1548",), 20),
    ("input-capture", "Records keystrokes.", ("T1056",), 20),
    ("screen-capture", "Captures the screen.", ("T1113",), 10),
    ("remote-execution", "Runs commands on other hosts over Windows Remote Management.", ("T1021",), 15),
    ("wmi-execution", "Starts processes through WMI.", ("T1047",), 10),
    ("memory-loading", "Loads code into memory without writing a file.", ("T1620",), 15),
    ("signed-tool-proxy", "Uses a signed Windows tool to fetch or run content.", ("T1218", "T1197"), 10),
    ("raw-network", "Opens a network connection of its own.", ("T1095", "T1071"), 10),
    ("sandbox-evasion", "Checks for a virtual machine, a sandbox or a debugger.", ("T1497",), 10),
    ("hidden-window", "Hides its window or skips the execution policy.", ("T1564",), 5),
    ("hidden-characters", "Contains hidden or bidirectional control characters.", ("T1036",), 10),
    ("web-service", "Uses a public web service to host content or commands.", ("T1102",), 5),
    ("discovery", "Collects details about the host, its network or its users.", ("T1082", "T1016", "T1033"), 5),
    ("obfuscation", "Obscures its content with encoding, compression or character slicing.", ("T1027", "T1140"), 5),
)
DOWNLOAD_AND_RUN = ("download-and-run", "Downloads content from the network and runs it.", 35)
DOWNLOAD = ("download", "Downloads content from the network.", 25)
DYNAMIC_CODE = ("dynamic-code", "Builds code at run time and runs it.", 10)
UPLOAD = ("upload", "Sends data to a remote address.", 15)
HIDDEN_STAGE = ("hidden-stage", "Carries a further stage inside encoded text and runs it.", 15)
ENCRYPTED_STAGE = ("encrypted-stage", "Decrypts a further stage with a key the script itself holds.", 20)
# A file the script carries is not known to be run: it is read, and that is all that is said of it.
EMBEDDED_FILE = ("embedded-file", "Carries a file inside encoded text: an executable, an archive or a document.", 15)

POINTS = {**{row[0]: row[3] for row in TABLE}, DOWNLOAD_AND_RUN[0]: DOWNLOAD_AND_RUN[2], DOWNLOAD[0]: DOWNLOAD[2],
          DYNAMIC_CODE[0]: DYNAMIC_CODE[2], UPLOAD[0]: UPLOAD[2], HIDDEN_STAGE[0]: HIDDEN_STAGE[2],
          EMBEDDED_FILE[0]: EMBEDDED_FILE[2], ENCRYPTED_STAGE[0]: ENCRYPTED_STAGE[2]}


# ---- flows ---------------------------------------------------------------------------------------------

_STATEMENT_SPLIT_RE = re.compile(r"[\r\n;]+")
_BLOCK_EDGE_RE = re.compile(r"[{}]")

_PS_SOURCE_RE = re.compile(
    r"\b(?:Invoke-WebRequest|Invoke-RestMethod|iwr|irm|curl|wget|Start-BitsTransfer)\b"
    r"|\.\s*Download(?:String|Data|File)\s*\(|\bNet\.WebClient\b|\[Net\.WebRequest\]::Create|\bNet\.HttpWebRequest\b", re.IGNORECASE)
_PS_SINK_RE = re.compile(r"\b(?:Invoke-Expression|iex)\b|\[(?:System\.Management\.Automation\.)?ScriptBlock\]::Create\s*\(", re.IGNORECASE)
_PS_ASSIGN_RE = re.compile(r"^\s*\$(?P<name>\w+)\s*(?P<op>\+?=)\s*(?P<rhs>.*)$", re.DOTALL)
_PS_FILE_TARGET_RE = re.compile(
    r"-(?:OutFile|Destination)\s+(?P<a>\$\w+|'[^'\n]+'|\"[^\"\n]+\")"
    r"|\.\s*DownloadFile\s*\([^,\n]+,\s*(?P<b>\$\w+|'[^'\n]+'|\"[^\"\n]+\")", re.IGNORECASE)
_PS_RUN_RE = re.compile(
    r"\b(?:Start-Process|Invoke-Item|ii)\b|(?:^|[\s({;&|])&\s|\bcmd(?:\.exe)?\s+/c\b|\b(?:rundll32|regsvr32|wscript|cscript|mshta|msiexec)\b",
    re.IGNORECASE)

_JS_SOURCE_RE = re.compile(r"\.\s*(?:responseText|responseBody|response)\b|\bResponseText\b|\.\s*DownloadString\s*\(", re.IGNORECASE)
_JS_SINK_RE = re.compile(r"\b(?:eval|execScript|ExecuteGlobal)\s*\(|\bnew\s+Function\s*\(|\bFunction\s*\(")
_JS_ASSIGN_RE = re.compile(r"^\s*(?:var\s+|let\s+|const\s+)?(?P<name>[A-Za-z_$][\w$]*)\s*=\s*(?P<rhs>.+)$", re.DOTALL)

_VBS_SOURCE_RE = _JS_SOURCE_RE
_VBS_SINK_RE = re.compile(r"\bExecute(?:Global)?\b|\bEval\s*\(", re.IGNORECASE)
_VBS_ASSIGN_RE = re.compile(r"^\s*(?:Set\s+)?(?P<name>[A-Za-z_]\w*)\s*=\s*(?P<rhs>.+)$", re.IGNORECASE | re.DOTALL)

_BAT_SOURCE_RE = re.compile(
    r"\bcertutil(?:\.exe)?\b[^\n]*-urlcache\b[^\n]*?\s(?P<a>\"[^\"\n]+\"|[^\s\"]+)\s*$"
    r"|\bbitsadmin(?:\.exe)?\b[^\n]*/transfer\b[^\n]*?\s(?P<b>\"[^\"\n]+\"|[^\s\"]+)\s*$"
    r"|\b(?:curl|wget)(?:\.exe)?\b[^\n]*\s(?:-o|-O|--output|-OutFile)\s+(?P<c>\"[^\"\n]+\"|[^\s\"]+)", re.IGNORECASE)


def _snippet(text: str) -> str:
    flat = " ".join(text.split())
    return flat if len(flat) <= SNIPPET_CHARS else flat[:SNIPPET_CHARS - 1] + "…"


def _statements(text: str):
    for part in _STATEMENT_SPLIT_RE.split(text[:MAX_LAYER_CHARS]):
        stripped = part.strip()
        if stripped and len(stripped) <= MAX_STATEMENT_CHARS:
            yield stripped


def _mentions(statement: str, name: str, sigil: str = "") -> bool:
    return re.search(rf"(?<![\w$]){re.escape(sigil + name)}(?![\w])", statement) is not None


def _powershell(text: str) -> list[dict]:
    flows: list[dict] = []
    tainted: dict[str, str] = {}                            # variable -> the statement that fetched its value
    files: dict[str, str] = {}                              # file target -> the statement that downloads to it
    for statement in _statements(text):
        source = _PS_SOURCE_RE.search(statement)
        sink = _PS_SINK_RE.search(statement)
        assign = _PS_ASSIGN_RE.match(statement)
        if source and sink:
            flows.append({"kind": "same statement", "source": _snippet(statement), "sink": _snippet(statement)})
        elif sink:
            for name, origin in tainted.items():
                if _mentions(statement, name, "$"):
                    flows.append({"kind": f"through ${name}", "source": _snippet(origin), "sink": _snippet(statement)})
                    break
        if assign:
            name, rhs = assign.group("name"), assign.group("rhs")
            if _PS_SOURCE_RE.search(rhs) or any(_mentions(rhs, other, "$") for other in tainted):
                tainted.setdefault(name, statement)
            elif assign.group("op") == "=":
                tainted.pop(name, None)                     # written with something else: no longer what was fetched
        if source:
            for target in _PS_FILE_TARGET_RE.finditer(statement):
                files.setdefault((target.group("a") or target.group("b")).strip("'\"").lower(), statement)
        elif files and _PS_RUN_RE.search(statement):
            lowered = statement.lower()
            for target, origin in files.items():
                bare = target.removeprefix("$")
                if bare and (bare in lowered if not target.startswith("$") else _mentions(statement, bare, "$")):
                    flows.append({"kind": "downloaded and started", "source": _snippet(origin), "sink": _snippet(statement)})
                    break
        if len(flows) >= MAX_FLOWS:
            break
    return flows


def _variable_flows(text: str, source_re, sink_re, assign_re, kind_prefix: str) -> list[dict]:
    flows: list[dict] = []
    tainted: dict[str, str] = {}
    for statement in _statements(text):
        source = source_re.search(statement)
        sink = sink_re.search(statement)
        assign = assign_re.match(statement)
        if source and sink:
            flows.append({"kind": "same statement", "source": _snippet(statement), "sink": _snippet(statement)})
        elif sink:
            for name, origin in tainted.items():
                if _mentions(statement, name):
                    flows.append({"kind": f"through {kind_prefix}{name}", "source": _snippet(origin), "sink": _snippet(statement)})
                    break
        if assign:
            name, rhs = assign.group("name"), assign.group("rhs")
            if source_re.search(rhs) or any(_mentions(rhs, other) for other in tainted):
                tainted.setdefault(name, statement)
            else:
                tainted.pop(name, None)
        if len(flows) >= MAX_FLOWS:
            break
    return flows


def _batch(text: str) -> list[dict]:
    flows: list[dict] = []
    files: dict[str, str] = {}
    for line in text[:MAX_LAYER_CHARS].splitlines():
        line = line.strip()
        if not line or len(line) > MAX_STATEMENT_CHARS:
            continue
        found = _BAT_SOURCE_RE.search(line)
        if found:
            target = (found.group("a") or found.group("b") or found.group("c")).strip('"').lower()
            files.setdefault(target, line)
            continue
        if files:
            lowered = line.lower()
            for target, origin in files.items():
                if target and target in lowered and re.match(r'(?:@?\s*)(?:start\s+(?:""\s+)?|call\s+|cmd(?:\.exe)?\s+/c\s+)?"?' + re.escape(target), lowered):
                    flows.append({"kind": "downloaded and started", "source": _snippet(origin), "sink": _snippet(line)})
                    break
    return flows[:MAX_FLOWS]


def layer_flows(text: str, language: str) -> list[dict]:
    """The flows in one layer's text: each {kind, source, sink}, a fetched value that reaches code that runs it."""
    if not text or not isinstance(text, str):
        return []
    lowered = text[:MAX_LAYER_CHARS].lower()
    if language in (Lang.POWERSHELL, Lang.TEXT, Lang.UNKNOWN):
        if any(w in lowered for w in ("iex", "invoke-expression", "scriptblock", "start-process", "invoke-item", "& ", "cmd", "rundll32")):
            return _powershell(text)
        return []
    if language == Lang.JAVASCRIPT:
        if "eval" in lowered or "function(" in lowered or "execscript" in lowered:
            return _variable_flows(text, _JS_SOURCE_RE, _JS_SINK_RE, _JS_ASSIGN_RE, "")
        return []
    if language == Lang.VBSCRIPT:
        if "execute" in lowered or "eval" in lowered:
            return _variable_flows(text, _VBS_SOURCE_RE, _VBS_SINK_RE, _VBS_ASSIGN_RE, "")
        return []
    if language == Lang.BATCH:
        if "urlcache" in lowered or "bitsadmin" in lowered or "curl" in lowered or "wget" in lowered:
            return _batch(text)
        return []
    return []


def flows(layered) -> list[dict]:
    """The flows in every layer of a layered result, each with the layer it was found in."""
    found: list[dict] = []
    for art in getattr(layered, "artifacts", ()):
        text = art.final if isinstance(art.final, str) else ""
        for flow in layer_flows(text, art.language):
            found.append({"artifact_id": art.id, "language": art.language, **flow})
            if len(found) >= MAX_FLOWS:
                return found
    return found


def flow_evidence(items: list[dict]) -> list[str]:
    """Each flow as a line an analyst reads: where it is, how the value gets there, and the two statements."""
    return [f"layer {item['artifact_id']} ({item['language']}), {item['kind']}: {item['source']}"
            + ("" if item["source"] == item["sink"] else f"  ->  {item['sink']}") for item in items]
