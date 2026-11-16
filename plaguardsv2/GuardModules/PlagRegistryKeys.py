"""Registry keys a script names: where they are, what kind of key each is,
and whether the script writes to it.

Three spellings are read: `HKLM\\...` (reg.exe, WScript), `HKCU:\\...` (the
PowerShell drive) and `Registry::HKEY_...` (the provider path). A quoted key
keeps its spaces, so `...\\Windows NT\\CurrentVersion\\Image File Execution
Options\\sethc.exe` is one key and not `...\\Windows`.

ATT&CK follows the key, not the fact that a key was named: a Run key is
T1547.001, an Image File Execution Options key T1546.012, and a key of no
known class is T1112 when the script writes it and nothing when it reads it.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

_HIVE = r"(?:Registry::)?(?:HKLM|HKCU|HKCR|HKU|HKCC|HKEY_[A-Z_]+):?"
_QUOTED_RE = re.compile(rf"(['\"])({_HIVE}[\\/][^'\"\r\n]{{3,240}})\1", re.IGNORECASE)
_BARE_RE = re.compile(rf"(?<![\w$]){_HIVE}[\\/][^\s\"'\n,;)]{{3,200}}", re.IGNORECASE)
_TRAILING = "\\/.,;:"

RUN, IFEO, WINLOGON, SERVICE, COM, DEFENCES = "run", "ifeo", "winlogon", "service", "com", "defences"

# (class, technique, what to say). Read in order; the first pattern found in the key decides.
_CLASSES = (
    (IFEO, "T1546.012", re.compile(r"\\Image File Execution Options(?:\\|$)|\\SilentProcessExit(?:\\|$)", re.IGNORECASE),
     "An Image File Execution Options key: a debugger set here runs instead of, or beside, the named program."),
    (WINLOGON, "T1547.004", re.compile(r"\\Windows NT\\CurrentVersion\\Winlogon(?:\\|$)", re.IGNORECASE),
     "The Winlogon key: its Shell, Userinit and Notify values run at every logon."),
    (RUN, "T1547.001", re.compile(
        r"\\CurrentVersion\\(?:Policies\\Explorer\\)?Run(?:Once|OnceEx|Services|ServicesOnce)?(?:\\|$)"
        r"|\\Explorer\\(?:User )?Shell Folders(?:\\|$)", re.IGNORECASE),
     "A Run key: what is written here starts at every logon."),
    (SERVICE, "T1543.003", re.compile(r"\\(?:Current)?ControlSet(?:\d{3})?\\Services\\[^\\]", re.IGNORECASE),
     "A service's configuration key: its ImagePath decides what the service runs."),
    (COM, "T1546.015", re.compile(r"(?:\\Classes|^HK(?:CR|EY_CLASSES_ROOT):?)\\(?:WOW6432Node\\)?CLSID\\|\\InprocServer32(?:\\|$)"
                                  r"|\\TreatAs(?:\\|$)", re.IGNORECASE),
     "A COM class registration: changing its server makes programs that use the class load other code."),
    (DEFENCES, "T1562.001", re.compile(
        r"\\Microsoft\\Windows Defender(?:\\|$)|\\Microsoft\\AMSI(?:\\|$)|\\Microsoft\\Security Center(?:\\|$)"
        r"|\\Services\\(?:WinDefend|Sense|SecurityHealthService|WdNisSvc)(?:\\|$)", re.IGNORECASE),
     "A key that configures Microsoft Defender, AMSI or the Security Center."),
)
_WRITES_RE = re.compile(
    r"\breg(?:\.exe)?\s+(?:add|import|copy|restore|load)\b|\b(?:Set|New|Rename)-Item(?:Property)?\b"
    r"|\b(?:sp|ni)\s|RegWrite|\.SetValue\s*\(|CreateSubKey|SetStringValue"
    r"|SetDWORDValue|SetExpandedStringValue|SetBinaryValue|CreateKey", re.IGNORECASE)
_REMOVES_RE = re.compile(
    r"\breg(?:\.exe)?\s+delete\b|\b(?:Remove|Clear)-Item(?:Property)?\b|\brp\s|RegDelete|DeleteSubKey(?:Tree)?|DeleteValue"
    r"|DeleteKey", re.IGNORECASE)
_READS_RE = re.compile(
    r"\breg(?:\.exe)?\s+(?:query|export|save)\b|\b(?:Get-Item(?:Property(?:Value)?)?|Get-ChildItem|Test-Path)\b"
    r"|RegRead|\.GetValue\s*\(|OpenSubKey|GetStringValue|GetDWORDValue|EnumKey|EnumValues", re.IGNORECASE)
_VALUE_NAME_RE = re.compile(
    r"(?:\s/v\s+|\s-(?:Name|ValueName)\s+)(?:\"([^\"\r\n]{1,80})\"|'([^'\r\n]{1,80})'|([^\s'\"\r\n]{1,80}))",
    re.IGNORECASE)
# Where the written part of a key ends: `HKLM:\SOFTWARE\$name` is the key HKLM:\SOFTWARE and something unknown.
_UNRESOLVED_RE = re.compile(r"\$(?:[A-Za-z_]|\{|\()|%[A-Za-z_]\w*%|\{\d+\}")
_KEY_SHAPE_RE = re.compile(_HIVE + r"[\\/]+[^\\/]{1,}", re.IGNORECASE)
_REACH = 240


@dataclass
class Key:
    value: str
    start: int
    end: int
    kind: str = ""              # one of the classes above, "" when the key is of no known class
    technique: str = ""
    written: bool = False
    removed: bool = False
    read: bool = False
    value_name: str = ""
    note: str = ""


def classify(key: str) -> tuple[str, str, str]:
    """(class, ATT&CK technique, sentence) for a key path; empty strings when it is of no known class."""
    path = key.replace("/", "\\")
    while "\\\\" in path:                               # a JScript literal writes each separator twice
        path = path.replace("\\\\", "\\")
    for kind, technique, pattern, note in _CLASSES:
        if pattern.search(path):
            return kind, technique, note
    return "", "", ""


def _line(text: str, start: int, end: int) -> tuple[int, int]:
    lo = text.rfind("\n", max(0, start - _REACH), start) + 1 or max(0, start - _REACH)
    hi = text.find("\n", end, end + _REACH)
    return lo, (hi if hi >= 0 else min(len(text), end + _REACH))


def _written_part(value: str) -> str | None:
    """The key up to the first part the script fills in at run time; None when nothing of a key is left."""
    unresolved = _UNRESOLVED_RE.search(value)
    if unresolved:
        value = value[:unresolved.start()]
    value = value.rstrip(_TRAILING).rstrip()
    return value if _KEY_SHAPE_RE.match(value) else None


def _describe(text: str, value: str, start: int, end: int) -> Key:
    kind, technique, note = classify(value)
    lo, hi = _line(text, start, end)
    written = _WRITES_RE.search(text, lo, hi) is not None
    removed = not written and _REMOVES_RE.search(text, lo, hi) is not None
    read = not (written or removed) and _READS_RE.search(text, lo, hi) is not None
    name = ""
    named = _VALUE_NAME_RE.search(text, end, hi)
    if named:
        name = next((g for g in named.groups() if g), "")
        if any(ch in name for ch in "$`({%"):          # an expression, not a name
            name = ""
    if removed or (written and not technique):
        technique = "T1112"                             # deleting a Run key is a change to the registry, not persistence
    return Key(value, start, end, kind, technique, written, removed, read, name, note)


def find(text: str) -> list[Key]:
    """Every registry key in `text`. A quoted key is read to its closing quote; an unquoted one ends at a space."""
    found: list[Key] = []
    taken: list[tuple[int, int]] = []
    for m in _QUOTED_RE.finditer(text):
        taken.append((m.start(2), m.end(2)))
        value = _written_part(m.group(2))
        if value:
            found.append(_describe(text, value, m.start(2), m.end(2)))
    at = 0
    for m in _BARE_RE.finditer(text):
        while at < len(taken) and taken[at][1] <= m.start():
            at += 1
        if at < len(taken) and taken[at][0] < m.end():
            continue
        value = _written_part(m.group(0))
        if value:
            found.append(_describe(text, value, m.start(), m.end()))
    return found


def sentence(key: Key) -> str:
    """What the report says about one key."""
    parts = [key.note or "A registry path referenced by the script."]
    if key.written:
        parts.append("The script writes to it.")
    elif key.removed:
        parts.append("The script deletes it or a value in it.")
    elif key.read:
        parts.append("The script reads it.")
    if key.value_name:
        parts.append(f"Value name: {key.value_name}.")
    return " ".join(parts)
