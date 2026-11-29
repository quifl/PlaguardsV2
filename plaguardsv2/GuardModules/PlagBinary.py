"""Binary stages (C7): a file that a script carries, read for what it says about itself and never loaded or run.

A decoded stage whose bytes start with the header of a known file type (PlagGates) is a layer of bytes. Here it is
described: its kind and size, its SHA-256, SHA-1 and MD5, and what its own headers state (for a Windows executable the
machine, the compile time stamp, the subsystem, whether it is a .NET assembly and its sections; for an archive its
entries; for a document the markers of active content). The text it holds (runs of ASCII and of UTF-16 characters) is
scanned for indicators like any other text, and the stage is reported as an `embedded_file` finding, tied to the layer.

Every read is bounded and every header is read defensively: a truncated or malformed file gives the facts that could be
read and never an error. Nothing is written to disk, loaded or executed, and the bytes are not sent anywhere.
"""
from __future__ import annotations

import hashlib
import io
import re
import struct
import zipfile
from datetime import datetime, timezone

from .PlagGrep import Finding

MAX_STRING_SCAN_BYTES = 16 * 1024 * 1024
MAX_STRING_CHARS = 2_000_000
MAX_STRINGS = 50_000
MIN_STRING = 6
MAX_SECTIONS = 96
MAX_ENTRIES = 50

_ASCII_RE = re.compile(rb"[\x20-\x7e\t]{%d,}" % MIN_STRING)
_UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % MIN_STRING)

KIND_LABELS = {"pe": "Windows executable (PE)", "elf": "Linux executable (ELF)", "zip": "ZIP archive", "pdf": "PDF document",
               "rtf": "RTF document", "ole": "OLE compound file (an Office 97-2003 document or an installer)",
               "gzip": "gzip stream"}
MACHINES = {0x014C: "x86", 0x8664: "x64", 0x01C0: "ARM", 0x01C4: "ARM (Thumb-2)", 0xAA64: "ARM64", 0x0200: "Itanium",
            0x0EBC: "EFI byte code", 0x5032: "RISC-V 32", 0x5064: "RISC-V 64"}
SUBSYSTEMS = {1: "native", 2: "Windows GUI", 3: "Windows console", 5: "OS/2 console", 7: "POSIX console",
              9: "Windows CE GUI", 10: "EFI application", 11: "EFI boot service driver", 12: "EFI runtime driver",
              14: "Xbox", 16: "Windows boot application"}
ELF_MACHINES = {3: "x86", 8: "MIPS", 20: "PowerPC", 40: "ARM", 62: "x64", 183: "ARM64", 243: "RISC-V"}


def kind_of(data: bytes) -> str | None:
    """The kind of file `data` is, from its header."""
    if data[:2] == b"MZ":
        offset = int.from_bytes(data[0x3C:0x40], "little")
        return "pe" if 0x40 <= offset <= len(data) - 4 and data[offset:offset + 4] == b"PE\x00\x00" else None
    for magic, kind in ((b"\x7fELF", "elf"), (b"PK\x03\x04", "zip"), (b"%PDF-", "pdf"), (b"{\\rtf", "rtf"),
                        (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"), (b"\x1f\x8b", "gzip")):
        if data.startswith(magic):
            return kind
    return None


def _u(data: bytes, at: int, size: int) -> int:
    return int.from_bytes(data[at:at + size], "little")


def _stamp(seconds: int) -> str:
    try:
        return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OverflowError, OSError, ValueError):
        return ""


def pe_facts(data: bytes) -> dict:
    """What a Windows executable's headers say: machine, time stamp, subsystem, kind, .NET, sections."""
    facts: dict = {}
    try:
        pe = _u(data, 0x3C, 4)
        machine, sections, stamp = _u(data, pe + 4, 2), _u(data, pe + 6, 2), _u(data, pe + 8, 4)
        optional_size, characteristics = _u(data, pe + 20, 2), _u(data, pe + 22, 2)
        facts["machine"] = MACHINES.get(machine, f"0x{machine:04x}")
        facts["timestamp"] = stamp
        facts["compiled"] = _stamp(stamp) if stamp else ""
        facts["is_dll"] = bool(characteristics & 0x2000)
        optional = pe + 24
        magic = _u(data, optional, 2)
        facts["bits"] = 64 if magic == 0x20B else 32 if magic == 0x10B else 0
        facts["subsystem"] = SUBSYSTEMS.get(_u(data, optional + 68, 2), f"{_u(data, optional + 68, 2)}")
        facts["entry_point_rva"] = _u(data, optional + 16, 4)
        directories = optional + (112 if magic == 0x20B else 96)
        count = min(_u(data, directories - 4, 4), 16)
        clr = _u(data, directories + 14 * 8, 4) if count > 14 else 0
        facts["dotnet"] = bool(clr)
        if clr:
            root = data.find(b"BSJB", 0, min(len(data), 8 * 1024 * 1024))
            if root >= 0:
                length = _u(data, root + 12, 4)
                version = data[root + 16:root + 16 + min(length, 64)].split(b"\x00", 1)[0]
                facts["dotnet_runtime"] = version.decode("ascii", "replace")
        table = optional + optional_size
        names, overlay_end = [], 0
        for index in range(min(sections, MAX_SECTIONS)):
            header = table + 40 * index
            name = data[header:header + 8].split(b"\x00", 1)[0].decode("ascii", "replace")
            raw_size, raw_at = _u(data, header + 16, 4), _u(data, header + 20, 4)
            names.append(name)
            overlay_end = max(overlay_end, raw_at + raw_size)
        facts["sections"] = names
        if 0 < overlay_end < len(data):
            facts["overlay_bytes"] = len(data) - overlay_end
    except (struct.error, ValueError, IndexError):
        pass
    return facts


def elf_facts(data: bytes) -> dict:
    facts: dict = {}
    try:
        facts["bits"] = 64 if data[4] == 2 else 32
        facts["machine"] = ELF_MACHINES.get(_u(data, 18, 2), str(_u(data, 18, 2)))
        facts["type"] = {1: "relocatable", 2: "executable", 3: "shared object", 4: "core"}.get(_u(data, 16, 2), "")
    except (ValueError, IndexError):
        pass
    return facts


def zip_facts(data: bytes) -> dict:
    facts: dict = {}
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            facts["entries"] = len(infos)
            facts["names"] = [info.filename for info in infos[:MAX_ENTRIES]]
            facts["encrypted"] = sum(1 for info in infos if info.flag_bits & 0x1)
            facts["uncompressed_bytes"] = sum(info.file_size for info in infos)
    except (zipfile.BadZipFile, ValueError, OSError, NotImplementedError):
        pass
    return facts


def document_facts(data: bytes, kind: str) -> dict:
    """The markers of active content a document's bytes hold: counted, never followed."""
    window = data[:MAX_STRING_SCAN_BYTES]
    if kind == "pdf":
        names = (b"/JavaScript", b"/JS", b"/OpenAction", b"/Launch", b"/EmbeddedFile", b"/AA")
        return {"version": data[5:8].decode("ascii", "replace"),
                "active": {n.decode(): window.count(n) for n in names if window.count(n)}}
    if kind == "rtf":
        return {"active": {n.decode(): window.count(n) for n in (b"\\objdata", b"\\objemb", b"\\objupdate") if window.count(n)}}
    if kind == "ole":
        return {"active": {label: 1 for label, needle in (("VBA project", b"V\x00B\x00A\x00"), ("Macros", b"M\x00a\x00c\x00r\x00o\x00s\x00"))
                           if needle in window}}
    return {}


def facts(data: bytes) -> dict:
    """The kind, size and hashes of a binary stage, and what its own headers state."""
    kind = kind_of(data)
    found = {"kind": kind or "unknown", "label": KIND_LABELS.get(kind or "", "binary data"), "size": len(data),
             "sha256": hashlib.sha256(data).hexdigest(), "sha1": hashlib.sha1(data, usedforsecurity=False).hexdigest(),
             "md5": hashlib.md5(data, usedforsecurity=False).hexdigest()}
    if kind == "pe":
        found.update(pe_facts(data))
    elif kind == "elf":
        found.update(elf_facts(data))
    elif kind == "zip":
        found.update(zip_facts(data))
    elif kind in ("pdf", "rtf", "ole"):
        found.update(document_facts(data, kind))
    return found


def strings(data: bytes) -> list[str]:
    """The runs of ASCII and of UTF-16 characters of at least six, in file order, within the read limits."""
    window = data[:MAX_STRING_SCAN_BYTES]
    found: list = []
    for match in _ASCII_RE.finditer(window):
        found.append((match.start(), match.group(0).decode("ascii")))
    for match in _UTF16_RE.finditer(window):
        found.append((match.start(), match.group(0).decode("utf-16-le")))
    found.sort()
    out, total = [], 0
    for _at, text in found:
        out.append(text)
        total += len(text)
        if len(out) >= MAX_STRINGS or total >= MAX_STRING_CHARS:
            break
    return out


def describe(found: dict) -> str:
    """The facts as a sentence an analyst reads."""
    parts = [f"{found['label']}, {found['size']:,} bytes"]
    if found["kind"] == "pe":
        traits = [found.get("machine", ""), f"{found['bits']}-bit" if found.get("bits") else "",
                  "DLL" if found.get("is_dll") else "executable", found.get("subsystem", "")]
        if found.get("dotnet"):
            traits.append(".NET assembly" + (f" ({found['dotnet_runtime']})" if found.get("dotnet_runtime") else ""))
        parts.append(", ".join(t for t in traits if t))
        if found.get("compiled"):
            parts.append(f"compiled {found['compiled']}")
        elif found.get("timestamp") == 0:
            parts.append("no compile time stamp")
        if found.get("sections"):
            parts.append("sections " + " ".join(found["sections"]))
        if found.get("overlay_bytes"):
            parts.append(f"{found['overlay_bytes']:,} bytes after the last section")
    elif found["kind"] == "elf":
        parts.append(", ".join(str(found[k]) for k in ("machine", "type") if found.get(k)))
    elif found["kind"] == "zip" and found.get("entries"):
        parts.append(f"{found['entries']} entries" + (f", {found['encrypted']} encrypted" if found.get("encrypted") else ""))
    elif found.get("active"):
        parts.append("holds " + ", ".join(f"{name} ({count})" if count > 1 else name for name, count in found["active"].items()))
    return "; ".join(p for p in parts if p)


NOTE = ("A file carried inside the script and decoded from it: {facts}. SHA-256 {sha256}. It was only read, never loaded, "
        "written or run, and its text was scanned for indicators.")


def scan(data: bytes) -> list[Finding]:
    """The findings of one binary stage: the file itself, and the indicators its text holds. The layer is set by the
    caller. A stage that is not a file of a known kind is not a file this describes."""
    if kind_of(data) is None:
        return []
    from . import PlagGrep

    found = facts(data)
    out = [Finding("embedded_file", found["sha256"], "", severity="medium", mitre=["T1027.009"], confidence="high",
                   role="embedded payload", description=NOTE.format(facts=describe(found), sha256=found["sha256"]))]
    text = "\n".join(strings(data))
    if text:
        for finding in PlagGrep.scan("", "", text, trim_escapes=True):
            if finding.type in ("signature", "base64_blob"):
                continue                    # a program's strings name its own API calls, which the rules would flag in every one
            out.append(finding)
    return out
