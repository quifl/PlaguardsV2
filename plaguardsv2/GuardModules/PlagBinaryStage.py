"""A file a script carries is a layer of bytes (C7).

A run of Base64, hex or byte values that decodes to a whole file of a known kind (a Windows executable, a Linux
executable, an archive, a PDF, an RTF or an OLE document), or to a compressed stream that inflates to one, is opened as
a child layer that holds the bytes. Its place in the parent is a layer marker, so the parent no longer carries the
blob, and the layer is described and read for the text it holds (PlagBinary).

The bytes are decoded only to be looked at: nothing is written to disk, loaded or run, and nothing is sent anywhere.
The run must start with the header of the kind and the file must be whole (PlagPayloads says what whole means), so a
piece of a payload that a script splits over several strings is not opened as a file it is not.
"""
from __future__ import annotations

from . import PlagPayloads
from .PlagArtifact import ChildSpec, Edge, Lang
from .PlagPassApi import Kind, Pass, PassResult, Record, child_token

MAX_STAGES = 16                    # files opened as layers from one layer of text, over all the rounds it takes
_SEEN = "binary_stage_seen"
_OPENED = "binary_stage_opened"


class BinaryStage(Pass):
    id = "binary.stage"
    kind = Kind.DECODE
    after = ("batch.parse",)          # the batch parser reads a batch file's commands before anything changes its text
    languages = frozenset({Lang.POWERSHELL, Lang.TEXT, Lang.UNKNOWN, Lang.BATCH, Lang.JAVASCRIPT, Lang.VBSCRIPT,
                           Lang.HTA, Lang.WSF})
    label = "opened a file the script carries as a layer of bytes"

    def apply(self, text, ctx):
        if len(text) < 172:
            return PassResult()
        seen = ctx.state.setdefault(_SEEN, set())
        key = hash(text)
        if key in seen:
            return PassResult()
        seen.add(key)
        room = MAX_STAGES - ctx.state.get(_OPENED, 0)
        if room <= 0:
            return PassResult()
        found = PlagPayloads.files_in(text, limit=room)
        if not found:
            return PassResult()
        pieces, children, last = [], [], 0
        for start, end, raw, kind, how, _run in sorted(found, key=lambda item: item[0]):
            if start < last:
                continue
            pieces.append(text[last:start])
            pieces.append(child_token(len(children)))
            children.append(ChildSpec(language=Lang.BINARY, content=raw, edge=Edge.DECOMPRESS if "decompressed" in how else Edge.DECODE,
                                      detail=how, source_span=text[start:end]))
            last = end
        pieces.append(text[last:])
        ctx.state[_OPENED] = ctx.state.get(_OPENED, 0) + len(children)
        return PassResult("".join(pieces), children=children, records=[Record(self.label, f"{len(children)} file(s)")])


def passes() -> list:
    return [BinaryStage()]
