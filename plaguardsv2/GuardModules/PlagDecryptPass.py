"""The passes that open what a script keeps behind a key it holds, or behind its own encoding (C4).

Each pass turns what it opens into a child layer in place of the run: a stage opened with a key is reached by a DECRYPT
edge and carries what was used to open it (the algorithm, the key, the IV and where each came from), which the report
lists as an embedded key; a certutil block or a run in a script's own Base64 alphabet is reached by DECODE. A run that
no key opens stays as written. Nothing is run, written or sent.
"""
from __future__ import annotations

from . import PlagDecrypt, PlagKeyFinder, PlagSecureString, PlagTextBlocks
from .PlagArtifact import ChildSpec, Edge, Lang
from .PlagPassApi import Kind, Pass, PassResult, Record, child_token

MAX_STAGES = 8                     # stages opened from one layer of text, over all the rounds it takes
_SCRIPTS = frozenset({Lang.POWERSHELL, Lang.TEXT, Lang.UNKNOWN, Lang.BATCH, Lang.JAVASCRIPT, Lang.VBSCRIPT})
MIN_CHARS = 44


def _hint(ctx) -> str:
    """The language a stage is likely written in: its parent's when that is JScript or VBScript, else PowerShell."""
    language = getattr(ctx.artifact, "language", Lang.POWERSHELL)
    return language if language in (Lang.JAVASCRIPT, Lang.VBSCRIPT) else Lang.POWERSHELL


class _Opening(Pass):
    """What the three share: read a text once, cap the stages, put a layer token over each run opened."""
    kind = Kind.DECODE
    after = ("batch.parse",)          # the batch parser reads a batch file's commands before anything changes its text
    languages = _SCRIPTS

    def found(self, text: str, ctx) -> list:           # pragma: no cover - interface
        raise NotImplementedError

    def spec(self, item, text: str, ctx) -> ChildSpec:  # pragma: no cover - interface
        raise NotImplementedError

    def apply(self, text, ctx):
        if len(text) < MIN_CHARS:
            return PassResult()
        seen = ctx.state.setdefault(f"{self.id}:seen", set())
        key = hash(text)
        if key in seen:
            return PassResult()
        seen.add(key)
        room = MAX_STAGES - ctx.state.get(f"{self.id}:opened", 0)
        if room <= 0:
            return PassResult()
        pieces, children, last = [], [], 0
        for item in sorted(self.found(text, ctx), key=lambda one: one.start)[:room]:
            if item.start < last:
                continue
            pieces.append(text[last:item.start])
            pieces.append(child_token(len(children)))
            children.append(self.spec(item, text, ctx))
            last = item.end
        if not children:
            return PassResult()
        pieces.append(text[last:])
        ctx.state[f"{self.id}:opened"] = ctx.state.get(f"{self.id}:opened", 0) + len(children)
        return PassResult("".join(pieces), children=children, records=[Record(self.label, f"{len(children)} stage(s)")])


def _content_language(plain, ctx) -> str:
    return Lang.BINARY if isinstance(plain.content, bytes) else _hint(ctx)


class KeyedDecrypt(_Opening):
    id = "decrypt.keyed"
    label = "opened a stage with a key the script holds"

    def found(self, text, ctx):
        return PlagDecrypt.open_runs(text, language=getattr(ctx.artifact, "language", ""))

    def spec(self, item, text, ctx):
        detail = f"{item.label}, key from {item.key_form}" + (f", then {item.plain.then}" if item.plain.then else "")
        facts = {"algorithm": item.label, "padding": item.padding, "key": item.key.hex(), "key_from": item.key_form,
                 "iv": item.iv.hex() if item.iv else "", "iv_from": item.iv_form, "data": item.data_form,
                 "then": item.plain.then, "layer": getattr(ctx.artifact, "id", 1)}
        return ChildSpec(language=_content_language(item.plain, ctx), content=item.plain.content, edge=Edge.DECRYPT,
                         detail=detail, source_span=text[item.start:item.end], facts={"decryption": facts})


class _SecureItem:
    """A SecureString blob with the string a key opened it to."""

    def __init__(self, blob, text: str, key):
        self.start, self.end, self.blob, self.text, self.key = blob.start, blob.end, blob, text, key


class SecureStringBlob(_Opening):
    id = "decrypt.securestring"
    label = "opened a SecureString with the key the script holds"

    def found(self, text, ctx):
        blobs = PlagSecureString.blobs(text)
        if not blobs:
            return []
        candidates = PlagKeyFinder.keys(text)
        opened = []
        for blob in blobs:
            result = PlagSecureString.open_blob(blob, candidates)
            if result is not None:
                opened.append(_SecureItem(blob, *result))
        return opened

    def spec(self, item, text, ctx):
        facts = {"algorithm": "AES-CBC (SecureString -Key)", "padding": "PKCS7", "key": item.key.data.hex(),
                 "key_from": item.key.form, "iv": item.blob.iv.hex(), "iv_from": "the SecureString blob",
                 "data": "a key-protected SecureString", "then": "", "layer": getattr(ctx.artifact, "id", 1)}
        return ChildSpec(language=_hint(ctx), content=item.text, edge=Edge.DECRYPT,
                         detail=f"SecureString (AES-{len(item.key.data) * 8}-CBC), key from {item.key.form}",
                         source_span=text[item.start:item.end], facts={"decryption": facts})


class CertutilBlock(_Opening):
    id = "decode.certutil"
    label = "decoded a BEGIN/END block as certutil -decode does"

    def found(self, text, ctx):
        return PlagTextBlocks.pem_blocks(text)

    def spec(self, item, text, ctx):
        return ChildSpec(language=_content_language(item.plain, ctx), content=item.plain.content, edge=Edge.DECODE,
                         detail=item.how, source_span=text[item.start:item.end])


class OwnAlphabetBase64(_Opening):
    id = "decode.custombase64"
    label = "decoded Base64 written with the script's own alphabet"

    def found(self, text, ctx):
        return PlagTextBlocks.own_alphabet_blocks(text)

    def spec(self, item, text, ctx):
        return ChildSpec(language=_content_language(item.plain, ctx), content=item.plain.content, edge=Edge.DECODE,
                         detail=item.how, source_span=text[item.start:item.end])


def passes() -> list:
    return [SecureStringBlob(), CertutilBlock(), OwnAlphabetBase64(), KeyedDecrypt()]
