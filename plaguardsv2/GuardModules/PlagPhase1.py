"""The Phase 1 registry: the legacy passes, the new normalisers and the layer
handoffs, chained in the order each language reads them.

Each language's passes are chained explicitly (`after` = the previous pass),
so the order below is the order they run. Legacy passes that a new pass
supersedes stay registered and are withdrawn by `replaces`, which keeps the
substitution visible in one place.
"""
from __future__ import annotations

from . import (
    PlagAdapters,
    PlagBinaryStage,
    PlagCmdParse,
    PlagContainers,
    PlagDecryptPass,
    PlagDeobfus,
    PlagInterpJs,
    PlagInterpPass,
    PlagInterpVbs,
    PlagJsLayer,
    PlagJsPacker,
    PlagLaunch,
    PlagLiteralPasses,
    PlagPropagate,
    PlagPsChars,
    PlagPsHandoff,
    PlagPsInflate,
    PlagPsNormalize,
    PlagScriptEncoder,
    PlagVbsLayer,
)
from .PlagArtifact import Lang
from .PlagPassApi import Registry


def _chain(passes) -> list:
    for index, p in enumerate(passes):
        p.after = (passes[index - 1].id,) if index else ()
    return passes


def _splice(chain, replacements) -> tuple[list, list]:
    """`chain` with each legacy pass that has a token-aware replacement swapped
    for it, and the legacy passes swapped out (registered, but withdrawn by
    the replacement's `replaces` wherever it applies)."""
    out, swapped = [], []
    for p in chain:
        if p.id in replacements:
            out.extend(replacements[p.id])
            swapped.append(p)
        else:
            out.append(p)
    return out, swapped


def build_registry() -> Registry:
    registry = Registry()
    swapped: list = []
    # A script the Windows Script Encoder wrote is decoded before anything reads it as code.
    for p in PlagScriptEncoder.passes():
        registry.register(p)
    # A packed JScript (`eval(function(p,a,c,k,e,d){...}(...))`) is unpacked, not run.
    for p in PlagJsPacker.passes():
        registry.register(p)
    # A file a script carries (an executable, an archive, a document) is a layer of bytes, described and never run.
    for p in PlagBinaryStage.passes():
        registry.register(p)
    # A stage kept behind a key the script holds, a SecureString, a certutil block or the script's own Base64 alphabet.
    for p in PlagDecryptPass.passes():
        registry.register(p)

    # The shell handoffs read PowerShell, and the command lines a JScript or
    # VBScript layer holds in its strings (`sh.Run "powershell -enc ..."`).
    enc, command, iex = PlagPsHandoff.passes()
    inflate, frombase64 = PlagPsInflate.passes()
    # A cmd /c command line is handed over before any PowerShell fold can touch it.
    ps_chain = [*PlagPsNormalize.passes(), PlagPsHandoff.cmd_pass()]
    replaced = []
    ps_legacy, ps_swapped = _splice(PlagAdapters.ps_passes(),
                                    {**PlagLiteralPasses.ps_replacements(), **PlagPropagate.ps_replacements(),
                                     **PlagPsChars.replacements()})
    swapped += ps_swapped
    for p in ps_legacy:
        if p.id == "legacy.ps.decode_encoded_command":
            ps_chain += [enc, command]
            replaced.append(p)
        elif p.id == "legacy.ps.decode_frombase64_literals":
            ps_chain += [inflate, frombase64]
            replaced.append(p)
        else:
            ps_chain.append(p)
    # What a loop, a function or a table built is written where the script reads it, then the handoffs read the
    # code a variable held (`iex $s`).
    ps_chain += [*PlagInterpPass.passes(), PlagPsHandoff.here_pass(), iex]

    # The batch parser finds every handoff itself, with each command's bounds.
    parse, batch_handoff = PlagCmdParse.passes()
    others = {Lang.BATCH, Lang.JAVASCRIPT, Lang.VBSCRIPT}
    standalone = PlagAdapters.wrap("decoded standalone encoded payload(s)",
                                   PlagDeobfus._decode_standalone_payloads, languages=others)
    standalone.id = "legacy.any.decode_standalone_payloads"
    batch_chain = [parse, batch_handoff]

    js_legacy, js_swapped = _splice(PlagAdapters.js_passes(),
                                    {**PlagLiteralPasses.js_replacements(), **PlagPropagate.js_replacements()})
    # What a loop, a function or an array method builds is written where the script reads it, then the handoffs read
    # the code a variable held (`eval(s)`).
    js_chain = [*js_legacy, *PlagInterpJs.passes(), *PlagJsLayer.passes()]
    continuation, *vbs_layer = PlagVbsLayer.passes()
    vbs_legacy, vbs_swapped = _splice(PlagAdapters.vbs_passes(),
                                      {**PlagLiteralPasses.vbs_replacements(), **PlagPropagate.vbs_replacements()})
    # What a loop, a function, an array or a string function builds is written where the script reads it, then the
    # handoffs read the code a variable held (`Execute s`).
    vbs_chain = [continuation, *vbs_legacy, *PlagInterpVbs.passes(), *vbs_layer]
    swapped += js_swapped + vbs_swapped

    for chain in (ps_chain, batch_chain, js_chain, vbs_chain):
        for p in _chain(chain):
            registry.register(p)
    # In a JScript or VBScript layer, read command lines once the strings are folded.
    enc.after = (*enc.after, "handoff.js", "handoff.vbs")
    registry.register(standalone)
    standalone.after = ()
    # The scripts an HTA, a web page, a WSF job, an SCT scriptlet or an XSL style sheet holds are layers of their own.
    for p in PlagContainers.passes():
        registry.register(p)
    # A job, a remote call, a WMI process, WScript.Shell Run and Exec: stages in any of the languages.
    for p in PlagLaunch.passes():
        registry.register(p)
    for p in (*replaced, *swapped, *PlagAdapters.cmd_passes()):
        p.after = ()
        registry.register(p)
    registry.register(PlagAdapters.magic_pass())
    registry.validate()
    return registry
