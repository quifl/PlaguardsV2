"""The bounded interpreter's shared pieces: what it may spend, and how it gives up.

The interpreter (PlagInterpPs) reads a script's own control flow, loops and functions, to learn what a variable
holds where the script uses it. It never runs anything: its values are the evaluator's (strings, numbers,
characters, arrays, hashtables), its operations are the evaluator's pure ones, and what it cannot follow it gives
up on, so that the variables the statement could have written are forgotten and never kept stale.

A budget bounds it: steps, loop iterations, call depth and time. The time is shared by the layer being read
(PlagEval keeps the clock), because a layer is read in several rounds and a loop that spends two seconds must not
spend them again in each.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from . import PlagEval

UNKNOWN = PlagEval.UNKNOWN

MAX_STEPS = 200_000
MAX_ITERATIONS = 100_000
MAX_DEPTH = 32
# The most a layer may spend in the interpreter, over all its rounds and statements, in each of the two readings of
# a layer (the passes that fold it, then the trace that extracts its indicators): two seconds in all.
LAYER_SECONDS = 1.0
# What PlagEval's work budget is set to while the interpreter evaluates: a loop of 100,000 steps reads far more
# expression text than the layer's own size allows for, and must not use up what the rest of the layer is owed.
WORK_CHARS = 40_000_000
# Characters of long values (a string of 1,024 or more) the evaluator may return in one run of the interpreter. A
# loop that builds a string of n characters one at a time returns about n * n / 2 of them, so this is what lets one
# build 28,000: time, steps and the length cap bound the rest.
WORK_GROWTH = 400_000_000


_ABSENT = object()


class Overlay:
    """A view of a mapping that writes into a layer of its own and leaves the mapping alone. A copy to run one of
    several paths in, or a function's local scope, costs what the path changes and not the number of variables
    the script holds. A name removed here is hidden from the mapping below, not removed from it."""

    __slots__ = ("base", "local", "gone")

    def __init__(self, base):
        self.base = base
        self.local: dict = {}
        self.gone: set = set()

    def get(self, key, default=None):
        if key in self.local:
            return self.local[key]
        if key in self.gone:
            return default
        return self.base.get(key, default)

    def __getitem__(self, key):
        found = self.get(key, _ABSENT)
        if found is _ABSENT:
            raise KeyError(key)
        return found

    def __setitem__(self, key, value) -> None:
        self.local[key] = value
        self.gone.discard(key)

    def __contains__(self, key) -> bool:
        return key in self.local or (key not in self.gone and key in self.base)

    def pop(self, key, default=None):
        found = self.get(key, _ABSENT)
        self.local.pop(key, None)
        if key in self.base:
            self.gone.add(key)
        return default if found is _ABSENT else found

    def _merged(self) -> dict:
        merged = {k: v for k, v in self.base.items() if k not in self.gone}
        merged.update(self.local)
        return merged

    def keys(self):
        return self._merged().keys()

    def items(self):
        return self._merged().items()

    def values(self):
        return self._merged().values()

    def __iter__(self):
        return iter(self._merged())

    def __len__(self) -> int:
        return len(self._merged())


class Unsupported(Exception):
    """The statement is outside what the interpreter follows: nothing it did is kept."""


class Stop(Unsupported):
    """The budget is spent. A kind of Unsupported: the caller forgets what the statement could have written."""


@dataclass
class Budget:
    steps: int = MAX_STEPS
    iterations: int = MAX_ITERATIONS
    depth: int = 0
    started: float = field(default_factory=time.monotonic)
    seconds: float = LAYER_SECONDS

    def step(self, count: int = 1) -> None:
        self.steps -= count
        if self.steps < 0 or time.monotonic() - self.started > self.seconds:
            raise Stop("steps or time spent")

    def iterate(self) -> None:
        self.iterations -= 1
        self.step()
        if self.iterations < 0:
            raise Stop("iterations spent")

    def enter(self) -> None:
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise Stop("call depth")

    def leave(self) -> None:
        self.depth -= 1
