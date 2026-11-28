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
# The most a layer may spend in the interpreter, over all its rounds and statements.
LAYER_SECONDS = 2.0
# What PlagEval's work budget is set to while the interpreter evaluates: a loop of 100,000 steps reads far more
# expression text than the layer's own size allows for, and must not use up what the rest of the layer is owed.
WORK_CHARS = 40_000_000
WORK_GROWTH = 16_000_000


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
