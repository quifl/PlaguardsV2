"""Several possible values for one variable, and an expression over them.

When a condition the script does not decide (`if ($env:MODE) { $p = '/a' } else { $p = '/b' }`) picks one of
several assignments, the variable holds one of several values. The interpreter keeps them as a Choice (up to
eight, PlagEval.Choice) instead of forgetting the variable, and an expression that reads such a variable is worked
out once for each of its values: `$base + $p` is `http://c2.example.invalid/a` or `http://c2.example.invalid/b`.

A Choice is a promise that the variable holds one of its values and nothing else, so it is made only when every
branch ends with a known value; one branch that leaves the variable unknown makes the whole thing unknown. The
indicators that come only from the values of a Choice are reported as conditional.
"""
from __future__ import annotations

import re
from collections import ChainMap
from itertools import product

from . import PlagEval, PlagEvalX

UNKNOWN = PlagEval.UNKNOWN
Choice = PlagEval.Choice
MAX_ALTERNATIVES = 8
MAX_COMBINATIONS = 64
_VAR_RE = re.compile(r"\$(?:\{([^}\n]*)\}|(\w+))")


def _scalar(value) -> bool:
    return isinstance(value, (str, int, float))        # a Char is a str, a bool an int


def _same(a, b) -> bool:
    return type(a) is type(b) and a == b


def alternatives(value) -> list:
    """The values `value` may be: the members of a Choice, or the one value."""
    return list(value) if isinstance(value, Choice) else [value]


def merge(values) -> object:
    """One value for the several a variable may end with: the value when they agree, a Choice of the distinct
    ones (at most eight, all scalars) when they differ, UNKNOWN when one of them is unknown or there are too many."""
    flat: list = []
    for value in values:
        if value is UNKNOWN or value is None:
            return UNKNOWN
        flat.extend(alternatives(value))
    if not flat:
        return UNKNOWN
    if not all(_scalar(v) for v in flat):
        return flat[0] if all(_same(v, flat[0]) for v in flat) else UNKNOWN     # arrays and tables: all equal or nothing
    distinct: list = []
    for value in flat:
        if not any(_same(value, seen) for seen in distinct):
            distinct.append(value)
    if len(distinct) == 1:
        return distinct[0]
    return Choice(distinct) if len(distinct) <= MAX_ALTERNATIVES else UNKNOWN


def evaluate(expression: str, variables, choices) -> object:
    """PlagEval.evaluate(expression, variables), worked out once for each combination of the values of the Choice
    variables (`choices`, lower-case names) the expression reads. The answer is a value, a Choice or UNKNOWN."""
    if not choices:
        return PlagEval.evaluate(expression, variables)
    used = sorted({(braced or plain).lower() for braced, plain in _VAR_RE.findall(expression)} & choices)
    if not used:
        return PlagEval.evaluate(expression, variables)
    options = [variables[name] for name in used]
    total = 1
    for option in options:
        total *= len(option)
    if total > MAX_COMBINATIONS:
        return UNKNOWN
    results = []
    for combination in product(*options):
        value = PlagEval.evaluate(expression, ChainMap(dict(zip(used, combination, strict=True)), variables))
        if value is UNKNOWN:
            return UNKNOWN
        results.append(value)
    return merge(results)


def truth(value):
    """True or False when every value `value` may be reads the same way as a condition, else UNKNOWN."""
    if value is UNKNOWN:
        return UNKNOWN
    verdicts = set()
    for item in alternatives(value):
        if isinstance(item, PlagEval.Char):
            return UNKNOWN
        verdict = PlagEvalX.to_bool(item)
        if verdict is UNKNOWN:
            return UNKNOWN
        verdicts.add(bool(verdict))
    return verdicts.pop() if len(verdicts) == 1 else UNKNOWN
