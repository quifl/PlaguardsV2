"""A bounded reader of PowerShell control flow: loops, if, functions and hashtables.

A decoder written as a loop (`foreach ($c in $codes) { $s += [char]($c - 1) }`), a function the script defines
(`$s = dec @(...)`) or pieces kept in a hashtable (`$h.a + $h['b']`) left the variable unknown, because the
statement tracker forgets whatever a brace block writes. This module reads such a statement the way PowerShell
would run it, with the evaluator's own pure operations and nothing else, and hands back the variables it set.

Sound or nothing: a condition, a collection or a call it cannot decide, a statement kind it does not model, a
scope modifier, a write that changes an object in place, a budget spent: the whole statement is given up
(`Unsupported`), nothing it did is kept, and the caller forgets what the statement could have written, exactly as
it did before this module existed.

What it follows: assignment (also `+=` and the other compound operators, `++` and `--`), `foreach`, `for`,
`while`, `do` with `while` or `until`, `if` with `elseif` and `else`, `break`, `continue`, `function` with
positional parameters, `return`, and a call of such a function in command form (`dec @(1, 2)`), also as the right
side of an assignment. Expressions go to PlagEval. Values are the evaluator's, so a table or an array is never
changed in place: a write into one is not followed.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass
from functools import lru_cache

from . import PlagBinding, PlagEval, PlagEvalX, PlagInterpChoice
from .PlagInterpCore import (
    LAYER_SECONDS,
    WORK_CHARS,
    WORK_GROWTH,
    Budget,
    Overlay,
    Stop,
    Unsupported,
)

UNKNOWN = PlagEval.UNKNOWN
Hashtable = PlagEval.Hashtable
Choice = PlagEval.Choice

_CONSTRUCT_RE = re.compile(r"(?i)(?:foreach|for|while|do|if|function|filter|switch|try|trap)\b(?!-)")
_CONTINUATION_RE = re.compile(r"(?i)(?:else|elseif|catch|finally)\b(?!-)")
_HEADER_RE = re.compile(r"(?i)(?:foreach|for|while|if|elseif|switch|function|filter|catch)\b[^{]*")
_BARE_HEADER_RE = re.compile(r"(?i)(?:do|else|try|finally)")
_FOREACH_RE = re.compile(r"(?is)foreach\s*\(\s*\$(?P<v>\w+|\{[^}\n]*\})\s+in\s+")
_FUNCTION_RE = re.compile(r"(?is)(?:function|filter)\s+(?P<n>[\w-]+)\s*")
_NESTED_DEFINITION_RE = re.compile(r"(?i)(?<![\w-])(?:function|filter)\s+[\w:-]+\s*[({]")
_ASSIGN_RE = re.compile(
    r"\$(?P<name>\{[^}\n]*\}|\w+)(?P<tail>(?:\[[^\]\n]*\]|\.\w+)*)[ \t]*(?P<op>[+\-*/%]?=)(?![=~])[ \t]*(?P<expr>.*)",
    re.DOTALL)
_STEP_RE = re.compile(r"(?:\$(?P<n1>\w+|\{[^}\n]*\})[ \t]*(?P<o1>\+\+|--)|(?P<o2>\+\+|--)[ \t]*\$(?P<n2>\w+|\{[^}\n]*\}))")
_COMMENT_TOKEN_RE = re.compile(r"\x00CMT[^\x00]*\x00")
_HERE_STRING_RE = re.compile(r"@['\"][ \t]*\r?\n")
_NAME_RE = re.compile(r"[A-Za-z_][\w-]*")
_KEY_RE = re.compile(r"(?:(?P<bare>[A-Za-z_]\w*)|'(?P<q>[^']*)'|(?P<int>-?\d+))")
_SIMPLE_LITERAL_RE = re.compile(r"'(?:[^']|'')*'|\"(?:[^\"`]|`.|\"\")*\"", re.DOTALL)
_SIMPLE_READ_RE = re.compile(r"\$(?:\{[^}\n]*\}|\w+)(?:\[[^\[\]\n]*\]|\.\w+)*")
_INT_RE = re.compile(r"-?\d+")
# Routes by which a script redefines what a command name means, that this reading does not follow.
_REDEFINES_RE = re.compile(r"(?i)\bfunction:|(?<![\w-])(?:set|new)-alias\b|(?<![\w-])(?:sal|nal)\s")
_CONSTANTS = frozenset({"null", "true", "false"})
# What a function body may not hold: a write outside it, a reference, an automatic variable that is not modelled.
_SCOPED_RE = re.compile(r"(?i)\$(?:global|script|local|private|using|env|variable):|\[ref\]|\$PSBoundParameters|\$MyInvocation|\$args\b")
MAX_FUNCTIONS = 64
MAX_PARAMETERS = 16
# A word that ends a loop, a function or the script, or moves on to the next round: a statement that holds one and
# is not modelled (a pipeline with a script block, a labelled loop, a switch) may cut the loop it sits in short.
_JUMP_RE = re.compile(r"(?i)(?<![\w$.\-])(?:break|continue|return|throw|exit|trap)(?![\w-])")
_IN_PLACE = frozenset({"mutate", "ref", "out", "call"})
# Only a comment, as a statement.
_LONE_COMMENT_RE = re.compile(r"(?s)(?:#[^\n]*|<#.*#>)")


@dataclass
class FunctionDef:
    params: tuple
    body: str


class _Break(Exception):
    pass


class _Continue(Exception):
    pass


class _Return(Exception):
    def __init__(self, value):
        super().__init__()
        self.value = value


# ---- reading the text --------------------------------------------------------------------------------

_MASK_RE = re.compile(
    r"'(?:[^']|'')*'"
    r'|"(?:[^"`]|`.|"")*"'
    r"|<#.*?#>"
    r"|(?:^|(?<=[\s;{}()|,]))#[^\n]*",
    re.DOTALL | re.MULTILINE)


@lru_cache(maxsize=256)
def mask(text: str) -> str:
    """`text` with every string literal and comment blanked and the length kept, so that structure (brackets,
    separators, white space) can be read on it. Text this cannot read safely raises Unsupported."""
    if _HERE_STRING_RE.search(text):
        raise Unsupported("a here-string")

    def blank(found: re.Match) -> str:
        piece = found.group(0)
        if piece[0] == '"' and "$(" in piece:
            raise Unsupported("a subexpression in a string")
        return "_" * len(piece) if piece[0] in "'\"" else " " * len(piece)

    masked = _MASK_RE.sub(blank, text)
    if "'" in masked or '"' in masked:
        raise Unsupported("a string that does not end")
    return masked


_CLOSER = {"(": ")", "{": "}", "[": "]"}
_BRACKET_RE = re.compile(r"[(){}\[\]]")


def match(masked: str, at: int) -> int:
    """The index of the delimiter that closes the one at `at`."""
    stack: list[str] = []
    for found in _BRACKET_RE.finditer(masked, at):
        c = found.group(0)
        if c in _CLOSER:
            stack.append(_CLOSER[c])
        elif not stack or stack.pop() != c:
            raise Unsupported("unbalanced")
        elif not stack:
            return found.start()
    raise Unsupported("unbalanced")


_SPLITTERS: dict[str, re.Pattern] = {}


def split_top(text: str, masked: str, separators: str) -> list[str]:
    """`text` cut at the separator characters that are not inside brackets or strings."""
    pattern = _SPLITTERS.get(separators)
    if pattern is None:
        pattern = _SPLITTERS[separators] = re.compile(r"[(){}\[\]" + re.escape(separators) + "]")
    parts, depth, start = [], 0, 0
    for found in pattern.finditer(masked):
        c = found.group(0)
        if c in "({[":
            depth += 1
        elif c in ")}]":
            depth -= 1
        elif depth == 0:
            parts.append(text[start:found.start()])
            start = found.end()
    parts.append(text[start:])
    return parts


_WORD_BREAK_RE = re.compile(r"[(){}\[\]]|[ \t\r\n]+")


def _top_words(text: str, masked: str) -> list[str]:
    """`text` cut at top-level runs of white space: the words of a command line."""
    words, depth, start = [], 0, 0
    for found in _WORD_BREAK_RE.finditer(masked):
        c = found.group(0)
        if c in "({[":
            depth += 1
        elif c in ")}]":
            depth -= 1
        elif depth == 0:
            if found.start() > start:
                words.append(text[start:found.start()])
            start = found.end()
    if start < len(text):
        words.append(text[start:])
    return words


def is_construct(statement: str) -> bool:
    """A statement the tracker used to forget whole: a loop, an if, a function, a switch or a try."""
    return bool(_CONSTRUCT_RE.match(statement))


def redefines_commands(text: str) -> bool:
    """Does the script rebind a command name by a route the interpreter does not follow (an alias, the function
    drive)? Then a function of the script may not be what a call runs."""
    return bool(_REDEFINES_RE.search(text))


def _open_clause(text: str) -> str:
    """What follows the last complete brace block of a statement: the clause (`else`, `elseif (...)`, `foreach
    (...)`) that is still waiting for its block, or the whole statement when it has no block yet."""
    try:
        masked = mask(text)
    except Unsupported:
        return ""
    depth, last = 0, 0
    for found in _BRACKET_RE.finditer(masked):
        c = found.group(0)
        if c in _CLOSER:
            depth += 1
        else:
            depth -= 1
            if depth == 0 and c == "}":
                last = found.end()
    return text[last:].strip() if depth == 0 else ""


def merge_continuations(statements: list) -> list:
    """The statements as PowerShell reads them: an `else` on the next line, a `{` that Allman style puts under its
    `foreach (...)` or after its `else`, and the `while` of a `do` belong to the statement before. `statements` are
    (text, separator) pairs as PlagTrace.scan_statements gives them; a merged pair keeps the separator that was
    after its last part."""
    out: list[list] = []
    for text, sep in statements:
        if out and text:
            prev_text, prev_sep = out[-1]
            joins = bool(_CONTINUATION_RE.match(text))
            if not joins and text[0] == "{":
                clause = _open_clause(prev_text)
                joins = bool(_HEADER_RE.fullmatch(clause) or _BARE_HEADER_RE.fullmatch(clause))
            if not joins and re.match(r"(?i)(?:while|until)\b", text) and re.match(r"(?i)do\b", prev_text):
                joins = prev_text.rstrip().endswith("}")
            if joins and prev_text.strip():
                out[-1] = [prev_text + prev_sep + text, sep]
                continue
        out.append([text, sep])
    return [(t, s) for t, s in out]


@lru_cache(maxsize=256)
def _statements(text: str) -> tuple:
    from . import PlagTrace

    return tuple(merge_continuations(PlagTrace.scan_statements(text)))


@lru_cache(maxsize=4096)
def _has_jump(statement: str) -> bool:
    return bool(_JUMP_RE.search(PlagBinding.code_view(statement)))


def strip_comments(text: str) -> str:
    """`text` without its comments, strings kept: what the interpreter reads. The masked comments of a layer
    (a NUL, CMT and the run's nonce between NULs) go too. Raises Unsupported where the text cannot be read safely."""
    text = _COMMENT_TOKEN_RE.sub("", text)
    if "#" not in text:
        return text
    if _HERE_STRING_RE.search(text):
        raise Unsupported("a here-string")

    def drop(found: re.Match) -> str:
        piece = found.group(0)
        return piece if piece[0] in "'\"" else (" " if piece.startswith("<#") else "")

    return _MASK_RE.sub(drop, text)


def _spell(token: str) -> str:
    return token[1:-1] if token.startswith("{") else token


def _name(token: str) -> str:
    return PlagBinding.normalize(_spell(token))


def _truthy(value):
    if isinstance(value, PlagEval.Char):
        return UNKNOWN
    return PlagEvalX.to_bool(value)


# ---- the interpreter ---------------------------------------------------------------------------------

class Interp:
    def __init__(self, variables, functions: dict, budget: Budget, in_function: bool = False,
                 allow_functions: bool = True, choices=None):
        self.vars = variables
        self.funcs = functions if allow_functions else {}
        self.budget = budget
        self.in_function = in_function
        self.allow_functions = allow_functions
        self.spelling: dict[str, str] = {}
        self.touched: set[str] = set()
        self.defined: dict[str, FunctionDef] = {}
        # the names that hold a Choice: handed over by whoever made this (a copy of a small set), else read
        self.choices: set[str] = (set(choices) if choices is not None
                                  else {k for k, v in variables.items() if isinstance(v, Choice)})

    # -- values
    def evaluate(self, expression: str):
        self.budget.step()
        return PlagInterpChoice.evaluate(expression, self.vars, self.choices)

    def assign(self, key: str, value) -> None:
        """Put a value in the variables (never into `touched`: the caller decides what the statement wrote)."""
        if value is UNKNOWN or value is None:
            self.vars.pop(key, None)
            self.choices.discard(key)
            return
        self.vars[key] = value
        if isinstance(value, Choice):
            self.choices.add(key)
        else:
            self.choices.discard(key)

    def fork(self) -> "Interp":
        """A copy to run one of several possible paths in."""
        return Interp(Overlay(self.vars), self.funcs, self.budget, self.in_function, self.allow_functions,
                      choices=self.choices)

    def value_of(self, expression: str):
        """The value of the right side of an assignment, a return, a condition: a hashtable literal, a call of a
        function of the script, or an expression for the evaluator."""
        text = expression.strip()
        if not text:
            return UNKNOWN
        if text.startswith("@{"):
            return self.hashtable(text)
        called = self.command(text)
        if called is not None:
            return called[0]
        return self.evaluate(text)

    def hashtable(self, text: str):
        masked = mask(text)
        if match(masked, 1) != len(text) - 1:
            raise Unsupported("a hashtable with something after it")
        table = Hashtable()
        for part in split_top(text[2:-1], masked[2:-1], ";\n"):
            if not part.strip():
                continue
            key_text, eq, rest = part.partition("=")
            found = _KEY_RE.fullmatch(key_text.strip())
            if not eq or not found:
                raise Unsupported("a hashtable entry it cannot read")
            if found.group("int") is not None:
                key = int(found.group("int"))
            else:
                key = found.group("bare") if found.group("bare") is not None else found.group("q")
            if key in table:
                raise Unsupported("a duplicate key")
            table[key] = self.value_of(rest)
        return table

    def command(self, text: str):
        """`(value,)` when `text` is a call of a function of the script in command form, else None."""
        found = _NAME_RE.match(text)
        if not found or found.group(0).lower() not in self.funcs:
            return None
        follow = text[found.end():found.end() + 1]
        if follow and follow in "([.:":
            return None                     # `name(...)`, `name.member`, `name::member`: not a command call
        masked = mask(text)
        if "|" in masked or ";" in masked or ">" in masked or "&" in masked:
            raise Unsupported("a pipeline or a redirection")
        words = _top_words(text, masked)
        if any(w.startswith("-") for w in words[1:]):
            raise Unsupported("a call with named arguments")
        return (self.call(found.group(0), [self.argument(w) for w in words[1:]]),)

    def argument(self, word: str):
        """One word of a command line as PowerShell's argument mode reads it (a comma list is an array), or UNKNOWN
        for a shape that is not modelled: `$x+1` is text there, not a sum."""
        parts = split_top(word, mask(word), ",")
        items = [self.argument_item(p.strip()) for p in parts]
        if any(v is UNKNOWN for v in items):
            return UNKNOWN
        return items[0] if len(items) == 1 else items

    def argument_item(self, item: str):
        if not item:
            return UNKNOWN
        if _SIMPLE_LITERAL_RE.fullmatch(item) or _SIMPLE_READ_RE.fullmatch(item) or _INT_RE.fullmatch(item):
            return self.evaluate(item)
        grouped = item[0] == "(" or item[:2] in ("@(", "@{")
        if grouped and match(mask(item), 0 if item[0] == "(" else 1) == len(item) - 1:
            return self.value_of(item)
        return UNKNOWN

    def call(self, name: str, args: list):
        function = self.funcs[name.lower()]
        if any(a is UNKNOWN for a in args) or len(args) > len(function.params):
            return UNKNOWN
        self.budget.enter()
        try:
            local = Interp(Overlay(self.vars), self.funcs, self.budget, in_function=True, choices=self.choices)
            for param in function.params:
                local.assign(param, UNKNOWN)                 # an unbound parameter is $null, and hides the caller's
            for param, arg in zip(function.params, args, strict=False):
                local.assign(param, arg)
            returned = UNKNOWN
            try:
                local.execute_block(function.body)
            except _Return as flow:
                returned = flow.value
            except (_Break, _Continue):
                raise Unsupported("break outside a loop") from None
        finally:
            self.budget.leave()
        if isinstance(returned, list):
            # Output is unrolled: one element comes back as itself, none as $null.
            return returned[0] if len(returned) == 1 else (UNKNOWN if not returned else returned)
        return returned

    # -- statements
    def execute_block(self, text: str) -> None:
        for statement, _separator in _statements(text):
            self.execute(statement)

    def set(self, token: str, value) -> None:
        key = _name(token)
        self.touched.add(key)
        self.spelling.setdefault(key, _spell(token))
        self.assign(key, value)

    def forget(self, key: str) -> None:
        self.touched.add(key)
        self.assign(key, UNKNOWN)

    def scan_writes(self, statement: str, key: str | None) -> tuple[int, set]:
        """(how many times the statement writes `key`, the other variables it writes). A statement that runs code
        nobody shows, or changes an object in place (an element, a method, a reference), is not followed."""
        writes = PlagBinding.writes_in(statement)
        if writes.opaque or writes.wild or writes.child_text:
            raise Unsupported("code that is not shown")
        if _has_jump(statement):
            raise Unsupported("a statement that may leave the loop it is in")
        own, others = 0, set()
        for name, _at, kind in writes.sites:
            if kind == "call" and isinstance(self.vars.get(name), str):
                continue                                        # no method changes a string in place
            if kind in ("mutate", "ref", "out", "call"):
                raise Unsupported("a write that changes an object in place")
            if name == key:
                own += 1
            else:
                others.add(name)
        return own, others

    def execute(self, statement: str) -> None:
        self.budget.step()
        statement = _COMMENT_TOKEN_RE.sub("", statement).strip()
        if not statement or _LONE_COMMENT_RE.fullmatch(statement):
            return
        construct = _CONSTRUCT_RE.match(statement)
        if construct:
            handler = {"foreach": self.do_foreach, "for": self.do_for, "while": self.do_while, "do": self.do_do,
                       "if": self.do_if, "function": self.do_function, "switch": self.do_switch,
                       "try": self.do_try}.get(construct.group(0).lower())
            if handler is None:
                raise Unsupported(f"a {construct.group(0).lower()} statement")
            handler(statement)
            return
        word = re.match(r"(?i)[a-z]+\b(?!-)", statement)
        if word and word.group(0).lower() in ("break", "continue", "return", "throw", "exit", "trap"):
            self.jump(statement, word.group(0).lower())
            return
        step = _STEP_RE.fullmatch(statement)
        if step:
            return self.do_step(statement, step)
        assign = _ASSIGN_RE.fullmatch(statement)
        if assign:
            return self.do_assign(statement, assign)
        if self.in_function:
            raise Unsupported("a statement that may write output")
        called = self.command(statement)                        # a call whose output nobody keeps
        if called is None:
            self.forget_writes(statement)

    def jump(self, statement: str, word: str) -> None:
        rest = statement[len(word):].strip()
        if word == "break" and not rest:
            raise _Break
        if word == "continue" and not rest:
            raise _Continue
        if word == "return":
            if not self.in_function:
                raise Unsupported("return outside a function")
            raise _Return(self.value_of(rest) if rest else UNKNOWN)
        raise Unsupported(f"a {word} statement")                # a label, throw, exit: where the flow goes is not modelled

    def forget_writes(self, statement: str) -> None:
        """A statement this does not model: what it may write is forgotten."""
        for name in self.scan_writes(statement, None)[1]:
            self.forget(name)

    def do_step(self, statement: str, found) -> None:
        token = found.group("n1") or found.group("n2")
        op = found.group("o1") or found.group("o2")
        key = _name(token)
        own, others = self.scan_writes(statement, key)
        for name in others:
            self.forget(name)
        current = self.vars.get(key, UNKNOWN)
        if own == 1 and not others and isinstance(current, int) and not isinstance(current, bool):
            nudged = current + (1 if op == "++" else -1)
            if PlagEvalX.INT_MIN <= nudged <= PlagEvalX.INT_MAX:
                self.set(token, nudged)
                return
        self.set(token, UNKNOWN)

    def do_assign(self, statement: str, found) -> None:
        token, tail, op, expr = found.group("name"), found.group("tail"), found.group("op"), found.group("expr")
        if tail:
            raise Unsupported("an element or member write")     # an array or a table may be held by another name
        key = _name(token)
        own, others = self.scan_writes(statement, key)
        for name in others:
            self.forget(name)
        if key in _CONSTANTS:
            return                                              # `$null = ...` throws the value away
        if own != 1 or others:
            self.forget(key)
            return
        value = self.value_of(expr)
        if op != "=" and value is not UNKNOWN:
            holder = "__rhs"
            self.assign(holder, value)
            try:
                value = self.evaluate(f"${{{key}}} {op[0]} ${{{holder}}}")
            finally:
                self.assign(holder, UNKNOWN)
        elif op != "=":
            value = UNKNOWN
        self.set(token, value)

    def body(self, statement: str, masked: str, at: int) -> tuple[str, int]:
        """The brace block that starts at or after `at`: its text and the index after it."""
        i = at
        while i < len(masked) and masked[i] in " \t\r\n":
            i += 1
        if i >= len(masked) or masked[i] != "{":
            raise Unsupported("no block")
        close = match(masked, i)
        return statement[i + 1:close], close + 1

    def parens(self, statement: str, masked: str, at: int) -> tuple[str, int]:
        i = at
        while i < len(masked) and masked[i] in " \t\r\n":
            i += 1
        if i >= len(masked) or masked[i] != "(":
            raise Unsupported("no condition")
        close = match(masked, i)
        return statement[i + 1:close], close + 1

    def loop_body(self, text: str) -> bool:
        """Run one pass of a loop body; True when a `break` ended the loop."""
        try:
            self.execute_block(text)
        except _Continue:
            pass
        except _Break:
            return True
        return False

    def condition(self, expression: str):
        verdict = PlagInterpChoice.truth(self.evaluate(expression))
        if verdict is UNKNOWN:
            raise Unsupported("a condition it cannot read")
        return verdict

    def do_foreach(self, statement: str) -> None:
        masked = mask(statement)
        head = _FOREACH_RE.match(statement)
        if not head:
            raise Unsupported("a foreach it cannot read")
        close = match(masked, statement.index("("))
        collection = self.value_of(statement[head.end():close])
        text, end = self.body(statement, masked, close + 1)
        if collection is UNKNOWN or isinstance(collection, (Hashtable, Choice)):
            raise Unsupported("a collection it cannot read")
        for item in (collection if isinstance(collection, list) else [collection]):
            self.budget.iterate()
            self.set(head.group("v"), item)
            if self.loop_body(text):
                break
        self.rest(statement, end)

    def rest(self, statement: str, end: int) -> None:
        """What follows a block on the same line is the next statement (`foreach (...) { } $s += '|'`)."""
        tail = statement[end:].strip()
        if tail:
            self.execute_block(tail)

    def do_for(self, statement: str) -> None:
        masked = mask(statement)
        head, after = self.parens(statement, masked, 3)
        parts = split_top(head, masked[statement.index("(") + 1:after - 1], ";")
        if len(parts) != 3:
            raise Unsupported("a for it cannot read")
        init, cond, step = (p.strip() for p in parts)
        text, end = self.body(statement, masked, after)
        if init:
            self.execute(init)
        while True:
            self.budget.iterate()
            if cond and not self.condition(cond):
                break
            if self.loop_body(text):
                break
            if step:
                self.execute(step)
        self.rest(statement, end)

    def do_while(self, statement: str) -> None:
        masked = mask(statement)
        cond, after = self.parens(statement, masked, 5)
        text, end = self.body(statement, masked, after)
        while True:
            self.budget.iterate()
            if not self.condition(cond) or self.loop_body(text):
                break
        self.rest(statement, end)

    def do_do(self, statement: str) -> None:
        masked = mask(statement)
        text, after = self.body(statement, masked, 2)
        tail = re.match(r"\s*(?i:(while|until))\s*", statement[after:])
        if not tail:
            raise Unsupported("a do without its condition")
        cond, end = self.parens(statement, masked, after + tail.end())
        until = tail.group(1).lower() == "until"
        while True:
            self.budget.iterate()
            if self.loop_body(text):
                break
            if self.condition(cond) == until:
                break
        self.rest(statement, end)

    def clauses(self, statement: str, masked: str) -> tuple[list, int]:
        """An if statement as [(condition or None for else, block text)], and where it ends."""
        found, at = [], 2
        while True:
            cond, after = self.parens(statement, masked, at)
            text, end = self.body(statement, masked, after)
            found.append((cond, text))
            more = re.match(r"\s*(?i:(elseif|else))\b\s*", statement[end:])
            if not more:
                return found, end
            at = end + more.end()
            if more.group(1).lower() == "else":
                text, end = self.body(statement, masked, at)
                found.append((None, text))
                return found, end

    def do_if(self, statement: str) -> None:
        found, end = self.clauses(statement, mask(statement))
        paths, decided = [], False
        for cond, text in found:
            verdict = True if cond is None else PlagInterpChoice.truth(self.evaluate(cond))
            if verdict is False:
                continue
            paths.append(text)
            if verdict is True:
                decided = True
                break
        if not decided:
            paths.append("")                    # no block runs
        self.run_paths(paths)
        self.rest(statement, end)

    def run_paths(self, blocks: list, before=None, after: str = "", ends_on_break: bool = False) -> None:
        """Run `blocks` (one block of text each) as the paths a condition may take. One path is simply run. With
        several, each runs on a copy and the variables they end with are merged: one value where they agree, a
        Choice where they differ, nothing where one of them leaves the variable unknown. `before` names what to
        forget at the start of paths after the first (what a failed try block may have written); `after` is
        run at the end of every path; `ends_on_break` is a switch, whose `break` ends the switch, not a loop."""
        if len(blocks) == 1 and before is None:
            try:
                self.execute_block(blocks[0])
            except (_Break, _Continue):
                if not ends_on_break:
                    raise
            if after:
                self.execute_block(after)
            return
        outcomes = []
        for index, text in enumerate(blocks):
            child = self.fork()
            if before is not None and index:
                for key in before(outcomes[0]):
                    child.forget(key)
            try:
                try:
                    child.execute_block(text)
                except (_Break, _Continue):
                    if not ends_on_break:
                        raise
                if after:
                    child.execute_block(after)
            except (_Break, _Continue, _Return):
                raise Unsupported("a jump in one of several paths") from None
            if child.defined:
                raise Unsupported("a function defined on one of several paths")
            outcomes.append(child)
        for key in set().union(*(o.touched for o in outcomes)):
            self.touched.add(key)
            for o in outcomes:
                if key in o.spelling:
                    self.spelling.setdefault(key, o.spelling[key])
                    break
            self.assign(key, PlagInterpChoice.merge([o.vars.get(key, UNKNOWN) for o in outcomes]))

    def do_switch(self, statement: str) -> None:
        masked = mask(statement)
        head = re.match(r"(?i)switch\s*\(", statement)
        if not head:
            raise Unsupported("a switch with options")
        close = match(masked, head.end() - 1)
        value = self.value_of(statement[head.end():close])
        text, end = self.body(statement, masked, close + 1)
        clauses, default = self.switch_clauses(text)
        if value is UNKNOWN or isinstance(value, (list, Hashtable)):
            raise Unsupported("a switch over a value it does not know")     # an array runs several clauses
        paths = []
        for candidate in PlagInterpChoice.alternatives(value):
            body = next((b for literal, b in clauses if self.same_as(candidate, literal)),
                        default if default is not None else "")
            if body not in paths:
                paths.append(body)
        self.run_paths(paths, ends_on_break=True)       # the clauses are all different: one of them, or none, runs
        self.rest(statement, end)

    def same_as(self, value, literal) -> bool:
        """Does a switch clause with this literal match `value` (the -eq of the evaluator, which ignores case)?
        Only text and whole numbers are compared: `switch ($true) { 1 {...} }` does not match 1 on Windows
        PowerShell 5.1 although `$true -eq 1` is true (oracle seed 7)."""
        if isinstance(value, bool) or not isinstance(value, (str, int)) or isinstance(value, PlagEval.Char):
            raise Unsupported("a switch value that is not text or a whole number")
        holder = "__switch"
        self.assign(holder, value)
        try:
            verdict = self.evaluate(f"${holder} -eq {literal}")
        finally:
            self.assign(holder, UNKNOWN)
        if not isinstance(verdict, bool):
            raise Unsupported("a clause it cannot compare")
        return verdict

    def switch_clauses(self, text: str) -> tuple[list, str | None]:
        """The clauses of a switch body as [(literal, block text)] and the text of `default`, if there is one. Only
        clauses whose condition is a string, a number or a bare word, and all different, are read."""
        masked = mask(text)
        clauses, default, seen, at = [], None, set(), 0
        while at < len(text):
            opener = masked.find("{", at)
            if opener < 0:
                if text[at:].strip():
                    raise Unsupported("something after the last clause")
                break
            condition = text[at:opener].strip()
            close = match(masked, opener)
            body = text[opener + 1:close]
            at = close + 1
            if condition.lower() == "default":
                if default is not None:
                    raise Unsupported("two defaults")
                default = body
                continue
            if _SIMPLE_LITERAL_RE.fullmatch(condition) or _INT_RE.fullmatch(condition):
                literal = condition
            elif re.fullmatch(r"[A-Za-z_]\w*", condition):
                literal = "'" + condition + "'"
            else:
                raise Unsupported("a clause that is not a plain value")
            key = (re.sub(r"^['\"]|['\"]$", "", condition) if literal is condition else condition).lower()
            if key in seen:
                raise Unsupported("two clauses with one value")
            seen.add(key)
            clauses.append((literal, body))
        if not clauses and default is None:
            raise Unsupported("a switch without clauses")
        return clauses, default

    def do_try(self, statement: str) -> None:
        masked = mask(statement)
        text, end = self.body(statement, masked, 3)
        catches, final = [], ""
        while True:
            more = re.match(r"\s*(?i:(catch|finally))\b[^{]*", statement[end:])
            if not more:
                break
            body, end2 = self.body(statement, masked, end + more.end())
            end = end2
            if more.group(1).lower() == "catch":
                catches.append(body)
            elif final:
                raise Unsupported("two finally blocks")
            else:
                final = body
        if not catches:
            raise Unsupported("a try without a catch")
        # The try block runs to its end or stops at the statement that fails, and then a catch block runs: what
        # the try block wrote is, in the second case, whatever it had written by then, so a catch block does not
        # read it and the variable it wrote is known afterwards only when the catch block writes it too.
        self.run_paths([text, *catches], before=lambda first: first.touched, after=final)
        self.rest(statement, end)

    def do_function(self, statement: str) -> None:
        if self.in_function or not self.allow_functions or len(self.funcs) + len(self.defined) >= MAX_FUNCTIONS:
            raise Unsupported("a function it will not hold")
        masked = mask(statement)
        head = _FUNCTION_RE.match(statement)
        if not head:
            raise Unsupported("a function it cannot read")
        params_text, at = "", head.end()
        if statement[at:at + 1] == "(":
            close = match(masked, at)
            params_text, at = statement[at + 1:close], close + 1
        text, end = self.body(statement, masked, at)
        inner = mask(text)
        lead = re.match(r"\s*(?i:param)\s*\(", inner)
        if lead and not params_text:
            close = match(inner, lead.end() - 1)
            params_text, text = text[lead.end():close], text[close + 1:]
        # A function that writes outside itself, runs code nobody shows or writes variables by a computed name
        # is not one whose calls can be left out of what a statement writes.
        writes = PlagBinding.writes_in(text)
        if _SCOPED_RE.search(text) or writes.opaque or writes.wild or writes.child_text or writes.outer:
            raise Unsupported("a function that reaches outside itself")
        if any(kind in _IN_PLACE for _name, _at, kind in writes.sites):
            raise Unsupported("a function that changes an object it may have been given")
        names = []
        for piece in split_top(params_text, mask(params_text), ","):
            if piece.strip():
                found = re.fullmatch(r"\s*\$(\w+)\s*", piece)
                if not found:
                    raise Unsupported("a parameter with a type or a default")
                names.append(PlagBinding.normalize(found.group(1)))
        if len(names) > MAX_PARAMETERS or len(set(names)) != len(names):
            raise Unsupported("parameters it cannot hold")
        name = head.group("n").lower()
        self.defined[name] = FunctionDef(tuple(names), text)
        self.funcs[name] = self.defined[name]
        self.rest(statement, end)


# ---- the walker's interface --------------------------------------------------------------------------

def _forget_definitions(statement: str, state) -> None:
    """A function definition the interpreter could not read may still replace one it holds, and a definition
    nested in a statement it gave up on may define any name: those are not believed."""
    head = _FUNCTION_RE.match(statement)
    nested = _NESTED_DEFINITION_RE.search(statement, head.end() if head else 0)
    if nested:
        state.functions.clear()
    elif head:
        state.functions.pop(head.group("n").lower(), None)


def _budget(state) -> Budget | None:
    spent = state.clock[0]
    return None if spent >= LAYER_SECONDS else Budget(seconds=LAYER_SECONDS - spent)


def run(statement: str, state) -> bool:
    """Run one control-flow statement or function definition against `state` (a PlagTrace.State) and update it.
    False, with `state` untouched, when the statement is outside what the interpreter follows."""
    budget = _budget(state)
    if budget is None:
        _forget_definitions(statement, state)
        return False
    allow = not state.no_functions
    interp = Interp(Overlay(state), dict(state.functions) if allow else {}, budget, allow_functions=allow,
                    choices=state.choice_names)
    started = time.monotonic()
    try:
        with PlagEval.work_scope(WORK_CHARS, WORK_GROWTH):
            interp.execute(strip_comments(statement))
    except (Unsupported, Stop, RecursionError, _Break, _Continue, _Return):
        _forget_definitions(statement, state)
        return False
    finally:
        state.clock[0] += time.monotonic() - started
    for key in interp.touched:
        value = interp.vars.get(key, UNKNOWN)
        if value is UNKNOWN or key in state.outer:
            state.forget(key)
        else:
            state[key] = value
            state.display[key] = interp.spelling.get(key, key)
            state.interpreted.add(key)
    state.functions.update(interp.defined)
    return True


def value_in(state, expression: str):
    """The value of `expression` where it is a hashtable literal or a call of a function the script defined,
    else UNKNOWN. Used for the right side of an assignment the evaluator cannot read."""
    try:
        text = strip_comments(expression).strip()
    except Unsupported:
        return UNKNOWN
    if not (text.startswith("@{") or _NAME_RE.match(text)):
        return UNKNOWN
    if state.no_functions and not text.startswith("@{"):
        return UNKNOWN
    if not text.startswith("@{") and _NAME_RE.match(text).group(0).lower() not in state.functions:
        return UNKNOWN
    budget = _budget(state)
    if budget is None:
        return UNKNOWN
    interp = Interp(Overlay(state), dict(state.functions), budget, allow_functions=not state.no_functions,
                    choices=state.choice_names)
    started = time.monotonic()
    try:
        with PlagEval.work_scope(WORK_CHARS, WORK_GROWTH):
            return interp.value_of(text)
    except (Unsupported, Stop, RecursionError, _Break, _Continue, _Return):
        return UNKNOWN
    finally:
        state.clock[0] += time.monotonic() - started
