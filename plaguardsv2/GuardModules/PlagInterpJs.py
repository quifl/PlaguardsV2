"""A bounded interpreter for the JScript that decoders are written in, and the pass that uses it (`js.interpret`).

A loop over `charCodeAt`, a decoder function, `Array.join` and `map`, `replace` with a regular expression, and
`String.fromCharCode.apply` leave a variable that no text fold resolves. This module parses the whole layer
(PlagJsParse) and runs its top-level statements in order, with real JScript semantics for what it models: values are
strings, numbers (whole numbers, and floats where they stay exact), booleans, undefined, null, arrays, user
functions and `unknown`. Arrays are shared objects, exactly as in JScript. What it does not model is never guessed:

- a call of something it does not know (`WScript.Echo`, `x.open`, an ActiveX object) gives `unknown`, and an array
  handed to it may be changed there, so it is not believed afterwards;
- a condition, a collection or a loop count it cannot decide, a statement that ends in an error or a spent budget,
  a `try`, a `switch`, a `for in`: the names the statement may write (and what any function may write) become unknown;
- `eval`, `Function`, `execScript`, `setTimeout` and the like may write anything: every variable becomes unknown.

Nothing is executed: the values come from the same pure operations the other folds use, under a budget (steps,
rounds, call depth, time). The pass writes a value where the script reads a variable at the top level, outside
loops and function bodies, when the variable was set by something other than a plain string literal.
"""
from __future__ import annotations

import math
import re
import time

from . import PlagEval, PlagJsParse
from .PlagInterpCore import LAYER_SECONDS, Budget, Stop, Unsupported
from .PlagPassApi import Kind, Pass, PassResult, Record

UNKNOWN = PlagEval.UNKNOWN
MAX_STRING = 200_000
MAX_ARRAY = 200_000
MAX_CALL_DEPTH = 32
MAX_INT = 1 << 53
MAX_VALUE_CHARS = 100_000


class _Undefined:
    def __repr__(self):
        return "undefined"


class _Null:
    def __repr__(self):
        return "null"


UNDEFINED = _Undefined()
NULL = _Null()


class JsArray(list):
    """An array. `tainted`: it was handed to code this reader does not see, so what it holds is not known."""
    tainted = False


class JsFunction:
    __slots__ = ("body", "name", "params", "scope")

    def __init__(self, name, params, body, scope):
        self.name, self.params, self.body, self.scope = name, params, body, scope


class JsRegex:
    __slots__ = ("body", "flags")

    def __init__(self, body, flags):
        self.body, self.flags = body, flags


class _Return(Exception):
    def __init__(self, value):
        super().__init__()
        self.value = value


class _Break(Exception):
    pass


class _Continue(Exception):
    pass


class Scope:
    __slots__ = ("origin", "parent", "vars")

    def __init__(self, parent=None):
        self.vars: dict = {}
        self.parent = parent
        self.origin: dict = {}                      # name -> True when something other than a plain literal set it

    def find(self, name):
        scope = self
        while scope is not None:
            if name in scope.vars:
                return scope
            scope = scope.parent
        return None


# ---- JavaScript's conversions -------------------------------------------------------------------------

_WS = " \t\n\r\f\v ﻿  "
_NUMBER_RE = re.compile(r"[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?")


def to_str(value):
    if value is UNKNOWN:
        return UNKNOWN
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return str(int(value)) if value.is_integer() and abs(value) < 1e21 else UNKNOWN
    if value is UNDEFINED:
        return "undefined"
    if value is NULL:
        return "null"
    if isinstance(value, JsArray):
        if value.tainted:
            return UNKNOWN
        parts = []
        for item in value:
            piece = "" if item is UNDEFINED or item is NULL else to_str(item)
            if piece is UNKNOWN:
                return UNKNOWN
            parts.append(piece)
        return ",".join(parts)
    return UNKNOWN


def to_num(value):
    if value is UNKNOWN:
        return UNKNOWN
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return value
    if value is NULL:
        return 0
    if isinstance(value, str):
        text = value.strip(_WS)
        if not text:
            return 0
        if re.fullmatch(r"0[xX][0-9a-fA-F]+", text):
            return int(text, 16)
        if _NUMBER_RE.fullmatch(text):
            number = float(text)
            return int(number) if number.is_integer() and abs(number) < MAX_INT else number
        return UNKNOWN                              # NaN
    if isinstance(value, JsArray):
        text = to_str(value)
        return UNKNOWN if text is UNKNOWN else to_num(text)
    return UNKNOWN


def truthy(value):
    if value is UNKNOWN:
        return UNKNOWN
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return len(value) > 0
    if value is UNDEFINED or value is NULL:
        return False
    return True                                     # arrays, functions, regular expressions


def to_int32(value):
    number = to_num(value)
    if number is UNKNOWN:
        return UNKNOWN
    if isinstance(number, float):
        if not math.isfinite(number):
            return UNKNOWN
        number = int(number)
    number &= 0xFFFFFFFF
    return number - (1 << 32) if number >= (1 << 31) else number


def exact(number):
    """A number as the interpreter keeps it: a whole number as an int, anything past 2 to the 53 not at all."""
    if isinstance(number, float):
        if not math.isfinite(number):
            return UNKNOWN
        if number.is_integer() and abs(number) < MAX_INT:
            return int(number)
        return number
    return number if abs(number) <= MAX_INT else UNKNOWN


def loose_equal(a, b):
    if a is UNKNOWN or b is UNKNOWN:
        return UNKNOWN
    na = isinstance(a, (int, float)) and not isinstance(a, bool)
    nb = isinstance(b, (int, float)) and not isinstance(b, bool)
    if isinstance(a, str) and isinstance(b, str):
        return a == b
    if na and nb:
        return a == b
    if (a is UNDEFINED or a is NULL) and (b is UNDEFINED or b is NULL):
        return True
    if (a is UNDEFINED or a is NULL) or (b is UNDEFINED or b is NULL):
        return False if not isinstance(a, (JsArray, JsFunction)) and not isinstance(b, (JsArray, JsFunction)) else UNKNOWN
    if isinstance(a, bool) and isinstance(b, bool):
        return a == b
    if (na and isinstance(b, str)) or (isinstance(a, str) and nb) or isinstance(a, bool) or isinstance(b, bool):
        x, y = to_num(a), to_num(b)
        return UNKNOWN if x is UNKNOWN or y is UNKNOWN else x == y
    return UNKNOWN


def strict_equal(a, b):
    if a is UNKNOWN or b is UNKNOWN:
        return UNKNOWN
    na = isinstance(a, (int, float)) and not isinstance(a, bool)
    nb = isinstance(b, (int, float)) and not isinstance(b, bool)
    if na and nb:
        return a == b
    if isinstance(a, str) and isinstance(b, str):
        return a == b
    if isinstance(a, bool) and isinstance(b, bool):
        return a == b
    if (a is UNDEFINED and b is UNDEFINED) or (a is NULL and b is NULL):
        return True
    if isinstance(a, (JsArray, JsFunction)) or isinstance(b, (JsArray, JsFunction)):
        return a is b if (type(a) is type(b)) else False
    return False


def _binary(op: str, a, b):
    if a is UNKNOWN or b is UNKNOWN:
        return UNKNOWN
    if op == "+":
        if isinstance(a, JsArray) or isinstance(b, JsArray) or isinstance(a, str) or isinstance(b, str):
            if isinstance(a, JsFunction) or isinstance(b, JsFunction):
                return UNKNOWN
            x, y = to_str(a), to_str(b)
            if x is UNKNOWN or y is UNKNOWN or len(x) + len(y) > MAX_STRING:
                return UNKNOWN
            return x + y
        x, y = to_num(a), to_num(b)
        return UNKNOWN if x is UNKNOWN or y is UNKNOWN else exact(x + y)
    if op in ("-", "*", "/", "%"):
        x, y = to_num(a), to_num(b)
        if x is UNKNOWN or y is UNKNOWN:
            return UNKNOWN
        if op == "-":
            return exact(x - y)
        if op == "*":
            return exact(x * y)
        if y == 0:
            return UNKNOWN                          # Infinity or NaN
        if op == "/":
            return exact(x // y) if isinstance(x, int) and isinstance(y, int) and x % y == 0 else exact(x / y)
        if isinstance(x, int) and isinstance(y, int):
            r = abs(x) % abs(y)
            return -r if x < 0 else r
        return exact(math.fmod(x, y))
    if op in ("&", "|", "^"):
        x, y = to_int32(a), to_int32(b)
        if x is UNKNOWN or y is UNKNOWN:
            return UNKNOWN
        return to_int32(x & y if op == "&" else x | y if op == "|" else x ^ y)
    if op in ("<<", ">>", ">>>"):
        x, y = to_int32(a), to_int32(b)
        if x is UNKNOWN or y is UNKNOWN:
            return UNKNOWN
        count = y & 31
        if op == "<<":
            return to_int32(x << count)
        if op == ">>":
            return x >> count
        return (x & 0xFFFFFFFF) >> count
    if op in ("<", ">", "<=", ">="):
        if isinstance(a, str) and isinstance(b, str):
            x, y = a, b
        else:
            x, y = to_num(a), to_num(b)
            if x is UNKNOWN or y is UNKNOWN or isinstance(a, JsFunction) or isinstance(b, JsFunction):
                return UNKNOWN
        return x < y if op == "<" else x > y if op == ">" else x <= y if op == "<=" else x >= y
    if op == "==":
        return loose_equal(a, b)
    if op == "!=":
        r = loose_equal(a, b)
        return r if r is UNKNOWN else not r
    if op == "===":
        return strict_equal(a, b)
    if op == "!==":
        r = strict_equal(a, b)
        return r if r is UNKNOWN else not r
    return UNKNOWN


# ---- regular expressions and the string library ---------------------------------------------------------

_SAFE_REGEX_RE = re.compile(r"(?:[^\\\[\](){}.*+?|^$/]|\\[\\/.*+?|^$()\[\]{}dw\-]|\[\^?(?:[^\\\]]|\\[\\\]dw\-])+\]|[()|.^$*+?]|\{\d+(?:,\d*)?\})+")


def _compile(regex: JsRegex):
    body = regex.body
    if not body or len(body) > 200 or not _SAFE_REGEX_RE.fullmatch(body) or "." in body:
        return None
    if set(regex.flags) - {"g", "i"} or PlagEval._regex_is_risky(body):
        return None
    try:
        return re.compile(body, re.ASCII | (re.IGNORECASE if "i" in regex.flags else 0))
    except re.error:
        return None


def _index(value, length: int, default: int) -> int | None:
    """A slice or substring position: undefined is the default, a number is cut to the string."""
    if value is UNDEFINED:
        return default
    number = to_num(value)
    if number is UNKNOWN:
        return None
    return int(number) if abs(number) < MAX_INT else None


def _ascii(text: str) -> bool:
    return all(ord(c) < 128 for c in text)


def string_method(text: str, name: str, args: list):
    n = len(args)
    if name == "charAt" and n <= 1:
        i = _index(args[0] if n else 0, len(text), 0)
        return UNKNOWN if i is None else (text[i] if 0 <= i < len(text) else "")
    if name == "charCodeAt" and n <= 1:
        i = _index(args[0] if n else 0, len(text), 0)
        return UNKNOWN if i is None or not 0 <= i < len(text) else ord(text[i])
    if name == "substr" and 1 <= n <= 2:
        start = _index(args[0], len(text), 0)
        length = _index(args[1], len(text), len(text)) if n == 2 else len(text)
        if start is None or length is None or start < 0:
            return UNKNOWN                          # a negative start counts from the end in ES5 and not in JScript
        start = min(start, len(text))
        return text[start:start + length] if length > 0 else ""
    if name == "substring" and 1 <= n <= 2:
        a = _index(args[0], len(text), 0)
        b = _index(args[1], len(text), len(text)) if n == 2 else len(text)
        if a is None or b is None:
            return UNKNOWN
        a, b = min(max(a, 0), len(text)), min(max(b, 0), len(text))
        return text[min(a, b):max(a, b)]
    if name == "slice" and 1 <= n <= 2:
        a = _index(args[0], len(text), 0)
        b = _index(args[1], len(text), len(text)) if n == 2 else len(text)
        if a is None or b is None:
            return UNKNOWN
        a = max(len(text) + a, 0) if a < 0 else min(a, len(text))
        b = max(len(text) + b, 0) if b < 0 else min(b, len(text))
        return text[a:b]
    if name in ("indexOf", "lastIndexOf") and n == 1 and isinstance(args[0], str):
        return text.find(args[0]) if name == "indexOf" else text.rfind(args[0])
    if name in ("toUpperCase", "toLowerCase") and n == 0 and _ascii(text):
        return text.upper() if name == "toUpperCase" else text.lower()
    if name == "concat":
        pieces = [to_str(a) for a in args]
        return UNKNOWN if any(p is UNKNOWN for p in pieces) or len(text) + sum(map(len, pieces)) > MAX_STRING else text + "".join(pieces)
    if name == "trim" and n == 0:
        return text.strip(_WS)
    if name == "split" and 1 <= n <= 2 and isinstance(args[0], str):
        sep = args[0]
        limit = _index(args[1], len(text), MAX_ARRAY) if n == 2 else MAX_ARRAY
        if limit is None or len(text) > MAX_ARRAY:
            return UNKNOWN
        parts = list(text) if sep == "" else text.split(sep)
        return JsArray(parts[:max(limit, 0)])
    if name == "replace" and n == 2 and isinstance(args[1], str) and "$" not in args[1]:
        pattern = args[0]
        if isinstance(pattern, str):
            return text.replace(pattern, args[1], 1) if pattern else args[1] + text
        if isinstance(pattern, JsRegex):
            compiled = _compile(pattern)
            if compiled is None:
                return UNKNOWN
            return compiled.sub(lambda _m: args[1], text, count=0 if "g" in pattern.flags else 1)
    return UNKNOWN


def parse_int(text, radix):
    """`parseInt` as ECMAScript 5 defines it; an engine-dependent case (a leading zero, which older engines read as
    octal) is not decided."""
    s = to_str(text)
    if s is UNKNOWN:
        return UNKNOWN
    s = s.strip(_WS)
    r = 0 if radix is UNDEFINED else to_int32(radix)
    if r is UNKNOWN:
        return UNKNOWN
    sign = 1
    if s[:1] in ("+", "-") and s:
        sign = -1 if s[0] == "-" else 1
        s = s[1:]
    strip_prefix = True
    if r != 0:
        if r < 2 or r > 36:
            return UNKNOWN                          # NaN
        if r != 16:
            strip_prefix = False
    else:
        r = 10
        if len(s) > 1 and s[0] == "0" and s[1].isdigit():
            return UNKNOWN                          # octal in older engines, decimal in ES5
    if strip_prefix and s[:2] in ("0x", "0X"):
        s, r = s[2:], 16
    digits = "0123456789abcdefghijklmnopqrstuvwxyz"[:r]
    end = 0
    while end < len(s) and s[end].lower() in digits:
        end += 1
    if end == 0:
        return UNKNOWN                              # NaN
    return exact(sign * int(s[:end], r))


def unescape(text: str):
    def piece(m):
        return chr(int(m.group(1) or m.group(2), 16))
    result = re.sub(r"%u([0-9a-fA-F]{4})|%([0-9a-fA-F]{2})", piece, text)
    return result if all(not 0xD800 <= ord(c) <= 0xDFFF for c in result) else UNKNOWN


# ---- the interpreter ---------------------------------------------------------------------------------

_OPAQUE_CALLS = frozenset({"eval", "Function", "execScript", "setTimeout", "setInterval", "ExecuteGlobal", "Execute"})
_BUILTIN_GLOBALS = frozenset({"String", "Array", "Object", "Function", "Number", "Boolean", "Math", "RegExp", "Date", "JSON",
                              "Error"})
_TAMPER_CALLS = frozenset({"defineProperty", "defineProperties", "__defineGetter__", "__defineSetter__", "setPrototypeOf"})
_JUMPS = ("return", "break", "continue", "throw")


class Result:
    """What running a program gave: the reads at the top level that have a string value, and what it believes."""

    def __init__(self):
        self.reads: list = []                       # (position, name, value)
        self.variables: dict = {}                   # name -> value, at the end, strings only
        self.gave_up = False


class Interp:
    def __init__(self, program: list, budget: Budget):
        self.program = program
        self.budget = budget
        self.globals = Scope()
        self.result = Result()
        self.once = True
        self.depth = 0
        self._function_writes: set | None = None

    # -- running
    def tampers_with_builtins(self) -> bool:
        """The program changes what the language's own methods do (`String.prototype.charAt = ...`, an assignment to a
        property of `Array` or `Math`, `Object.defineProperty`): no value from a method of the library is then believed."""
        stack = list(self.program)
        while stack:
            node = stack.pop()
            if isinstance(node, list):
                stack.extend(node)
                continue
            if not isinstance(node, tuple) or not node:
                continue
            if node[0] == "assign" and len(node) >= 3 and isinstance(node[2], tuple):
                target, names = node[2], []
                while isinstance(target, tuple) and target and target[0] in ("member", "index"):
                    if target[0] == "member":
                        names.append(target[2])
                    elif target[2][0] == "str":
                        names.append(target[2][1])
                    target = target[1]
                root = target[1] if isinstance(target, tuple) and target and target[0] == "name" else None
                if "prototype" in names or "__proto__" in names or (root in _BUILTIN_GLOBALS and names):
                    return True
            elif node[0] == "call" and isinstance(node[1], tuple) and node[1][0] == "member" and node[1][2] in _TAMPER_CALLS:
                return True
            stack.extend(child for child in node[1:] if isinstance(child, (tuple, list)))
        return False

    def run(self) -> Result:
        if self.tampers_with_builtins():
            self.result.gave_up = True
            return self.result
        self.hoist(self.program, self.globals)
        for statement in self.program:
            self.top(statement)
        for name, value in self.globals.vars.items():
            if isinstance(value, str) and self.globals.origin.get(name, True) and len(value) <= MAX_VALUE_CHARS:
                self.result.variables[name] = value
        return self.result

    def top(self, statement) -> None:
        try:
            self.exec(statement, self.globals)
        except (Unsupported, Stop, RecursionError, _Break, _Continue, _Return):
            self.result.gave_up = True
            self.forget(statement)

    def hoist(self, statements: list, scope: Scope) -> None:
        for name in self.declared(statements):
            scope.vars.setdefault(name, UNDEFINED)
            scope.origin.setdefault(name, True)
        for statement in statements:
            if statement[0] == "fdecl":
                scope.vars[statement[1]] = JsFunction(statement[1], statement[2], statement[3], scope)

    def declared(self, statements: list) -> list:
        names: list = []

        def visit(node):
            if not isinstance(node, tuple) or not node:
                return
            kind = node[0]
            if kind == "var":
                names.extend(name for name, _init in node[1])
            elif kind == "forin":
                names.append(node[1])
            if kind in ("fdecl", "func"):
                return                              # a function's own names are its own
            for child in node[1:]:
                if isinstance(child, tuple):
                    visit(child)
                elif isinstance(child, list):
                    for item in child:
                        visit(item) if isinstance(item, tuple) else [visit(x) for x in (item if isinstance(item, (list, tuple)) else ())]
        for statement in statements:
            visit(statement)
        return names

    # -- what a statement may write
    def written(self, node) -> set:
        names: set = set()

        def root(target):
            while target[0] in ("member", "index"):
                target = target[1]
            return target[1] if target[0] == "name" else None

        def visit(n):
            if isinstance(n, list):
                for item in n:
                    visit(item)
                return
            if not isinstance(n, tuple) or not n:
                return
            kind = n[0]
            if kind == "var":
                names.update(name for name, _init in n[1])
            elif kind == "forin":
                names.add(n[1])
            elif kind == "fdecl":
                names.add(n[1])
            elif kind == "assign":
                base = root(n[2])
                if base:
                    names.add(base)
            elif kind == "update":
                base = root(n[3])
                if base:
                    names.add(base)
            elif kind == "call":
                callee = n[1]
                for arg in n[2]:
                    base = root(arg) if arg[0] in ("name", "member", "index") else None
                    if base:
                        names.add(base)             # an array handed to a call may be changed there
                if callee[0] == "member":
                    base = root(callee)
                    if base:
                        names.add(base)             # `a.push(...)`, `a.reverse()`
            elif kind == "new":
                for arg in n[2]:
                    base = root(arg) if arg[0] in ("name", "member", "index") else None
                    if base:
                        names.add(base)
            for child in n[1:]:
                if isinstance(child, (tuple, list)):
                    visit(child)
        visit(node)
        if self.mentions_call(node):
            names |= self.function_writes()
        return names

    def mentions_call(self, node) -> bool:
        if isinstance(node, list):
            return any(self.mentions_call(item) for item in node)
        if not isinstance(node, tuple) or not node:
            return False
        if node[0] in ("call", "new"):
            return True
        return any(self.mentions_call(child) for child in node[1:] if isinstance(child, (tuple, list)))

    def function_writes(self) -> set:
        """Names that some function of the program assigns without declaring them: what any call may change."""
        if self._function_writes is not None:
            return self._function_writes
        found: set = set()

        def functions(n):
            if isinstance(n, list):
                for item in n:
                    functions(item)
                return
            if not isinstance(n, tuple) or not n:
                return
            if n[0] == "fdecl":
                inspect(n[2], n[3])
            elif n[0] == "func":
                inspect(n[2], n[3])
            for child in n[1:]:
                if isinstance(child, (tuple, list)):
                    functions(child)

        def inspect(params, body):
            own = set(params) | set(self.declared(body))
            for name in self._plain_writes(body):
                if name not in own:
                    found.add(name)
        functions(self.program)
        self._function_writes = found
        return found

    def _plain_writes(self, body) -> set:
        saved = self._function_writes
        self._function_writes = set()               # stops the recursion through mentions_call
        try:
            return self.written(body)
        finally:
            self._function_writes = saved

    def has_jump(self, node) -> bool:
        if isinstance(node, list):
            return any(self.has_jump(item) for item in node)
        if not isinstance(node, tuple) or not node:
            return False
        if node[0] in _JUMPS:
            return True
        if node[0] in ("func", "fdecl"):
            return False
        return any(self.has_jump(child) for child in node[1:] if isinstance(child, (tuple, list)))

    def has_opaque_call(self, node) -> bool:
        if isinstance(node, list):
            return any(self.has_opaque_call(item) for item in node)
        if not isinstance(node, tuple) or not node:
            return False
        if node[0] in ("call", "new") and node[1][0] == "name" and node[1][1] in _OPAQUE_CALLS:
            return True
        return any(self.has_opaque_call(child) for child in node[1:] if isinstance(child, (tuple, list)))

    def forget(self, node, scope: Scope | None = None) -> None:
        """The statement was not followed: what it may have written, and what any call may have, is unknown. `scope`
        is where it stands: inside a function the names it writes are the function's own as well as the script's."""
        scope = scope or self.globals
        if self.has_opaque_call(node):
            link = scope
            while link is not None:
                for scope_name in list(link.vars):
                    value = link.vars[scope_name]
                    if isinstance(value, JsArray):
                        value.tainted = True
                    if not isinstance(value, JsFunction):
                        link.vars[scope_name] = UNKNOWN
                link = link.parent
            return
        for name in self.written(node):
            found = scope.find(name) or self.globals
            value = found.vars.get(name)
            if isinstance(value, JsArray):
                value.tainted = True
            found.vars[name] = UNKNOWN
            found.origin[name] = True

    # -- statements
    def exec(self, node, scope: Scope) -> None:
        self.budget.step()
        kind = node[0]
        if kind == "var":
            for name, init in node[1]:
                if init is not None:
                    value = self.eval(init, scope)
                    self.assign_name(name, value, scope, computed=not _literal(init), declare=True)
        elif kind == "expr":
            self.eval(node[1], scope)
        elif kind == "if":
            verdict = truthy(self.eval(node[1], scope))
            if verdict is UNKNOWN:
                if self.has_jump(node):
                    raise Unsupported("a jump the condition may take")
                self.forget(node, scope)
            elif verdict:
                self.exec(node[2], scope)
            elif node[3] is not None:
                self.exec(node[3], scope)
        elif kind == "block":
            for statement in node[1]:
                self.exec(statement, scope)
        elif kind == "for":
            self.loop_for(node, scope)
        elif kind == "while":
            self.loop_while(node, scope)
        elif kind == "do":
            self.loop_do(node, scope)
        elif kind == "return":
            raise _Return(UNDEFINED if node[1] is None else self.eval(node[1], scope))
        elif kind == "break":
            raise _Break
        elif kind == "continue":
            raise _Continue
        elif kind == "fdecl" or kind == "empty":
            return
        elif kind in ("try", "switch", "forin"):
            if self.has_jump(node):
                raise Unsupported(f"a jump in a {kind}")
            self.forget(node, scope)
        elif kind == "throw":
            raise Unsupported("a throw")
        else:
            raise Unsupported(f"a {kind} statement")

    def run_body(self, body, scope: Scope) -> bool:
        """One round of a loop body; True when `break` ended the loop."""
        try:
            self.exec(body, scope)
        except _Continue:
            pass
        except _Break:
            return True
        return False

    def loop_for(self, node, scope: Scope) -> None:
        _kind, init, cond, step, body = node
        saved, self.once = self.once, False
        try:
            if init is not None:
                self.exec(init, scope)
            while True:
                self.budget.iterate()
                if cond is not None:
                    verdict = truthy(self.eval(cond, scope))
                    if verdict is UNKNOWN:
                        raise Unsupported("a loop condition it cannot read")
                    if not verdict:
                        return
                if self.run_body(body, scope):
                    return
                if step is not None:
                    self.eval(step, scope)
        finally:
            self.once = saved

    def loop_while(self, node, scope: Scope) -> None:
        saved, self.once = self.once, False
        try:
            while True:
                self.budget.iterate()
                verdict = truthy(self.eval(node[1], scope))
                if verdict is UNKNOWN:
                    raise Unsupported("a loop condition it cannot read")
                if not verdict or self.run_body(node[2], scope):
                    return
        finally:
            self.once = saved

    def loop_do(self, node, scope: Scope) -> None:
        saved, self.once = self.once, False
        try:
            while True:
                self.budget.iterate()
                if self.run_body(node[1], scope):
                    return
                verdict = truthy(self.eval(node[2], scope))
                if verdict is UNKNOWN:
                    raise Unsupported("a loop condition it cannot read")
                if not verdict:
                    return
        finally:
            self.once = saved

    # -- variables
    def assign_name(self, name: str, value, scope: Scope, computed: bool, declare: bool = False) -> None:
        target = scope.find(name) or self.globals
        if declare and target is not scope and name not in scope.vars:
            target = scope if scope is not self.globals and scope.find(name) is None else target
        target.vars[name] = value
        target.origin[name] = computed

    def read_name(self, name: str, scope: Scope, position: int | None):
        found = scope.find(name)
        if found is None:
            return {"undefined": UNDEFINED, "null": NULL, "true": True, "false": False}.get(name, UNKNOWN)
        value = found.vars[name]
        if (position is not None and self.once and self.depth == 0 and isinstance(value, str)
                and found.origin.get(name, True) and len(value) <= MAX_VALUE_CHARS):
            self.result.reads.append((position, name, value))
        return value

    # -- expressions
    def eval(self, node, scope: Scope):
        self.budget.step()
        kind = node[0]
        if kind == "num" or kind == "str":
            return node[1]
        if kind == "name":
            if node[1] in ("true", "false", "null", "undefined") and scope.find(node[1]) is None:
                return self.read_name(node[1], scope, None)
            return self.read_name(node[1], scope, node[2])
        if kind == "array":
            items = [self.eval(e, scope) for e in node[1]]
            return JsArray(items)
        if kind == "regex":
            return JsRegex(node[1], node[2])
        if kind == "func":
            return JsFunction(node[1], node[2], node[3], scope)
        if kind == "unary":
            return self.eval_unary(node, scope)
        if kind == "bin":
            return self.eval_bin(node, scope)
        if kind == "logic":
            left = self.eval(node[2], scope)
            verdict = truthy(left)
            if verdict is UNKNOWN:
                return UNKNOWN
            if node[1] == "&&":
                return self.eval(node[3], scope) if verdict else left
            return left if verdict else self.eval(node[3], scope)
        if kind == "cond":
            verdict = truthy(self.eval(node[1], scope))
            if verdict is UNKNOWN:
                return UNKNOWN
            return self.eval(node[2] if verdict else node[3], scope)
        if kind == "seq":
            value = UNDEFINED
            for item in node[1]:
                value = self.eval(item, scope)
            return value
        if kind == "member" or kind == "index":
            return self.eval_get(node, scope)
        if kind == "assign":
            return self.eval_assign(node, scope)
        if kind == "update":
            return self.eval_update(node, scope)
        if kind == "call":
            return self.eval_call(node, scope)
        if kind == "new":
            return self.eval_new(node, scope)
        if kind in ("object", "this"):
            return UNKNOWN
        raise Unsupported(f"a {kind} expression")

    def eval_unary(self, node, scope: Scope):
        op, operand = node[1], node[2]
        if op == "typeof":
            if operand[0] == "name" and scope.find(operand[1]) is None and operand[1] not in ("undefined", "null", "true", "false"):
                return UNKNOWN                      # may be a global of the host
            value = self.eval(operand, scope)
            if value is UNKNOWN:
                return UNKNOWN
            return ("string" if isinstance(value, str) else "boolean" if isinstance(value, bool)
                    else "number" if isinstance(value, (int, float)) else "undefined" if value is UNDEFINED
                    else "function" if isinstance(value, JsFunction) else "object")
        if op == "void":
            self.eval(operand, scope)
            return UNDEFINED
        if op == "delete":
            if operand[0] in ("member", "index"):
                self.taint(self.eval(operand[1], scope))    # an element or a property is gone: what it was part of is not known
            return UNKNOWN
        value = self.eval(operand, scope)
        if value is UNKNOWN:
            return UNKNOWN
        if op == "!":
            verdict = truthy(value)
            return verdict if verdict is UNKNOWN else not verdict
        if op == "-":
            number = to_num(value)
            return UNKNOWN if number is UNKNOWN else exact(-number)
        if op == "+":
            return to_num(value)
        if op == "~":
            number = to_int32(value)
            return UNKNOWN if number is UNKNOWN else ~number
        return UNKNOWN

    def eval_bin(self, node, scope: Scope):
        op = node[1]
        a = self.eval(node[2], scope)
        b = self.eval(node[3], scope)
        if op in ("in", "instanceof"):
            return UNKNOWN
        return _binary(op, a, b)

    def eval_get(self, node, scope: Scope):
        target = self.eval(node[1], scope)
        if node[0] == "member":
            key = node[2]
        else:
            key = self.eval(node[2], scope)
        if target is UNKNOWN or key is UNKNOWN:
            return UNKNOWN
        if isinstance(target, str):
            if key == "length":
                return len(target)
            return UNKNOWN                          # `s[i]` is a character in ES5 and undefined in JScript
        if isinstance(target, JsArray):
            if target.tainted:
                return UNKNOWN
            if key == "length":
                return len(target)
            number = to_num(key) if not isinstance(key, str) or key.isdigit() else UNKNOWN
            if number is UNKNOWN or isinstance(number, float):
                return UNKNOWN
            return target[number] if 0 <= number < len(target) else UNDEFINED
        return UNKNOWN

    def eval_assign(self, node, scope: Scope):
        _kind, op, target, expr = node
        if target[0] == "name":
            name = target[1]
            value = self.eval(expr, scope)
            if op != "=":
                current = scope.find(name)
                old = current.vars[name] if current is not None else UNKNOWN
                value = _binary(op[:-1], old, value)
            self.assign_name(name, value, scope, computed=op != "=" or not _literal(expr))
            return value
        value = self.eval(expr, scope)
        holder = self.eval(target[1], scope)
        key = target[2] if target[0] == "member" else self.eval(target[2], scope)
        if not isinstance(holder, JsArray) or holder.tainted or key is UNKNOWN or value is UNKNOWN and op != "=":
            self.taint(holder)
            return UNKNOWN
        index = to_num(key) if not isinstance(key, str) or key.isdigit() else UNKNOWN
        if index is UNKNOWN or isinstance(index, float) or not 0 <= index <= len(holder) or index >= MAX_ARRAY:
            holder.tainted = True                   # `length`, a hole, a property: not modelled
            return UNKNOWN
        if op != "=":
            old = holder[index] if index < len(holder) else UNDEFINED
            value = _binary(op[:-1], old, value)
        if index == len(holder):
            holder.append(value)
        else:
            holder[index] = value
        return value

    def taint(self, value) -> None:
        if isinstance(value, JsArray):
            value.tainted = True

    def eval_update(self, node, scope: Scope):
        _kind, op, prefix, target = node
        delta = 1 if op == "++" else -1
        if target[0] == "name":
            found = scope.find(target[1])
            old = to_num(found.vars[target[1]]) if found is not None else UNKNOWN
            new = UNKNOWN if old is UNKNOWN else exact(old + delta)
            self.assign_name(target[1], new, scope, computed=True)
            return new if prefix else old
        holder = self.eval(target[1], scope)
        key = target[2] if target[0] == "member" else self.eval(target[2], scope)
        index = to_num(key) if isinstance(holder, JsArray) and not holder.tainted and key is not UNKNOWN else UNKNOWN
        if isinstance(index, int) and 0 <= index < len(holder) and not isinstance(key, bool):
            old = to_num(holder[index])
            new = UNKNOWN if old is UNKNOWN else exact(old + delta)
            holder[index] = new
            return new if prefix else old
        self.taint(holder)
        return UNKNOWN

    # -- calls
    def eval_new(self, node, scope: Scope):
        callee = node[1]
        args = [self.eval(a, scope) for a in node[2]]
        for arg in args:
            self.taint(arg)
        if callee[0] == "name" and callee[1] in _OPAQUE_CALLS and scope.find(callee[1]) is None:
            raise Unsupported("code made at run time")
        if callee[0] == "name" and callee[1] == "Array" and scope.find("Array") is None:
            if len(args) == 1 and isinstance(args[0], int) and not isinstance(args[0], bool) and 0 <= args[0] <= 10_000:
                return JsArray([UNDEFINED] * args[0])
            if len(args) != 1 and all(a is not UNKNOWN for a in args):
                return JsArray(args)
        if callee[0] == "name" and callee[1] in _OPAQUE_CALLS:
            raise Unsupported("code made at run time")
        return UNKNOWN

    def eval_call(self, node, scope: Scope):
        callee, arg_nodes = node[1], node[2]
        if callee[0] == "name" and callee[1] in _OPAQUE_CALLS and scope.find(callee[1]) is None:
            for argument in arg_nodes:
                self.eval(argument, scope)          # the code it is given is read: that is what a stage is made from
            raise Unsupported("code run at run time")
        # a method: the receiver and its name
        receiver, method = None, None
        if callee[0] == "member":
            receiver, method = callee[1], callee[2]
        elif callee[0] == "index":
            # `a['push'](x)` and `s[name](i)`: a method whose name is computed. A name that is known is the method.
            key = self.eval(callee[2], scope)
            if isinstance(key, str):
                receiver, method = callee[1], key
            else:
                self.taint(self.eval(callee[1], scope))
                for argument in arg_nodes:
                    self.taint(self.eval(argument, scope))
                return UNKNOWN
        function = None
        if receiver is None:
            if callee[0] == "name":
                found = scope.find(callee[1])
                function = found.vars[callee[1]] if found is not None else UNKNOWN
                global_name = callee[1] if found is None else None
            else:
                function = self.eval(callee, scope)
                global_name = None
        else:
            global_name = None
        args = [self.eval(a, scope) for a in arg_nodes]
        if receiver is not None:
            return self.call_method(receiver, method, args, scope)
        if isinstance(function, JsFunction):
            return self.call_function(function, args)
        if global_name is not None:
            return self.call_global(global_name, args)
        for arg in args:
            self.taint(arg)
        return UNKNOWN

    def call_function(self, function: JsFunction, args: list):
        if self.depth >= MAX_CALL_DEPTH:
            raise Stop("call depth")
        self.budget.enter()
        self.depth += 1
        saved, self.once = self.once, False
        try:
            local = Scope(function.scope)
            for i, param in enumerate(function.params):
                local.vars[param] = args[i] if i < len(args) else UNDEFINED
                local.origin[param] = True
            self.hoist(function.body, local)
            try:
                for statement in function.body:
                    self.exec(statement, local)
            except _Return as flow:
                return flow.value
            except (_Break, _Continue):
                raise Unsupported("break outside a loop") from None
            return UNDEFINED
        finally:
            self.once = saved
            self.depth -= 1
            self.budget.leave()

    def call_global(self, name: str, args: list):
        if any(a is UNKNOWN for a in args):
            for arg in args:
                self.taint(arg)
            return UNKNOWN
        if name == "parseInt" and 1 <= len(args) <= 2:
            return parse_int(args[0], args[1] if len(args) == 2 else UNDEFINED)
        if name == "unescape" and len(args) == 1 and isinstance(args[0], str):
            return unescape(args[0])
        if name == "String" and len(args) == 1:
            return to_str(args[0])
        if name == "Number" and len(args) == 1:
            return to_num(args[0])
        for arg in args:
            self.taint(arg)
        return UNKNOWN

    def call_method(self, receiver_node, method: str, args: list, scope: Scope):
        # String.fromCharCode(...), String.fromCharCode.apply(null, [...]), Math.floor(...)
        if receiver_node[0] == "name" and scope.find(receiver_node[1]) is None:
            owner = receiver_node[1]
            if any(a is UNKNOWN for a in args):
                return UNKNOWN
            if owner == "String" and method == "fromCharCode":
                return from_char_codes(args)
            if owner == "Math" and method in ("floor", "ceil", "abs", "round") and len(args) == 1:
                number = to_num(args[0])
                if number is UNKNOWN:
                    return UNKNOWN
                fn = {"floor": math.floor, "ceil": math.ceil, "abs": abs, "round": lambda x: math.floor(x + 0.5)}[method]
                return exact(fn(number))
            if owner == "Math" and method in ("min", "max") and args:
                numbers = [to_num(a) for a in args]
                if any(n is UNKNOWN for n in numbers):
                    return UNKNOWN
                return min(numbers) if method == "min" else max(numbers)
            for arg in args:
                self.taint(arg)
            return UNKNOWN
        if receiver_node[0] == "member" and receiver_node[2] == "fromCharCode" and receiver_node[1][0] == "name" \
                and receiver_node[1][1] == "String" and scope.find("String") is None and method in ("apply", "call"):
            if any(a is UNKNOWN for a in args):
                return UNKNOWN
            if method == "apply" and len(args) == 2 and isinstance(args[1], JsArray) and not args[1].tainted:
                return from_char_codes(list(args[1]))
            if method == "call" and len(args) >= 1:
                return from_char_codes(args[1:])
            return UNKNOWN
        target = self.eval(receiver_node, scope)
        if target is UNKNOWN or any(a is UNKNOWN for a in args if method not in ("push",)):
            self.taint(target)
            for arg in args:
                self.taint(arg)
            return UNKNOWN
        if isinstance(target, str):
            return string_method(target, method, args)
        if isinstance(target, JsArray) and not target.tainted:
            return self.array_method(target, method, args)
        for arg in args:
            self.taint(arg)
        return UNKNOWN

    def array_method(self, array: JsArray, method: str, args: list):
        n = len(args)
        if method == "join" and n <= 1:
            sep = "," if n == 0 or args[0] is UNDEFINED else to_str(args[0])
            if sep is UNKNOWN:
                return UNKNOWN
            parts = []
            for item in array:
                piece = "" if item is UNDEFINED or item is NULL else to_str(item)
                if piece is UNKNOWN:
                    return UNKNOWN
                parts.append(piece)
            result = sep.join(parts)
            return result if len(result) <= MAX_STRING else UNKNOWN
        if method == "reverse" and n == 0:
            array.reverse()
            return array
        if method == "slice" and 1 <= n <= 2:
            a = _index(args[0], len(array), 0)
            b = _index(args[1], len(array), len(array)) if n == 2 else len(array)
            if a is None or b is None:
                return UNKNOWN
            a = max(len(array) + a, 0) if a < 0 else min(a, len(array))
            b = max(len(array) + b, 0) if b < 0 else min(b, len(array))
            return JsArray(array[a:b])
        if method == "concat":
            out = JsArray(array)
            for arg in args:
                if isinstance(arg, JsArray):
                    if arg.tainted:
                        return UNKNOWN
                    out.extend(arg)
                else:
                    out.append(arg)
            return out if len(out) <= MAX_ARRAY else UNKNOWN
        if method == "push":
            if len(array) + n > MAX_ARRAY:
                return UNKNOWN
            array.extend(args)
            return len(array)
        if method == "pop" and n == 0:
            return array.pop() if array else UNDEFINED
        if method == "shift" and n == 0:
            return array.pop(0) if array else UNDEFINED
        if method == "indexOf" and n == 1 and (isinstance(args[0], (str, int)) and not isinstance(args[0], bool)):
            for i, item in enumerate(array):
                if strict_equal(item, args[0]) is True:
                    return i
            return -1 if all(item is not UNKNOWN for item in array) else UNKNOWN
        if method == "map" and n >= 1 and isinstance(args[0], JsFunction) and len(array) <= 100_000:
            out = JsArray()
            for i, item in enumerate(list(array)):
                self.budget.iterate()
                out.append(self.call_function(args[0], [item, i, array]))
            return out
        self.taint(array)                           # a method this reader does not model may have changed it (sort, splice)
        for arg in args:
            self.taint(arg)
        return UNKNOWN


def from_char_codes(args: list):
    chars = []
    for arg in args:
        number = to_num(arg)
        if number is UNKNOWN:
            return UNKNOWN
        code = int(number) & 0xFFFF if not isinstance(number, float) or math.isfinite(number) else 0
        if 0xD800 <= code <= 0xDFFF:
            return UNKNOWN
        chars.append(chr(code))
    result = "".join(chars)
    return result if len(result) <= MAX_STRING else UNKNOWN


def _literal(node) -> bool:
    """A plain string literal, or literals joined by `+`: what the single-assignment propagation already reads."""
    if node[0] == "str":
        return True
    return node[0] == "bin" and node[1] == "+" and _literal(node[2]) and _literal(node[3])


# ---- the entry points ---------------------------------------------------------------------------------

def interpret(text: str, seconds: float = LAYER_SECONDS) -> Result | None:
    """Run `text` as a JScript program and report what it holds, or None when it cannot be read."""
    try:
        program = PlagJsParse.parse(text)
    except (Unsupported, RecursionError):
        return None
    interp = Interp(program, Budget(seconds=seconds))
    with PlagEval.work_scope(40_000_000, 400_000_000):
        return interp.run()


_WORTH_RE = re.compile(r"\b(?:for|while|do|function)\b|\.(?:map|join|reverse|apply|call|slice|concat|replace|split)\s*\(")


def resolved_variables(text: str) -> dict:
    """What the layer's top-level variables hold at its end, for the ones something other than a plain literal set: the
    values the resolved-variables table lists and the indicator scan reads. Spends the layer's share of the budget."""
    if not _WORTH_RE.search(text):
        return {}
    clock = PlagEval.interp_clock() or [0.0]
    spent = clock[0]
    if spent >= LAYER_SECONDS:
        return {}
    started = time.monotonic()
    try:
        result = interpret(text, LAYER_SECONDS - spent)
    finally:
        clock[0] += time.monotonic() - started
    return {} if result is None else dict(result.variables)


class JsInterpret(Pass):
    id = "js.interpret"
    kind = Kind.SEMANTIC
    languages = frozenset({"javascript"})
    confidence = 0.9
    label = "wrote the value a loop, function or array method builds where the script reads it"

    def apply(self, text, ctx):
        if not _WORTH_RE.search(text):
            return PassResult()
        seen = ctx.state.setdefault("js_interpret_seen", set())
        key = hash(text)
        if key in seen:
            return PassResult()
        clock = PlagEval.interp_clock() or [0.0]
        spent = clock[0]
        if spent >= LAYER_SECONDS:
            return PassResult()
        started = time.monotonic()
        try:
            result = interpret(text, LAYER_SECONDS - spent)
        finally:
            clock[0] += time.monotonic() - started
        if result is None or not result.reads:
            seen.add(key)
            return PassResult()
        from . import PlagJsLayer

        edits = []
        for position, name, value in result.reads:
            if text[position:position + len(name)] == name:
                edits.append((position, position + len(name), PlagJsLayer.quote(value, "'")))
        if not edits:
            seen.add(key)
            return PassResult()
        pieces, last = [], 0
        for start, end, literal in sorted(set(edits)):
            if start < last:
                continue
            pieces.append(text[last:start])
            pieces.append(literal)
            last = end
        pieces.append(text[last:])
        return PassResult("".join(pieces), confidence=self.confidence,
                          records=[Record(self.label, f"{len(edits)} reference(s)")])


def passes() -> list:
    return [JsInterpret()]
