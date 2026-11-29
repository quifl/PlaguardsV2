"""A bounded interpreter for the VBScript that decoders are written in, and the pass that uses it (`vbs.interpret`).

A `For` loop over `Mid` and `Asc`, a decoder `Function` that builds its result in a variable, `Split` and `Join`, `Chr`
of a computed number: they leave a variable that no text fold resolves. This module parses the whole layer
(PlagVbsParse) and runs its module-level statements in order, with the semantics of the real interpreter for what it
models (values and functions: PlagVbsLib):

- variables are Variants, names are not case-sensitive, an array is copied when it is assigned or passed by value, and
  a parameter is passed by reference (the procedure's name for it is the caller's variable) unless it is declared
  ByVal or the argument is written in parentheses;
- a name that is not declared is created when it is first used: at module level as a global (Empty), in a procedure
  as a global when one of that name exists at that moment and as a local of that call when none does (measured on
  cscript). A layer that was opened from another one (an `Execute`d string) may see that other layer's variables, so
  in it a name never assigned here is unknown and not Empty;
- `And` and `Or` evaluate both sides, a `For` loop reads its variable again each round, and calling a function
  before its text is fine.

What it does not model is never guessed:

- a call of an object's method or of a host function gives `unknown`, and an argument handed to it by reference may
  be changed there, so a plain variable passed to it is not believed afterwards (`Echo`, `Run`, `Exec` and a few
  more are known to take their arguments by value);
- a condition, a collection or a loop count it cannot decide, a statement that raises an error in the real
  interpreter or spends the budget: the names the statement may write (and what any procedure may write) become
  unknown;
- `Execute`, `ExecuteGlobal` and `Eval` may write anything: every variable becomes unknown.

Nothing is executed: the values come from the pure library, under a budget (steps, rounds, call depth, time). The
pass writes a value where the script reads a variable at the top level, outside loops and procedures, when the
variable was set by something other than a plain string literal.
"""
from __future__ import annotations

import re
import time

from . import PlagEval, PlagVbsParse
from . import PlagVbsLib as L
from .PlagArtifact import Edge, Lang
from .PlagInterpCore import LAYER_SECONDS, Budget, Stop, Unsupported
from .PlagPassApi import Kind, Pass, PassResult, Record

UNKNOWN = PlagEval.UNKNOWN
MAX_VALUE_CHARS = 100_000
OPAQUE = frozenset({"execute", "executeglobal", "eval"})
_LEAVES = frozenset({"num", "str", "lit", "name", "withobj", "exit", "option", "noop", "onerror"})


class Cell:
    """A variable: what it holds, and whether something other than a plain literal set it."""
    __slots__ = ("computed", "value")

    def __init__(self, value=L.EMPTY, computed=False):
        self.value = value
        self.computed = computed


class ElemCell:
    """An array element passed by reference."""
    __slots__ = ("array", "computed", "index")

    def __init__(self, array, index):
        self.array, self.index, self.computed = array, index, True

    @property
    def value(self):
        return self.array[self.index]

    @value.setter
    def value(self, new):
        self.array[self.index] = new


class Frame:
    __slots__ = ("proc", "vars")

    def __init__(self, proc):
        self.vars: dict = {}
        self.proc = proc


class _Exit(Exception):
    def __init__(self, kind):
        super().__init__(kind)
        self.kind = kind


class Result:
    """What running a program gave: the reads at the top level that have a string value, and what it believes."""

    def __init__(self):
        self.reads: list = []                       # (position, name, value)
        self.variables: dict = {}                   # name -> value, at the end, strings only
        self.gave_up = False


def children(node) -> list:
    """The nodes directly inside a node (the declarations and parameters are not nodes)."""
    kind = node[0]
    if kind in _LEAVES:
        return []
    if kind == "dim":
        return [d for _n, dims in node[1] if dims for d in dims]
    if kind == "redim":
        return [d for _n, dims in node[2] if dims for d in dims]
    if kind == "const":
        return [e for _n, e in node[1]]
    if kind == "proc":
        return list(node[3])
    if kind == "for":
        return [node[2], node[3], *([node[4]] if node[4] is not None else []), *node[5]]
    if kind == "foreach":
        return [node[2], *node[3]]
    if kind == "if":
        return [node[1], *node[2], *node[3]]
    if kind == "do":
        return [*([node[2]] if node[2] is not None else []), *node[4]]
    if kind == "select":
        out = [node[1]]
        for tests, body in node[2]:
            out += [*(tests or []), *body]
        return out
    if kind == "with":
        return [node[1], *node[2]]
    if kind in ("assign", "set"):
        return [*_target_reads(node[1]), node[2]]
    if kind == "call":
        return [node[1], *node[2]]
    if kind == "member":
        return [node[1]]
    if kind == "unary":
        return [node[2]]
    if kind == "bin":
        return [node[2], node[3]]
    if kind == "paren":
        return [node[1]]
    return []


def _target_reads(target) -> list:
    """What an assignment target reads: the index expressions, and the object a property is set on."""
    if target[0] == "call":
        return [*target[2]] if target[1][0] == "name" else [target[1], *target[2]]
    if target[0] == "member":
        return [target[1]]
    return []


def _walk(nodes):
    stack = list(nodes)
    while stack:
        node = stack.pop()
        yield node
        stack.extend(children(node))


def _root(target):
    while target[0] in ("call", "member"):
        target = target[1]
    return target[1] if target[0] == "name" else None


def _literal(node) -> bool:
    """A plain string literal, or literals joined by `&` or `+`: what the single-assignment propagation reads."""
    if node[0] == "str":
        return True
    return node[0] == "bin" and node[1] in ("&", "+") and _literal(node[2]) and _literal(node[3])


class Interp:
    def __init__(self, program: list, budget: Budget, root: bool = True):
        self.program = program
        self.budget = budget
        self.fresh = root                           # a name never assigned here is Empty (not another layer's)
        self.globals: dict = {}
        self.procs: dict = {}
        self.consts: set = set()
        self.frame: Frame | None = None
        self.result = Result()
        self.once = True
        self.depth = 0
        self.explicit = False
        self.opaque_in_procs = False
        self.resume_next = False                    # `On Error Resume Next` is in effect
        self.terminated = False                     # an error ended the script: nothing after it runs
        self._proc_writes: set | None = None
        self._locals: dict = {}

    # -- running
    def run(self) -> Result:
        try:
            self.collect()
        except L.VbsError:
            self.result.gave_up = True                  # a compile error: the script never runs
            return self.result
        except Unsupported:
            self.result.gave_up = True
            return self.result
        hoisted = set()
        for statement in self.program:
            if statement[0] == "const" and not self.terminated:
                hoisted.add(id(statement))
                self.top(statement)
        for statement in self.program:
            if id(statement) not in hoisted and not self.terminated:
                self.top(statement)
        for name, cell in self.globals.items():
            if isinstance(cell.value, str) and cell.computed and len(cell.value) <= MAX_VALUE_CHARS:
                self.result.variables[name] = cell.value
        return self.result

    def collect(self) -> None:
        for statement in self.program:
            if statement[0] == "proc":
                name = statement[1]
                if name in self.procs:
                    raise L.VbsError("Name redefined")
                self.procs[name] = statement
        top_level = [s for s in self.program if s[0] != "proc"]
        declared: set = set(self.procs)
        for node in _walk(top_level):
            if node[0] == "dim" or node[0] == "const":
                for name in ([n for n, _d in node[1]] if node[0] == "dim" else [n for n, _e in node[1]]):
                    if name in declared:
                        raise L.VbsError("Name redefined")
                    declared.add(name)
                    if node[0] == "dim":
                        self.globals.setdefault(name, Cell())
            elif node[0] == "option" and "explicit" in node[1]:
                self.explicit = True
        for proc in self.procs.values():
            names = [pname for pname, _byval in proc[2]]
            for node in _walk(proc[3]):
                if node[0] == "dim":
                    names += [n for n, _d in node[1]]
            if len(set(names)) != len(names):
                raise L.VbsError("Name redefined")
        for proc in self.procs.values():
            if any(self.is_opaque(n) for n in _walk(proc[3])):
                self.opaque_in_procs = True

    def top(self, statement) -> None:
        try:
            self.exec(statement)
        except (Unsupported, Stop, RecursionError, _Exit) as problem:
            self.result.gave_up = True
            self.frame = None
            self.forget(statement)
            if isinstance(problem, L.VbsError) and not self.resume_next:
                # The real interpreter stops here, unless a procedure that ran had a handler of its own: either way
                # nothing after this is followed, and nothing is believed about what came before.
                self.terminated = True
                self.opaque()

    # -- what a statement may write
    def is_opaque(self, node) -> bool:
        if node[0] == "call" and node[1][0] == "name" and node[1][1] in OPAQUE:
            return True
        return node[0] == "name" and node[1] in OPAQUE

    def variable_name(self, name: str) -> bool:
        return not (name in self.procs or name in L.BUILTINS or name in L.PURE_UNKNOWN or name in L.CONSTANTS
                    or name in L.HOST_NAMES or name in OPAQUE)

    def arg_roots(self, args) -> set:
        found = set()
        for arg in args:
            if arg[0] == "name":
                found.add(arg[1])
            elif arg[0] == "call" and arg[1][0] == "name":
                found.add(arg[1][1])                # an array element passed by reference
        return {name for name in found if self.variable_name(name)}

    def call_writes(self, node) -> set:
        callee, args = node[1], node[2]
        if callee[0] == "name":
            if callee[1] in L.BUILTINS or callee[1] in L.PURE_UNKNOWN or callee[1] in OPAQUE:
                return set()
            return self.arg_roots(args)
        if callee[0] == "member" and callee[2] in L.SAFE_METHODS:
            return set()
        return self.arg_roots(args)

    def written(self, nodes, with_procs: bool = True) -> set:
        names: set = set()
        uses_proc = False
        for node in _walk(nodes if isinstance(nodes, list) else [nodes]):
            kind = node[0]
            if kind in ("assign", "set"):
                base = _root(node[1])
                if base and self.variable_name(base):
                    names.add(base)
            elif kind == "dim":
                names.update(name for name, _dims in node[1])
            elif kind == "redim":
                names.update(name for name, _dims in node[2])
            elif kind == "const":
                names.update(name for name, _e in node[1])
            elif kind in ("for", "foreach"):
                names.add(node[1])
            elif kind == "call":
                names |= self.call_writes(node)
                if node[1][0] == "name" and node[1][1] in self.procs:
                    uses_proc = True
            elif kind == "name" and node[1] in self.procs:
                uses_proc = True
        if with_procs and uses_proc:
            names |= self.proc_writes()
        return names

    def proc_writes(self) -> set:
        """Names that some procedure assigns without declaring them: what any call may change."""
        if self._proc_writes is None:
            found: set = set()
            for proc in self.procs.values():
                own = {param for param, _byval in proc[2]} | self.locals_of(proc) | {proc[1]}
                found |= self.written(proc[3], with_procs=False) - own
            self._proc_writes = found
        return self._proc_writes

    def locals_of(self, proc) -> set:
        found = self._locals.get(proc[1])
        if found is None:
            found = {name for node in _walk(proc[3]) if node[0] == "dim" for name, _dims in node[1]}
            self._locals[proc[1]] = found
        return found

    def has_jump(self, nodes) -> bool:
        return any(node[0] == "exit" for node in _walk(nodes if isinstance(nodes, list) else [nodes]))

    def uses_proc(self, node) -> bool:
        return any((n[0] == "call" and n[1][0] == "name" and n[1][1] in self.procs)
                   or (n[0] == "name" and n[1] in self.procs) for n in _walk([node]))

    def forget(self, node) -> None:
        """The statement was not followed: what it may have written, and what any call may have, is unknown."""
        walked = list(_walk([node]))
        if any(self.is_opaque(n) for n in walked) or (self.opaque_in_procs and self.uses_proc(node)):
            self.opaque()
            return
        for name in self.written(node):
            self.forget_name(name)

    def forget_name(self, name: str) -> None:
        if name in self.consts or not self.variable_name(name):
            return
        cell = self.peek(name)
        if cell is None:                            # a name the statement may have created: it is unknown, not Empty
            cell = Cell(UNKNOWN, True)
            (self.globals if self.frame is None else self.frame.vars)[name] = cell
            return
        self.taint(cell.value)
        cell.value, cell.computed = UNKNOWN, True

    def opaque(self) -> None:
        scopes = [self.globals] + ([self.frame.vars] if self.frame is not None else [])
        for scope in scopes:
            for name, cell in scope.items():
                if name not in self.consts:
                    self.taint(cell.value)
                    cell.value, cell.computed = UNKNOWN, True
        self.fresh = False

    @staticmethod
    def taint(value) -> None:
        if isinstance(value, L.VbsArray):
            value.tainted = True

    # -- variables
    def peek(self, name: str):
        if self.frame is not None:
            cell = self.frame.vars.get(name)
            if cell is not None:
                return cell
        return self.globals.get(name)

    def implicit(self, name: str) -> Cell:
        """The variable a name that was never declared stands for: created here, as measured on cscript."""
        if self.explicit:
            raise L.VbsError("Option Explicit")
        cell = Cell(L.EMPTY if self.fresh else UNKNOWN)
        if self.frame is None:
            self.globals[name] = cell
        else:
            self.frame.vars[name] = cell
        return cell

    def lookup(self, name: str):
        cell = self.peek(name)
        if cell is not None:
            return cell
        if name in self.procs or name in L.CONSTANTS or name in L.BUILTINS or name in OPAQUE:
            raise Unsupported("an assignment to a name that is not a variable")
        return self.implicit(name)

    def read_name(self, node):
        name = node[1]
        cell = self.peek(name)
        if cell is not None:
            value = cell.value
            if (self.once and self.depth == 0 and isinstance(value, str) and cell.computed
                    and len(value) <= MAX_VALUE_CHARS):
                self.result.reads.append((node[2], name, value))
            return value
        if name in self.procs:
            return self.call_proc(self.procs[name], [])
        if name in L.CONSTANTS:
            return L.CONSTANTS[name]
        if name in L.BUILTINS:
            return L.BUILTINS[name]([])
        if name in L.PURE_UNKNOWN or name in L.HOST_NAMES:
            return UNKNOWN
        if name in OPAQUE:
            raise Unsupported("code run from a string")
        return self.implicit(name).value

    # -- statements
    def exec(self, node) -> None:
        self.budget.step()
        kind = node[0]
        if kind == "assign":
            value = self.eval(node[2])
            self.assign(node[1], value, not _literal(node[2]))
        elif kind == "call":
            self.eval_call(node)
        elif kind == "if":
            verdict = L.truth(self.eval(node[1]))
            if verdict is UNKNOWN:
                if self.has_jump(node):
                    raise Unsupported("a jump the condition may take")
                self.forget(node)
            else:
                self.block(node[2] if verdict else node[3])
        elif kind == "for":
            self.loop_for(node)
        elif kind == "foreach":
            self.loop_foreach(node)
        elif kind == "do":
            self.loop_do(node)
        elif kind == "dim":
            self.declare(node[1], preserve=False, redim=False)
        elif kind == "redim":
            self.declare(node[2], preserve=node[1], redim=True)
        elif kind == "const":
            for name, expr in node[1]:
                cell = Cell(self.eval(expr), not _literal(expr))
                (self.frame.vars if self.frame is not None else self.globals)[name] = cell
                if self.frame is None:
                    self.consts.add(name)
        elif kind == "set":
            value = self.eval(node[2])
            if value is not UNKNOWN and value is not L.NULL:
                raise L.VbsError("Set of something that is not an object")
            self.assign(node[1], UNKNOWN, True, as_object=True)
        elif kind == "select":
            self.do_select(node)
        elif kind == "with":
            self.eval(node[1])
            self.block(node[2])
        elif kind == "exit":
            raise _Exit(node[1])
        elif kind == "onerror":
            self.resume_next = node[1] == "next"
        elif kind in ("proc", "option", "noop"):
            return
        else:
            raise Unsupported(f"a {kind} statement")

    def block(self, statements: list) -> None:
        for statement in statements:
            self.exec(statement)

    def declare(self, decls: list, preserve: bool, redim: bool) -> None:
        for name, dims in decls:
            cell = self.peek(name) if not redim else self.lookup(name)
            if cell is None:
                cell = self.implicit(name)
            if dims is None:
                continue
            if len(dims) > 1:
                raise Unsupported("an array of several dimensions")
            size = 0
            if dims:
                top = L.to_long(self.eval(dims[0]))
                if top is UNKNOWN or top > L.MAX_ARRAY:
                    cell.value, cell.computed = UNKNOWN, True
                    continue
                if top < 0:
                    raise L.VbsError("a negative bound")
                size = top + 1
            fresh = L.VbsArray([L.EMPTY] * size)
            if preserve and isinstance(cell.value, L.VbsArray):
                for index, item in enumerate(cell.value[:size]):
                    fresh[index] = item
                fresh.tainted = cell.value.tainted
            elif preserve and cell.value is UNKNOWN:
                fresh.tainted = True
            cell.value, cell.computed = fresh, True

    def assign(self, target, value, computed: bool, as_object: bool = False) -> None:
        kind = target[0]
        if kind == "name":
            cell = self.lookup(target[1])
            if target[1] in self.consts and self.peek(target[1]) is cell:
                raise L.VbsError("an assignment to a constant")
            cell.value, cell.computed = (value if as_object else L.copy_value(value)), computed
        elif kind == "call" and target[1][0] == "name":
            cell = self.peek(target[1][1])
            indexes = [self.eval(a) for a in target[2]]
            if cell is None:
                raise L.VbsError("an element of something that is not an array")
            array = cell.value
            if array is UNKNOWN:
                return
            if not isinstance(array, L.VbsArray) or len(indexes) != 1:
                raise L.VbsError("an element of something that is not a one-dimensional array")
            index = L.to_long(indexes[0])
            if index is UNKNOWN:
                self.taint(array)
                return
            if not 0 <= index < len(array):
                raise L.VbsError("a subscript out of range")
            array[index] = L.copy_value(value)
        elif kind == "member":
            self.eval(target[1])
        else:
            raise Unsupported("an assignment target it cannot read")

    def loop_for(self, node) -> None:
        _kind, name, start, stop, step, body = node
        first, last = self.eval(start), self.eval(stop)
        by = 1 if step is None else self.eval(step)
        for value in (first, last, by):
            if not isinstance(value, int) or isinstance(value, bool):
                raise Unsupported("a loop whose bounds are not whole numbers it knows")
        if by == 0:
            raise Unsupported("a loop with no step")
        cell = self.lookup(name)
        saved, self.once = self.once, False
        try:
            cell.value, cell.computed = first, True
            while True:
                self.budget.iterate()
                current = cell.value
                if not isinstance(current, int) or isinstance(current, bool):
                    raise Unsupported("a loop variable that is no longer a whole number")
                if (by > 0 and current > last) or (by < 0 and current < last):
                    return
                try:
                    self.block(body)
                except _Exit as stop_loop:
                    if stop_loop.kind == "for":
                        return
                    raise
                current = cell.value
                if not isinstance(current, int) or isinstance(current, bool):
                    raise Unsupported("a loop variable that is no longer a whole number")
                cell.value = L.arith("+", current, by)
        finally:
            self.once = saved

    def loop_foreach(self, node) -> None:
        _kind, name, collection, body = node
        items = self.eval(collection)
        if not isinstance(items, L.VbsArray) or items.tainted:
            raise Unsupported("a collection it does not know")
        cell = self.lookup(name)
        saved, self.once = self.once, False
        try:
            for item in list(items):
                self.budget.iterate()
                cell.value, cell.computed = L.copy_value(item), True
                try:
                    self.block(body)
                except _Exit as stop_loop:
                    if stop_loop.kind == "for":
                        return
                    raise
            cell.value, cell.computed = L.EMPTY, True   # a loop that ran to its end leaves its variable Empty
        finally:
            self.once = saved

    def loop_do(self, node) -> None:
        _kind, kind, cond, post, body = node
        saved, self.once = self.once, False
        try:
            while True:
                self.budget.iterate()
                if kind and not post and self.stops(kind, cond):
                    return
                try:
                    self.block(body)
                except _Exit as stop_loop:
                    if stop_loop.kind == "do":
                        return
                    raise
                if kind and post and self.stops(kind, cond):
                    return
        finally:
            self.once = saved

    def stops(self, kind: str, cond) -> bool:
        verdict = L.truth(self.eval(cond))
        if verdict is UNKNOWN:
            raise Unsupported("a loop condition it cannot read")
        return (not verdict) if kind == "while" else bool(verdict)

    def do_select(self, node) -> None:
        subject = self.eval(node[1])
        for tests, body in node[2]:
            matched = tests is None
            for test in tests or []:
                verdict = L.compare("=", subject, self.eval(test))
                if verdict is UNKNOWN:
                    if self.has_jump(node):
                        raise Unsupported("a jump a Select Case may take")
                    self.forget(node)
                    return
                if verdict:
                    matched = True
                    break
            if matched:
                self.block(body)
                return

    # -- expressions
    def eval(self, node):
        self.budget.step()
        kind = node[0]
        if kind == "num" or kind == "str":
            return node[1]
        if kind == "name":
            return self.read_name(node)
        if kind == "lit":
            return {"true": True, "false": False, "empty": L.EMPTY, "null": L.NULL}.get(node[1], UNKNOWN)
        if kind == "paren":
            return self.eval(node[1])
        if kind == "call":
            return self.eval_call(node)
        if kind == "bin":
            return self.eval_bin(node)
        if kind == "unary":
            value = self.eval(node[2])
            if node[1] == "-":
                return L.negate(value)
            if node[1] == "not":
                return L.invert(value)
            return value if value is UNKNOWN else L.num(value)
        if kind == "member":
            self.eval(node[1])
            return UNKNOWN
        if kind == "withobj":
            return UNKNOWN
        raise Unsupported(f"a {kind} expression")

    def eval_bin(self, node):
        op = node[1]
        left, right = self.eval(node[2]), self.eval(node[3])        # both sides, always: VBScript does not short-circuit
        if op == "&":
            return L.concat(left, right)
        if op == "+":
            if isinstance(left, str) and isinstance(right, str):
                return L.concat(left, right)
            if (left is L.EMPTY and isinstance(right, str)) or (right is L.EMPTY and isinstance(left, str)):
                return UNKNOWN
            return L.arith("+", left, right)
        if op in ("-", "*", "/", "^", "\\", "mod"):
            return L.arith(op, left, right)
        if op in ("=", "<>", "<", ">", "<=", ">="):
            return L.compare(op, left, right)
        if op in ("and", "or", "xor", "eqv", "imp"):
            return L.logic(op, left, right)
        return UNKNOWN                                              # `Is`

    def eval_args(self, args) -> list:
        return [self.eval(arg) for arg in args]

    def eval_call(self, node):
        _kind, target, args = node
        if target[0] == "member":
            self.eval(target[1])
            self.eval_args(args)
            if target[2] not in L.SAFE_METHODS:
                self.assume_written(args)
            return UNKNOWN
        if target[0] != "name":
            raise Unsupported("a call it cannot read")
        name = target[1]
        cell = self.peek(name)
        if cell is not None and (isinstance(cell.value, L.VbsArray) or name not in self.procs):
            value = cell.value
            if isinstance(value, L.VbsArray):
                return self.element(value, args)
            if value is UNKNOWN:
                self.eval_args(args)
                return UNKNOWN
            raise L.VbsError("a value that is not an array indexed like one")
        if name in self.procs:
            return self.call_proc(self.procs[name], args)
        if name in L.BUILTINS:
            return L.BUILTINS[name](self.eval_args(args))
        if name in OPAQUE:
            self.eval_args(args)
            raise Unsupported("code run from a string")
        self.eval_args(args)
        if name not in L.PURE_UNKNOWN:
            self.assume_written(args)
        return UNKNOWN

    def assume_written(self, args) -> None:
        for name in self.arg_roots(args):
            cell = self.peek(name)
            if cell is not None:
                self.taint(cell.value)
                cell.value, cell.computed = UNKNOWN, True

    def element(self, array, args):
        indexes = self.eval_args(args)
        if len(indexes) != 1:
            raise Unsupported("an array of several dimensions")
        index = L.to_long(indexes[0])
        if index is UNKNOWN or array.tainted:
            return UNKNOWN
        if not 0 <= index < len(array):
            raise L.VbsError("a subscript out of range")
        return array[index]

    def ref_cell(self, node):
        """The variable an argument stands for when the parameter is by reference, else a cell of its value."""
        if node[0] == "name" and self.peek(node[1]) is not None:
            return self.peek(node[1])
        if node[0] == "name" and self.variable_name(node[1]):
            return self.lookup(node[1])
        if node[0] == "call" and node[1][0] == "name" and len(node[2]) == 1:
            cell = self.peek(node[1][1])
            if cell is not None and isinstance(cell.value, L.VbsArray) and not cell.value.tainted:
                index = L.to_long(self.eval(node[2][0]))
                if index is not UNKNOWN and 0 <= index < len(cell.value):
                    return ElemCell(cell.value, index)
        return Cell(self.eval(node), True)

    def call_proc(self, proc, args):
        _kind, name, params, body, is_function = proc[:5]
        if len(args) != len(params):
            raise L.VbsError("a call with the wrong number of arguments")
        frame = Frame(proc)
        for (pname, by_value), arg in zip(params, args):
            if arg[0] == "paren":
                frame.vars[pname] = Cell(L.copy_value(self.eval(arg[1])), True)
            elif by_value:
                frame.vars[pname] = Cell(L.copy_value(self.eval(arg)), True)
            else:
                frame.vars[pname] = self.ref_cell(arg)
        for local in self.locals_of(proc):
            frame.vars.setdefault(local, Cell())
        if is_function:
            frame.vars[name] = Cell()
        self.budget.enter()
        saved_frame, saved_depth, saved_resume = self.frame, self.depth, self.resume_next
        self.frame, self.depth, self.resume_next = frame, self.depth + 1, False
        try:
            try:
                self.block(body)
            except _Exit as leave:
                if leave.kind not in ("function", "sub"):
                    raise Unsupported("an Exit that leaves no loop") from None
        finally:
            self.frame, self.depth, self.resume_next = saved_frame, saved_depth, saved_resume
            self.budget.leave()
        return L.copy_value(frame.vars[name].value) if is_function else L.EMPTY


# ---- the entry points ---------------------------------------------------------------------------------

def interpret(text: str, seconds: float = LAYER_SECONDS, root: bool = True) -> Result | None:
    """Run `text` as a VBScript program and report what it holds, or None when it cannot be read."""
    try:
        program = PlagVbsParse.parse(text)
    except (Unsupported, RecursionError):
        return None
    return Interp(program, Budget(seconds=seconds), root).run()


def quote(value: str) -> str:
    """A VBScript expression for the string: a literal, with the control characters spelled as `Chr(n)`."""
    pieces: list = []
    run: list = []

    def flush():
        if run:
            pieces.append('"' + "".join(run).replace('"', '""') + '"')
            run.clear()
    for char in value:
        if char < " " or char == "\x7f":
            flush()
            pieces.append(f"Chr({ord(char)})")
        else:
            run.append(char)
    flush()
    if not pieces:
        return '""'
    return pieces[0] if len(pieces) == 1 else "(" + " & ".join(pieces) + ")"


_WORTH_RE = re.compile(r"\b(?:for|while|do|function|sub|select|ubound|split|join|array|replace|strreverse)\b", re.IGNORECASE)


def resolved_variables(text: str, root: bool = True) -> dict:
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
        result = interpret(text, LAYER_SECONDS - spent, root)
    finally:
        clock[0] += time.monotonic() - started
    return {} if result is None else dict(result.variables)


class VbsInterpret(Pass):
    id = "vbs.interpret"
    kind = Kind.SEMANTIC
    languages = frozenset({Lang.VBSCRIPT})
    confidence = 0.9
    label = "wrote the value a loop, function or string function builds where the script reads it"

    def apply(self, text, ctx):
        if not _WORTH_RE.search(text):
            return PassResult()
        seen = ctx.state.setdefault("vbs_interpret_seen", set())
        key = hash(text)
        if key in seen:
            return PassResult()
        clock = PlagEval.interp_clock() or [0.0]
        spent = clock[0]
        if spent >= LAYER_SECONDS:
            return PassResult()
        artifact = ctx.artifact
        root = getattr(artifact, "parent_id", None) is None or getattr(artifact, "origin_edge", None) == Edge.EXTRACT
        started = time.monotonic()
        try:
            result = interpret(text, LAYER_SECONDS - spent, root)
        finally:
            clock[0] += time.monotonic() - started
        if result is None or not result.reads:
            seen.add(key)
            return PassResult()
        edits = []
        for position, name, value in result.reads:
            if text[position:position + len(name)].lower() == name:
                edits.append((position, position + len(name), quote(value)))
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
    return [VbsInterpret()]
