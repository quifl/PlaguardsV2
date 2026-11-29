"""A parser for the VBScript the bounded interpreter reads (PlagInterpVbs).

Tokens, then a tree of tuples. The interpreter runs the part that decoders are written in: Dim and Const,
assignments, If (one line and block), For and For Each, Do and While loops, Function and Sub, Exit, calls with and
without parentheses; the arithmetic, string, comparison and logical operators; string and number literals. The
parser reads more than it runs: `Select Case`, `With`, `Set`, `On Error` and calls on objects are read and become
nodes the interpreter does not follow (it forgets what they may write) instead of an error that would discard the
program. What cannot be read at all (classes, labels and GoTo, date literals) raises `Unsupported`.

Expressions:  ("num", v) ("str", s) ("lit", name) ("name", id, position) ("call", target, [args]) ("member", obj, name)
              ("unary", op, e) ("bin", op, a, b) ("withobj",)
Statements:   ("dim", [(name, dims)]) ("const", [(name, e)]) ("assign", target, e) ("set", target, e) ("call", e, [args])
              ("if", cond, [s], [s]) ("for", name, start, stop, step, [s]) ("foreach", name, coll, [s])
              ("do", kind, cond, post, [s]) ("select", e, [(tests, [s])]) ("proc", name, [(name, byval)], [s], is_function)
              ("exit", what) ("with", e, [s]) ("noop",)
"""
from __future__ import annotations

import re

from .PlagInterpCore import Unsupported  # raised for what the reader cannot read

MAX_TOKENS = 400_000
MAX_DEPTH = 200

_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_NUM_RE = re.compile(r"&[hH][0-9a-fA-F]+&?|&[oO][0-7]+&?|(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?")
_SPACE_RE = re.compile(r"[ \t\f\v ﻿]+")
_CONTINUATION_RE = re.compile(r"[ \t]_[ \t]*(?:\r\n|\r|\n)")
_KEYWORD_OPERATORS = {"and", "or", "xor", "not", "eqv", "imp", "mod", "is"}
_LITERALS = {"true", "false", "empty", "null", "nothing"}
_UNSUPPORTED = {"class", "goto", "property", "new"}
# Words that only close or continue a block: met where no block is open, the text is not a program this reads.
_STRUCTURAL = {"next", "loop", "wend", "end", "else", "elseif", "case", "then", "to", "step", "in", "each", "until"}


class Token:
    __slots__ = ("kind", "pos", "value")

    def __init__(self, kind, value, pos):
        self.kind, self.value, self.pos = kind, value, pos

    def __repr__(self):
        return f"<{self.kind} {self.value!r}>"


def tokenize(text: str) -> list[Token]:
    tokens: list[Token] = []
    i, n = 0, len(text)
    while i < n:
        m = _CONTINUATION_RE.match(text, i)
        if m:
            i = m.end()
            continue
        m = _SPACE_RE.match(text, i)
        if m:
            i = m.end()
            continue
        c = text[i]
        if c == "'" or (c in "rR" and re.match(r"rem(?![A-Za-z0-9_])", text[i:i + 4], re.IGNORECASE)
                        and (not tokens or tokens[-1].kind == "nl")):
            end = text.find("\n", i)
            i = n if end < 0 else end
            continue
        if len(tokens) > MAX_TOKENS:
            raise Unsupported("too many tokens")
        start = i
        if c in "\r\n:":
            if c == "\r" and text[i + 1:i + 2] == "\n":
                i += 1
            i += 1
            if not tokens or tokens[-1].kind != "nl":
                tokens.append(Token("nl", "\n" if c != ":" else ":", start))
            continue
        if c == '"':
            out, i = [], i + 1
            while True:
                if i >= n or text[i] in "\r\n":
                    raise Unsupported("a string that does not end")
                if text[i] == '"':
                    if text[i + 1:i + 2] == '"':
                        out.append('"')
                        i += 2
                        continue
                    i += 1
                    break
                if ord(text[i]) > 0xFFFF:
                    raise Unsupported("a character outside the basic plane")
                out.append(text[i])
                i += 1
            tokens.append(Token("str", "".join(out), start))
        elif c == "#":
            raise Unsupported("a date literal")
        elif c.isdigit() or (c == "." and text[i + 1:i + 2].isdigit()) or (c == "&" and re.match(r"&[hHoO][0-9a-fA-F]", text[i:i + 3])):
            m = _NUM_RE.match(text, i)
            raw = m.group(0).rstrip("&") if m.group(0)[:1] == "&" else m.group(0)
            if raw[:2].lower() in ("&h", "&o"):
                value = int(raw[2:], 16 if raw[1] in "hH" else 8)
                if value > 0xFFFFFFFF:
                    raise Unsupported("a hexadecimal number past 32 bits")
                if value > 0x7FFF and not m.group(0).endswith("&") and value <= 0xFFFF:
                    value -= 0x10000                    # &HFFFF is -1 as an Integer
                elif value > 0x7FFFFFFF:
                    value -= 1 << 32
            elif re.search(r"[.eE]", raw):
                value = float(raw)                      # a Double, kept apart from a whole number
            else:
                value = int(raw)
                if len(raw) > 15:
                    raise Unsupported("a whole number of more than 15 digits")
                if not -(1 << 31) <= value < (1 << 31):
                    value = float(value)                # past a Long a number is a Double
            if _NAME_RE.match(text, m.end()):
                raise Unsupported("a number followed by a name")
            tokens.append(Token("num", value, start))
            i = m.end()
        elif c == "[":
            end = text.find("]", i)
            if end < 0 or "\n" in text[i:end]:
                raise Unsupported("a bracketed name that does not end")
            tokens.append(Token("name", text[i + 1:end], start))
            i = end + 1
        elif _NAME_RE.match(text, i):
            m = _NAME_RE.match(text, i)
            tokens.append(Token("name", m.group(0), start))
            i = m.end()
        else:
            two = text[i:i + 2]
            if two in ("<>", "<=", ">="):
                tokens.append(Token("op", two, start))
                i += 2
            elif c in "+-*/\\^&=<>(),.":
                tokens.append(Token("op", c, start))
                i += 1
            else:
                raise Unsupported(f"the character {c!r}")
    tokens.append(Token("nl", "\n", n))
    tokens.append(Token("eof", None, n))
    return tokens


class Parser:
    def __init__(self, text: str):
        self.tokens = tokenize(text)
        self.i = 0
        self.depth = 0

    @property
    def tok(self) -> Token:
        return self.tokens[self.i]

    def peek(self, k: int = 1) -> Token:
        return self.tokens[min(self.i + k, len(self.tokens) - 1)]

    def word(self, value: str | None = None) -> bool:
        t = self.tok
        return t.kind == "name" and (value is None or t.value.lower() == value)

    def op(self, value: str) -> bool:
        return self.tok.kind == "op" and self.tok.value == value

    def take(self) -> Token:
        t = self.tok
        self.i += 1
        return t

    def expect_op(self, value: str) -> None:
        if not self.op(value):
            raise Unsupported(f"expected {value}")
        self.i += 1

    def expect_word(self, value: str) -> None:
        if not self.word(value):
            raise Unsupported(f"expected {value}")
        self.i += 1

    def skip_newlines(self) -> None:
        while self.tok.kind == "nl":
            self.i += 1

    def end_of_statement(self) -> None:
        if self.tok.kind == "nl":
            self.i += 1
        elif self.tok.kind != "eof" and not self.word("else") and not self.word("elseif"):
            raise Unsupported("a statement that does not end")

    # -- program and blocks
    def program(self) -> list:
        out = self.block(lambda: False)
        if self.tok.kind != "eof":
            raise Unsupported("something left over")
        return out

    def block(self, done) -> list:
        """Statements until `done()` says the block's closing words are next (or the program ends)."""
        out = []
        while True:
            self.skip_newlines()
            if self.tok.kind == "eof" or done():
                return out
            out.append(self.statement())

    def ends(self, *pairs):
        def check():
            for first, second in pairs:
                if self.word(first) and (second is None or (self.peek().kind == "name" and self.peek().value.lower() == second)):
                    return True
            return False
        return check

    def statement(self):
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise Unsupported("nested too deep")
        try:
            return self._statement()
        finally:
            self.depth -= 1

    def _statement(self):
        t = self.tok
        if t.kind != "name":
            if t.kind == "op" and t.value == ".":
                return self.expression_statement()
            raise Unsupported("a statement that starts with something else")
        word = t.value.lower()
        if word in _UNSUPPORTED:
            raise Unsupported(f"the word {word}")
        if word in _STRUCTURAL:
            raise Unsupported(f"the word {word} where no block is open")
        if word in ("private", "public", "default") and self.peek().kind == "name":
            self.i += 1                                 # the access word changes nothing a script is read for
            if self.tok.value.lower() not in ("dim", "const", "function", "sub", "class", "property"):
                decls = self.declarators()              # `Public a, b` declares like Dim
                self.end_of_statement()
                return ("dim", decls)
            return self._statement()
        handler = getattr(self, "s_" + word, None)
        if handler is not None and not (self.peek().kind == "op" and self.peek().value == "="):
            return handler()
        return self.expression_statement()

    # -- statements
    def declarators(self) -> list:
        decls = []
        while True:
            name = self.take()
            if name.kind != "name":
                raise Unsupported("a declaration it cannot read")
            dims = None
            if self.op("("):
                self.i += 1
                dims = []
                while not self.op(")"):
                    dims.append(self.expression())
                    if self.op(","):
                        self.i += 1
                self.i += 1
            decls.append((name.value.lower(), dims))
            if self.op(","):
                self.i += 1
                continue
            return decls

    def s_dim(self):
        self.i += 1
        decls = self.declarators()
        self.end_of_statement()
        return ("dim", decls)

    def s_redim(self):
        self.i += 1
        preserve = self.word("preserve")
        if preserve:
            self.i += 1
        decls = self.declarators()
        self.end_of_statement()
        return ("redim", preserve, decls)

    def s_const(self):
        self.i += 1
        items = []
        while True:
            name = self.take()
            self.expect_op("=")
            items.append((name.value.lower(), self.expression()))
            if self.op(","):
                self.i += 1
                continue
            break
        self.end_of_statement()
        return ("const", items)

    def s_option(self):
        self.i += 1
        words = []
        while self.tok.kind != "nl":
            words.append(str(self.tok.value).lower())
            self.i += 1
        self.end_of_statement()
        return ("option", words)

    def s_randomize(self):
        while self.tok.kind != "nl":
            self.i += 1
        self.end_of_statement()
        return ("noop",)

    def s_on(self):
        self.i += 1
        if not self.word("error"):
            raise Unsupported("on something else")
        self.i += 1
        if self.word("resume") and self.peek().kind == "name" and self.peek().value.lower() == "next":
            self.i += 2
            mode = "next"
        elif self.word("goto") and self.peek().kind == "num" and self.peek().value == 0:
            self.i += 2
            mode = "goto0"
        else:
            raise Unsupported("an error handler it cannot read")
        self.end_of_statement()
        return ("onerror", mode)

    def s_set(self):
        self.i += 1
        target = self.postfix()
        self.expect_op("=")
        value = self.expression()
        self.end_of_statement()
        return ("set", target, value)

    def s_call(self):
        self.i += 1
        node = self.postfix()
        self.end_of_statement()
        if node[0] == "call":
            return ("call", node[1], node[2])
        return ("call", node, [])

    def s_exit(self):
        self.i += 1
        what = self.take().value.lower()
        self.end_of_statement()
        return ("exit", what)

    def s_with(self):
        self.i += 1
        subject = self.expression()
        self.end_of_statement()
        body = self.block(self.ends(("end", "with")))
        self.expect_word("end")
        self.expect_word("with")
        self.end_of_statement()
        return ("with", subject, body)

    def s_if(self):
        self.i += 1
        cond = self.expression()
        self.expect_word("then")
        if self.tok.kind != "nl":
            then = self.line_statements()
            other = []
            if self.word("else"):
                self.i += 1
                other = self.line_statements()
            self.end_of_statement()
            return ("if", cond, then, other)
        then = self.block(self.ends(("elseif", None), ("else", None), ("end", "if")))
        if self.word("elseif"):
            node = self.s_elseif()
            return ("if", cond, then, [node])
        other = []
        if self.word("else"):
            self.i += 1
            other = self.block(self.ends(("end", "if")))
        self.expect_word("end")
        self.expect_word("if")
        self.end_of_statement()
        return ("if", cond, then, other)

    def s_elseif(self):
        self.i += 1
        cond = self.expression()
        self.expect_word("then")
        then = self.block(self.ends(("elseif", None), ("else", None), ("end", "if")))
        if self.word("elseif"):
            return ("if", cond, then, [self.s_elseif()])
        other = []
        if self.word("else"):
            self.i += 1
            other = self.block(self.ends(("end", "if")))
        self.expect_word("end")
        self.expect_word("if")
        self.end_of_statement()
        return ("if", cond, then, other)

    def line_statements(self) -> list:
        out = []
        while self.tok.kind not in ("nl", "eof") and not self.word("else"):
            out.append(self.statement_in_line())
            if self.tok.kind == "nl" and self.tok.value == ":":
                self.i += 1
        return out

    def statement_in_line(self):
        saved = self.tokens[self.i:]
        del saved
        t = self.tok
        node = None
        word = t.value.lower() if t.kind == "name" else ""
        if word in ("if", "for", "do", "while", "select", "with", "function", "sub"):
            raise Unsupported("a block statement on the line of an If")
        if word == "exit":
            self.i += 1
            what = self.take().value.lower()
            return ("exit", what)
        if word == "set":
            self.i += 1
            target = self.postfix()
            self.expect_op("=")
            return ("set", target, self.expression())
        if word == "call":
            self.i += 1
            node = self.postfix()
            return ("call", node[1], node[2]) if node[0] == "call" else ("call", node, [])
        return self.simple_statement()

    def s_for(self):
        self.i += 1
        if self.word("each"):
            self.i += 1
            name = self.take()
            self.expect_word("in")
            coll = self.expression()
            self.end_of_statement()
            body = self.block(self.ends(("next", None)))
            self.expect_word("next")
            self.skip_loop_variable()
            self.end_of_statement()
            return ("foreach", name.value.lower(), coll, body)
        name = self.take()
        self.expect_op("=")
        start = self.expression()
        self.expect_word("to")
        stop = self.expression()
        step = None
        if self.word("step"):
            self.i += 1
            step = self.expression()
        self.end_of_statement()
        body = self.block(self.ends(("next", None)))
        self.expect_word("next")
        self.skip_loop_variable()
        self.end_of_statement()
        return ("for", name.value.lower(), start, stop, step, body)

    def skip_loop_variable(self) -> None:
        if self.tok.kind == "name" and not self.word("else"):
            self.i += 1

    def s_do(self):
        self.i += 1
        kind, cond = None, None
        if self.word("while") or self.word("until"):
            kind = self.take().value.lower()
            cond = self.expression()
        self.end_of_statement()
        body = self.block(self.ends(("loop", None)))
        self.expect_word("loop")
        post = False
        if kind is None and (self.word("while") or self.word("until")):
            kind = self.take().value.lower()
            cond = self.expression()
            post = True
        self.end_of_statement()
        return ("do", kind, cond, post, body)

    def s_while(self):
        self.i += 1
        cond = self.expression()
        self.end_of_statement()
        body = self.block(self.ends(("wend", None)))
        self.expect_word("wend")
        self.end_of_statement()
        return ("do", "while", cond, False, body)

    def s_select(self):
        self.i += 1
        self.expect_word("case")
        subject = self.expression()
        self.end_of_statement()
        cases = []
        self.skip_newlines()
        while self.word("case"):
            self.i += 1
            tests = None
            if self.word("else"):
                self.i += 1
            else:
                tests = [self.expression()]
                while self.op(","):
                    self.i += 1
                    tests.append(self.expression())
            self.end_of_statement()
            body = self.block(self.ends(("case", None), ("end", "select")))
            cases.append((tests, body))
        self.expect_word("end")
        self.expect_word("select")
        self.end_of_statement()
        return ("select", subject, cases)

    def s_function(self, is_function: bool = True):
        self.i += 1
        name = self.take()
        params = []
        if self.op("("):
            self.i += 1
            while not self.op(")"):
                by_value = False
                if self.word("byval") or self.word("byref"):
                    by_value = self.take().value.lower() == "byval"
                param = self.take()
                if param.kind != "name":
                    raise Unsupported("a parameter it cannot read")
                if self.op("("):
                    self.i += 1
                    self.expect_op(")")
                params.append((param.value.lower(), by_value))
                if self.op(","):
                    self.i += 1
            self.i += 1
        self.end_of_statement()
        closer = "function" if is_function else "sub"
        body = self.block(self.ends(("end", closer)))
        self.expect_word("end")
        self.expect_word(closer)
        self.end_of_statement()
        return ("proc", name.value.lower(), params, body, is_function)

    def s_sub(self):
        return self.s_function(False)

    # -- simple statements
    def expression_statement(self):
        node = self.simple_statement()
        self.end_of_statement()
        return node

    def simple_statement(self):
        """`target = value`, or a call with or without parentheses."""
        target = self.postfix()
        if self.op("="):
            if target[0] not in ("name", "call", "member"):
                raise Unsupported("an assignment to something else")
            self.i += 1
            return ("assign", target, self.expression())
        if target[0] == "call" and (self.tok.kind in ("nl", "eof") or self.word("else")):
            # `f(x)` written as a statement: the parentheses make each argument a value, not the variable itself
            return ("call", target[1], [("paren", a) for a in target[2]])
        if target[0] in ("name", "member"):
            args = []
            if self.tok.kind not in ("nl", "eof") and not self.word("else"):
                args.append(self.expression())
                while self.op(","):
                    self.i += 1
                    args.append(self.expression())
            return ("call", target, args)
        if target[0] == "call":
            raise Unsupported("a call followed by something")
        raise Unsupported("a statement it cannot read")

    # -- expressions
    def expression(self):
        return self.binary(0)

    # (operators, from the loosest) and how each is spelt
    _LEVELS = (("imp",), ("eqv",), ("xor",), ("or",), ("and",), (), ("=", "<>", "<", ">", "<=", ">=", "is"), ("&",),
               ("+", "-"), ("mod",), ("\\",), ("*", "/"))

    def binary(self, level: int):
        if level >= len(self._LEVELS):
            return self.unary()
        if level == 5:                                  # Not
            if self.word("not"):
                self.i += 1
                return ("unary", "not", self.binary(5))
            return self.binary(6)
        left = self.binary(level + 1)
        while True:
            t = self.tok
            spelled = t.value.lower() if t.kind in ("op", "name") else None
            if spelled not in self._LEVELS[level] or (t.kind == "name" and spelled not in _KEYWORD_OPERATORS):
                return left
            self.i += 1
            right = self.binary(level + 1)
            left = ("bin", spelled, left, right)

    def unary(self):
        return self.power()

    def power(self):
        """`^` reads left to right, and a sign binds tighter than it: `2 ^ 3 ^ 2` is 64 and `-2 ^ 2` is 4."""
        left = self.signed()
        while self.op("^"):
            self.i += 1
            left = ("bin", "^", left, self.signed())
        return left

    def signed(self):
        if self.op("-") or self.op("+"):
            op = self.take().value
            return ("unary", op, self.signed())
        return self.postfix()

    def postfix(self):
        node = self.primary()
        while True:
            if self.op("."):
                self.i += 1
                name = self.take()
                if name.kind != "name":
                    raise Unsupported("a member it cannot read")
                node = ("member", node, name.value.lower())
            elif self.op("(") and node[0] in ("name", "member", "call"):
                self.i += 1
                args = []
                while not self.op(")"):
                    if self.op(","):
                        raise Unsupported("an empty argument")
                    args.append(self.expression())
                    if self.op(","):
                        self.i += 1
                    elif not self.op(")"):
                        raise Unsupported("an argument list it cannot read")
                self.i += 1
                node = ("call", node, args)
            else:
                return node

    def primary(self):
        t = self.take()
        if t.kind == "num":
            return ("num", t.value)
        if t.kind == "str":
            return ("str", t.value)
        if t.kind == "name":
            word = t.value.lower()
            if word in _LITERALS:
                return ("lit", word)
            if word in _UNSUPPORTED:
                raise Unsupported(f"the word {word}")
            return ("name", word, t.pos)
        if t.kind == "op":
            if t.value == "(":
                inner = self.expression()
                self.expect_op(")")
                return ("paren", inner)
            if t.value == ".":
                self.i -= 1
                self.i += 1
                name = self.take()
                return ("member", ("withobj",), name.value.lower())
        raise Unsupported(f"the token {t.value!r}")


def parse(text: str) -> list:
    """The program as statements, or Unsupported."""
    return Parser(text).program()
