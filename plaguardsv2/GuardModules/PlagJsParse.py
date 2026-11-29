"""A parser for the JScript the bounded interpreter reads (PlagInterpJs).

Tokens, then a tree of tuples. The interpreter runs the part that decoders are written in: var declarations,
assignments (also compound), `++` and `--`, if, for, while, do, function declarations and expressions, return,
break, continue, blocks; string, number, array and regular-expression literals; calls, members and indexing; the
arithmetic, bit, comparison, logical and conditional operators. The parser reads more than it runs, so that a
script that also uses `try`, `switch`, `new ActiveXObject(...)`, an object literal or `typeof` is still read: those
become nodes the interpreter does not follow (it forgets what they may write) instead of an error that would
discard the whole program. What cannot be read at all (templates, arrow functions, `let`, classes, labels, `with`)
raises `Unsupported`. Nothing here runs anything.

Expressions:  ("num", v) ("str", s) ("regex", body, flags) ("name", id, position) ("array", [e])
              ("object", [e]) ("this",) ("func", name, [params], body) ("unary", op, e) ("bin", op, a, b)
              ("logic", op, a, b) ("cond", c, a, b) ("assign", op, target, value) ("update", op, prefix, target)
              ("call", callee, [args]) ("new", callee, [args]) ("member", obj, name) ("index", obj, e) ("seq", [e])
Statements:   ("var", [(name, init)]) ("expr", e) ("if", c, a, b) ("for", init, cond, step, body) ("forin", name, obj,
              body) ("while", c, body) ("do", body, c) ("block", [s]) ("fdecl", name, [params], body) ("return", e)
              ("break",) ("continue",) ("throw", e) ("try", [s], catch name, [s], [s]) ("switch", e, [(test, [s])])
              ("empty",)
"""
from __future__ import annotations

import re

from .PlagInterpCore import Unsupported  # raised for what the reader cannot read

MAX_TOKENS = 400_000
MAX_DEPTH = 200
MAX_INT = 1 << 53

_PUNCT = sorted([
    ">>>=", "===", "!==", ">>>", "<<=", ">>=", "&&", "||", "==", "!=", "<=", ">=", "++", "--", "+=", "-=", "*=", "/=",
    "%=", "&=", "|=", "^=", "<<", ">>", "=>", "{", "}", "(", ")", "[", "]", ";", ",", ".", ":", "?", "!", "~", "+", "-",
    "*", "/", "%", "&", "|", "^", "<", ">", "=",
], key=len, reverse=True)
_PUNCT_RE = re.compile("|".join(re.escape(p) for p in _PUNCT))
_NAME_RE = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")
_NUM_RE = re.compile(r"0[xX][0-9a-fA-F]+|(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?")
_SPACE_RE = re.compile("[ \\t\\r\\n\\f\\v\\u00a0\\ufeff]+")
_KEYWORDS_BEFORE_EXPRESSION = frozenset({"return", "typeof", "in", "of", "delete", "void", "throw", "case", "do", "else"})
_UNSUPPORTED_WORDS = frozenset({"with", "class", "let", "const", "yield", "async", "await", "import", "export", "super",
                                "enum", "extends"})
_RESERVED = _UNSUPPORTED_WORDS | {"var", "function", "if", "else", "for", "while", "do", "return", "break", "continue",
                                  "try", "catch", "finally", "switch", "case", "default", "new", "this", "throw",
                                  "delete", "void", "typeof", "in", "instanceof", "debugger"}
_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}


class Token:
    __slots__ = ("kind", "newline", "pos", "value")

    def __init__(self, kind, value, pos, newline):
        self.kind, self.value, self.pos, self.newline = kind, value, pos, newline

    def __repr__(self):
        return f"<{self.kind} {self.value!r}>"


def _string(text: str, i: int):
    quote, out, n = text[i], [], len(text)
    i += 1
    while i < n:
        c = text[i]
        if c == quote:
            return "".join(out), i + 1
        if c == "\n" or c == "\r":
            raise Unsupported("a string that runs over a line")
        if c == "\\":
            i += 1
            if i >= n:
                break
            e = text[i]
            if e in _ESCAPES and not (e == "0" and i + 1 < n and text[i + 1].isdigit()):
                out.append(_ESCAPES[e])
            elif e == "x" and re.fullmatch(r"[0-9a-fA-F]{2}", text[i + 1:i + 3]):
                out.append(chr(int(text[i + 1:i + 3], 16)))
                i += 2
            elif e == "u" and re.fullmatch(r"[0-9a-fA-F]{4}", text[i + 1:i + 5]):
                code = int(text[i + 1:i + 5], 16)
                if 0xD800 <= code <= 0xDFFF:
                    raise Unsupported("a surrogate")
                out.append(chr(code))
                i += 4
            elif e.isdigit():
                raise Unsupported("an octal escape")
            elif e == "\r" or e == "\n":
                if e == "\r" and text[i + 1:i + 2] == "\n":
                    i += 1                              # a line continuation
            else:
                out.append(e)
            i += 1
            continue
        if ord(c) > 0xFFFF:
            raise Unsupported("a character outside the basic plane")
        out.append(c)
        i += 1
    raise Unsupported("a string that does not end")


def tokenize(text: str) -> list[Token]:
    tokens: list[Token] = []
    i, n, newline = 0, len(text), False
    while i < n:
        m = _SPACE_RE.match(text, i)
        if m:
            newline = newline or "\n" in m.group(0) or "\r" in m.group(0)
            i = m.end()
            continue
        c = text[i]
        if c == "/" and text[i + 1:i + 2] == "/":
            end = text.find("\n", i)
            i = n if end < 0 else end
            continue
        if c == "/" and text[i + 1:i + 2] == "*":
            end = text.find("*/", i + 2)
            if end < 0:
                raise Unsupported("a comment that does not end")
            newline = newline or "\n" in text[i:end]
            i = end + 2
            continue
        if c == "<" and text.startswith("<!--", i):
            end = text.find("\n", i)                     # an HTML comment opener is a line comment in a script
            i = n if end < 0 else end
            continue
        if len(tokens) > MAX_TOKENS:
            raise Unsupported("too many tokens")
        start = i
        if c in "'\"":
            value, i = _string(text, i)
            tokens.append(Token("str", value, start, newline))
        elif c == "`":
            raise Unsupported("a template literal")
        elif c.isdigit() or (c == "." and text[i + 1:i + 2].isdigit()):
            m = _NUM_RE.match(text, i)
            raw = m.group(0)
            if len(raw) > 1 and raw[0] == "0" and raw[1].isdigit():
                raise Unsupported("an octal number")
            value = int(raw, 16) if raw[:2] in ("0x", "0X") else (float(raw) if re.search(r"[.eE]", raw) else int(raw))
            if isinstance(value, float) and value.is_integer() and abs(value) < MAX_INT:
                value = int(value)
            if isinstance(value, int) and abs(value) > MAX_INT:
                raise Unsupported("a number past 2 to the 53")
            if _NAME_RE.match(text, m.end()):
                raise Unsupported("a number followed by a name")
            i = m.end()
            tokens.append(Token("num", value, start, newline))
        elif _NAME_RE.match(text, i):
            m = _NAME_RE.match(text, i)
            tokens.append(Token("name", m.group(0), start, newline))
            i = m.end()
        elif c == "/" and _regex_allowed(tokens):
            i += 1
            in_class = False
            while i < n:
                ch = text[i]
                if ch == "\\":
                    i += 2
                    continue
                if ch in "\r\n":
                    raise Unsupported("a regular expression that runs over a line")
                if ch == "[":
                    in_class = True
                elif ch == "]":
                    in_class = False
                elif ch == "/" and not in_class:
                    break
                i += 1
            if i >= n:
                raise Unsupported("a regular expression that does not end")
            body = text[start + 1:i]
            i += 1
            flags = re.match(r"[a-z]*", text[i:]).group(0)
            i += len(flags)
            tokens.append(Token("regex", (body, flags), start, newline))
        else:
            m = _PUNCT_RE.match(text, i)
            if not m:
                raise Unsupported(f"the character {c!r}")
            tokens.append(Token("punct", m.group(0), start, newline))
            i = m.end()
        newline = False
    tokens.append(Token("eof", None, n, newline))
    return tokens


def _regex_allowed(tokens: list[Token]) -> bool:
    if not tokens:
        return True
    last = tokens[-1]
    if last.kind in ("num", "str", "regex"):
        return False
    if last.kind == "name":
        return last.value in _KEYWORDS_BEFORE_EXPRESSION
    return last.value not in (")", "]", "}")


# ---- the parser --------------------------------------------------------------------------------------

_BINARY = {
    "||": 1, "&&": 2, "|": 3, "^": 4, "&": 5, "==": 6, "!=": 6, "===": 6, "!==": 6, "<": 7, ">": 7, "<=": 7, ">=": 7,
    "<<": 8, ">>": 8, ">>>": 8, "+": 9, "-": 9, "*": 10, "/": 10, "%": 10,
}
_ASSIGN = {"=", "+=", "-=", "*=", "/=", "%=", "<<=", ">>=", ">>>=", "&=", "|=", "^="}


class Parser:
    def __init__(self, text: str):
        self.tokens = tokenize(text)
        self.i = 0
        self.depth = 0

    # -- helpers
    @property
    def tok(self) -> Token:
        return self.tokens[self.i]

    def peek(self, k: int = 1) -> Token:
        return self.tokens[min(self.i + k, len(self.tokens) - 1)]

    def is_punct(self, value: str) -> bool:
        return self.tok.kind == "punct" and self.tok.value == value

    def is_word(self, value: str) -> bool:
        return self.tok.kind == "name" and self.tok.value == value

    def take(self) -> Token:
        token = self.tok
        self.i += 1
        return token

    def expect(self, value: str) -> None:
        if not self.is_punct(value):
            raise Unsupported(f"expected {value}")
        self.i += 1

    def enter(self) -> None:
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise Unsupported("nested too deep")

    def leave(self) -> None:
        self.depth -= 1

    def identifier(self) -> str:
        token = self.take()
        if token.kind != "name" or token.value in _RESERVED:
            raise Unsupported("a name it cannot read")
        return token.value

    # -- program
    def program(self) -> list:
        out = []
        while self.tok.kind != "eof":
            out.append(self.statement())
        return out

    def end_of_statement(self) -> None:
        if self.is_punct(";"):
            self.i += 1
        elif not (self.tok.newline or self.is_punct("}") or self.tok.kind == "eof"):
            raise Unsupported("a statement that does not end")

    def statement(self):
        self.enter()
        try:
            return self._statement()
        finally:
            self.leave()

    def declarations(self, no_in: bool = False) -> list:
        decls = []
        while True:
            name = self.identifier()
            init = None
            if self.is_punct("="):
                self.i += 1
                init = self.assignment(no_in)
            decls.append((name, init))
            if self.is_punct(","):
                self.i += 1
                continue
            return decls

    def _statement(self):
        t = self.tok
        if t.kind == "punct":
            if t.value == "{":
                return ("block", self.block())
            if t.value == ";":
                self.i += 1
                return ("empty",)
        if t.kind == "name":
            word = t.value
            if word in _UNSUPPORTED_WORDS:
                raise Unsupported(f"the word {word}")
            if word == "var":
                self.i += 1
                decls = self.declarations()
                self.end_of_statement()
                return ("var", decls)
            if word == "function" and self.peek().kind == "name":
                self.i += 1
                name = self.take().value
                params, body = self.function_rest()
                return ("fdecl", name, params, body)
            if word == "if":
                self.i += 1
                self.expect("(")
                cond = self.expression()
                self.expect(")")
                then = self.statement()
                other = None
                if self.is_word("else"):
                    self.i += 1
                    other = self.statement()
                return ("if", cond, then, other)
            if word == "for":
                return self.for_statement()
            if word == "while":
                self.i += 1
                self.expect("(")
                cond = self.expression()
                self.expect(")")
                return ("while", cond, self.statement())
            if word == "do":
                self.i += 1
                body = self.statement()
                if not self.is_word("while"):
                    raise Unsupported("a do without while")
                self.i += 1
                self.expect("(")
                cond = self.expression()
                self.expect(")")
                if self.is_punct(";"):
                    self.i += 1
                return ("do", body, cond)
            if word == "return":
                self.i += 1
                value = None
                if not (self.is_punct(";") or self.is_punct("}") or self.tok.newline or self.tok.kind == "eof"):
                    value = self.expression()
                self.end_of_statement()
                return ("return", value)
            if word in ("break", "continue"):
                self.i += 1
                if self.tok.kind == "name" and not self.tok.newline:
                    raise Unsupported("a label")
                self.end_of_statement()
                return (word,)
            if word == "throw":
                self.i += 1
                value = self.expression()
                self.end_of_statement()
                return ("throw", value)
            if word == "try":
                return self.try_statement()
            if word == "switch":
                return self.switch_statement()
            if word == "debugger":
                self.i += 1
                self.end_of_statement()
                return ("empty",)
            if self.peek().kind == "punct" and self.peek().value == ":" and word not in _RESERVED:
                raise Unsupported("a label")
        expr = self.expression()
        self.end_of_statement()
        return ("expr", expr)

    def try_statement(self):
        self.i += 1
        body = self.block()
        param, handler, final = None, None, None
        if self.is_word("catch"):
            self.i += 1
            self.expect("(")
            param = self.identifier()
            self.expect(")")
            handler = self.block()
        if self.is_word("finally"):
            self.i += 1
            final = self.block()
        if handler is None and final is None:
            raise Unsupported("a try without catch or finally")
        return ("try", body, param, handler, final)

    def switch_statement(self):
        self.i += 1
        self.expect("(")
        value = self.expression()
        self.expect(")")
        self.expect("{")
        cases = []
        while not self.is_punct("}"):
            if self.is_word("case"):
                self.i += 1
                test = self.expression()
            elif self.is_word("default"):
                self.i += 1
                test = None
            else:
                raise Unsupported("a switch it cannot read")
            self.expect(":")
            body = []
            while not (self.is_punct("}") or self.is_word("case") or self.is_word("default")):
                if self.tok.kind == "eof":
                    raise Unsupported("a switch that does not end")
                body.append(self.statement())
            cases.append((test, body))
        self.i += 1
        return ("switch", value, cases)

    def for_statement(self):
        self.i += 1
        self.expect("(")
        init = None
        if self.is_word("var"):
            self.i += 1
            decls = self.declarations(no_in=True)
            if self.is_word("in"):
                self.i += 1
                obj = self.expression()
                self.expect(")")
                return ("forin", decls[0][0], obj, self.statement())
            init = ("var", decls)
        elif not self.is_punct(";"):
            first = self.expression(no_in=True)
            if self.is_word("in"):
                if first[0] != "name":
                    raise Unsupported("for in over something else")
                self.i += 1
                obj = self.expression()
                self.expect(")")
                return ("forin", first[1], obj, self.statement())
            init = ("expr", first)
        self.expect(";")
        cond = None if self.is_punct(";") else self.expression()
        self.expect(";")
        step = None if self.is_punct(")") else self.expression()
        self.expect(")")
        return ("for", init, cond, step, self.statement())

    def block(self) -> list:
        self.expect("{")
        out = []
        while not self.is_punct("}"):
            if self.tok.kind == "eof":
                raise Unsupported("a block that does not end")
            out.append(self.statement())
        self.i += 1
        return out

    def function_rest(self):
        self.expect("(")
        params = []
        while not self.is_punct(")"):
            params.append(self.identifier())
            if self.is_punct(","):
                self.i += 1
            elif not self.is_punct(")"):
                raise Unsupported("a parameter list it cannot read")
        self.i += 1
        return params, self.block()

    # -- expressions
    def expression(self, no_in: bool = False):
        first = self.assignment(no_in)
        if not self.is_punct(","):
            return first
        items = [first]
        while self.is_punct(","):
            self.i += 1
            items.append(self.assignment(no_in))
        return ("seq", items)

    def assignment(self, no_in: bool = False):
        self.enter()
        try:
            left = self.conditional(no_in)
            if self.tok.kind == "punct" and self.tok.value in _ASSIGN:
                if left[0] not in ("name", "member", "index"):
                    raise Unsupported("an assignment to something else")
                op = self.take().value
                return ("assign", op, left, self.assignment(no_in))
            return left
        finally:
            self.leave()

    def conditional(self, no_in: bool):
        cond = self.binary(1, no_in)
        if self.is_punct("?"):
            self.i += 1
            a = self.assignment()
            self.expect(":")
            b = self.assignment(no_in)
            return ("cond", cond, a, b)
        return cond

    def binary(self, minimum: int, no_in: bool):
        left = self.unary()
        while True:
            t = self.tok
            if t.kind == "name" and t.value == "instanceof" or (t.kind == "name" and t.value == "in" and not no_in):
                if 7 < minimum:
                    return left
                self.i += 1
                left = ("bin", t.value, left, self.binary(8, no_in))
                continue
            level = _BINARY.get(t.value) if t.kind == "punct" else None
            if level is None or level < minimum:
                return left
            self.i += 1
            right = self.binary(level + 1, no_in)
            left = ("logic" if t.value in ("&&", "||") else "bin", t.value, left, right)

    def unary(self):
        t = self.tok
        if t.kind == "punct" and t.value in ("!", "~", "-", "+"):
            self.i += 1
            return ("unary", t.value, self.unary())
        if t.kind == "punct" and t.value in ("++", "--"):
            self.i += 1
            target = self.unary()
            if target[0] not in ("name", "member", "index"):
                raise Unsupported("an update of something else")
            return ("update", t.value, True, target)
        if t.kind == "name" and t.value in ("typeof", "void", "delete"):
            self.i += 1
            return ("unary", t.value, self.unary())
        node = self.postfix_chain()
        if self.tok.kind == "punct" and self.tok.value in ("++", "--") and not self.tok.newline:
            if node[0] not in ("name", "member", "index"):
                raise Unsupported("an update of something else")
            return ("update", self.take().value, False, node)
        return node

    def arguments(self) -> list:
        args = []
        while not self.is_punct(")"):
            args.append(self.assignment())
            if self.is_punct(","):
                self.i += 1
            elif not self.is_punct(")"):
                raise Unsupported("an argument list it cannot read")
        self.i += 1
        return args

    def postfix_chain(self):
        if self.is_word("new"):
            self.i += 1
            callee = self.primary()
            while self.is_punct(".") or self.is_punct("["):
                if self.take().value == ".":
                    name = self.take()
                    if name.kind != "name":
                        raise Unsupported("a member it cannot read")
                    callee = ("member", callee, name.value)
                else:
                    index = self.expression()
                    self.expect("]")
                    callee = ("index", callee, index)
            args = []
            if self.is_punct("("):
                self.i += 1
                args = self.arguments()
            node = ("new", callee, args)
        else:
            node = self.primary()
        while True:
            if self.is_punct("."):
                self.i += 1
                name = self.take()
                if name.kind != "name":
                    raise Unsupported("a member it cannot read")
                node = ("member", node, name.value)
            elif self.is_punct("["):
                self.i += 1
                index = self.expression()
                self.expect("]")
                node = ("index", node, index)
            elif self.is_punct("("):
                self.i += 1
                node = ("call", node, self.arguments())
            else:
                return node

    def primary(self):
        t = self.take()
        if t.kind == "num":
            return ("num", t.value)
        if t.kind == "str":
            return ("str", t.value)
        if t.kind == "regex":
            return ("regex", t.value[0], t.value[1])
        if t.kind == "name":
            if t.value == "function":
                name = None
                if self.tok.kind == "name":
                    name = self.take().value
                params, body = self.function_rest()
                return ("func", name, params, body)
            if t.value == "this":
                return ("this",)
            if t.value in _UNSUPPORTED_WORDS or (t.value in _RESERVED and t.value not in ("new", "this", "function")):
                raise Unsupported(f"the word {t.value}")
            return ("name", t.value, t.pos)
        if t.kind == "punct":
            if t.value == "(":
                inner = self.expression()
                self.expect(")")
                return inner
            if t.value == "[":
                items = []
                while not self.is_punct("]"):
                    if self.is_punct(","):
                        raise Unsupported("a hole in an array")
                    items.append(self.assignment())
                    if self.is_punct(","):
                        self.i += 1
                    elif not self.is_punct("]"):
                        raise Unsupported("an array it cannot read")
                self.i += 1
                return ("array", items)
            if t.value == "{":
                values = []
                while not self.is_punct("}"):
                    key = self.take()
                    if key.kind not in ("name", "str", "num"):
                        raise Unsupported("an object it cannot read")
                    self.expect(":")
                    values.append(self.assignment())
                    if self.is_punct(","):
                        self.i += 1
                    elif not self.is_punct("}"):
                        raise Unsupported("an object it cannot read")
                self.i += 1
                return ("object", values)
        raise Unsupported(f"the token {t.value!r}")


def parse(text: str) -> list:
    """The program as statements, or Unsupported."""
    return Parser(text).program()
