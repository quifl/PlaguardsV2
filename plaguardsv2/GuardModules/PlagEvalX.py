"""PowerShell's own operator order and operand types, for the layered pipeline's evaluator.

PlagEval folds literals through a few string and array operations. Its parser puts every operator at
the level it happened to need, reads the value of a prefix when it cannot parse the rest, and treats
a character as a one-letter string. This module is the same idea with PowerShell's grammar (the
language specification's order, checked against Windows PowerShell 5.1 by tools/oracle): one level per
operator group, a comma list is an array, a comparison is a boolean, `+` takes its type from its left
operand, and every token must be read or the answer is UNKNOWN. Anything whose result is not known to
match the real interpreter returns UNKNOWN, which callers treat as "leave the text as written".

Used only while PlagEval.extended() is on, so the legacy pipeline keeps its output byte for byte.
Strictly static: values are Python str, Char, int, float, bool and list; nothing is executed.
"""
from __future__ import annotations

import math
import re
from functools import lru_cache
from typing import NamedTuple

from .PlagEval import (
    _ESCAPES,
    _FORMAT_RE,
    MAX_DEPTH,
    MAX_STRING_LEN,
    UNKNOWN,
    Char,
    Hashtable,
    _cap,
    _convert_static,
    _dotnet_replacement,
    _format_one,
    _regex_is_risky,
    _shift,
)

INT_MIN, INT_MAX = -(1 << 31), (1 << 31) - 1
LONG_MIN, LONG_MAX = -(1 << 63), (1 << 63) - 1
MAX_TOKENS = 20000
MAX_NESTING = 6                     # an expression inside "$( )" inside a string inside "$( )" ...
_COMMENT_RE = re.compile(r"\x00CMT[^\x00]*\x00")        # a masked comment, with or without its run's nonce
_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_VAR_RE = re.compile(r"\$(?:\{(?P<braced>[^}]*)\}|(?P<plain>[A-Za-z_][A-Za-z0-9_]*))")
_NUM_RE = re.compile(
    r"0[xX](?P<hex>[0-9a-fA-F]+)|0[bB](?P<bin>[01]+)|(?P<float>\d+\.\d+(?:[eE][+-]?\d+)?|\d+[eE][+-]?\d+)|(?P<dec>\d+)")
_SUFFIX_RE = re.compile(r"(kb|mb|gb|tb|pb)(?![A-Za-z0-9_])", re.IGNORECASE)
_MULTIPLIER = {"kb": 1 << 10, "mb": 1 << 20, "gb": 1 << 30, "tb": 1 << 40, "pb": 1 << 50}

_CASE_FLAGS = ("c", "i")
_COMPARISON_BASES = {"eq", "ne", "gt", "ge", "lt", "le", "like", "notlike", "match", "notmatch", "contains",
                     "notcontains", "in", "notin", "replace", "split"}
# The operators of PowerShell's comparison level (the shifts, -join, -is and -as share it, with the
# case-flagged spellings), and the words that only ever stand alone or at the other levels.
_COMPARISON_LEVEL = ({"shl", "shr", "join", "is", "isnot", "as"} | _COMPARISON_BASES
                     | {flag + base for base in _COMPARISON_BASES for flag in _CASE_FLAGS})
_WORD_OPS = _COMPARISON_LEVEL | {"and", "or", "xor", "not", "bnot", "band", "bor", "bxor", "f"}

# Binding strength, loosest first; every level is left associative.
_PREC = {"-and": 1, "-or": 1, "-xor": 1, "-band": 2, "-bor": 2, "-bxor": 2,
         "+": 4, "-": 4, "*": 5, "/": 5, "%": 5, "-f": 6, "..": 7}
_PREC.update({"-" + word: 3 for word in _COMPARISON_LEVEL})


class Tok(NamedTuple):
    kind: str           # str, dqstr, int, float, var, op, name, punct, bad
    value: object


# ---- reading text ------------------------------------------------------------------------------------

def _hex_value(digits: str, long_suffix: bool) -> int | None:
    """PowerShell types a hex literal by width and wraps it: 0xFFFFFFFF is -1, 0x80000000 is -2147483648."""
    value = int(digits, 16)
    if value >= 1 << 64:
        return None
    if not long_suffix and value < 1 << 32:
        return value - (1 << 32) if value >= 1 << 31 else value
    return value - (1 << 64) if value >= 1 << 63 else value


def tokenize(text: str) -> list[Tok] | None:
    tokens: list[Tok] = []
    i, n = 0, len(text)
    while i < n:
        if len(tokens) > MAX_TOKENS:
            return None
        c = text[i]
        if c in " \t\r\n":
            i += 1
            continue
        if c == "\x00":
            m = _COMMENT_RE.match(text, i)
            if m:
                i = m.end()
                continue
        if c == "'":
            j, buf = i + 1, []
            while j < n:
                if text[j] == "'":
                    if j + 1 < n and text[j + 1] == "'":
                        buf.append("'")
                        j += 2
                        continue
                    break
                buf.append(text[j])
                j += 1
            if j >= n:
                return None
            tokens.append(Tok("str", "".join(buf)))
            i = j + 1
            continue
        if c == '"':
            j, buf = i + 1, []
            while j < n:
                ch = text[j]
                if ch == "`" and j + 1 < n:
                    buf.append(text[j:j + 2])
                    j += 2
                    continue
                if ch == '"':
                    if j + 1 < n and text[j + 1] == '"':
                        buf.append('`"')
                        j += 2
                        continue
                    break
                buf.append(ch)
                j += 1
            if j >= n:
                return None
            tokens.append(Tok("dqstr", "".join(buf)))
            i = j + 1
            continue
        if c == "$":
            m = _VAR_RE.match(text, i)
            if m:
                name = m.group("braced") if m.group("braced") is not None else m.group("plain")
                tokens.append(Tok("var", name))
                i = m.end()
                continue
            tokens.append(Tok("punct", "$"))
            i += 1
            continue
        if c == "-":
            m = _NAME_RE.match(text, i + 1)
            if m and m.group(0).lower() in _WORD_OPS:
                tokens.append(Tok("op", "-" + m.group(0).lower()))
                i = m.end()
                continue
            tokens.append(Tok("op", "-"))
            i += 1
            continue
        if c.isdigit():
            m = _NUM_RE.match(text, i)
            end = m.end()
            multiplier = _SUFFIX_RE.match(text, end)
            if m.group("hex") is not None:
                long_suffix = text[end:end + 1] in ("l", "L")
                value = _hex_value(m.group("hex"), long_suffix)
                end += 1 if long_suffix else 0
                kind = "int"
            elif m.group("bin") is not None:
                value, kind = None, "int"                 # Windows PowerShell 5.1 does not read 0b literals
            elif m.group("float") is not None:
                value, kind = float(m.group("float")), "float"
            else:
                value, kind = int(m.group("dec")), "int"
                if value > LONG_MAX:
                    value, kind = None, "int"
            if multiplier is not None and value is not None:
                value *= _MULTIPLIER[multiplier.group(1).lower()]
                end = multiplier.end()
            if end < n and (text[end].isalnum() or text[end] == "_") or value is None:
                tokens.append(Tok("bad", text[i:end]))     # a type suffix (10L, 1d, 5u), or a literal we do not read
                while end < n and (text[end].isalnum() or text[end] == "_"):
                    end += 1
            else:
                tokens.append(Tok(kind, value))
            i = end
            continue
        if c == ".":
            if text[i:i + 2] == "..":
                tokens.append(Tok("op", ".."))
                i += 2
                continue
            tokens.append(Tok("punct", "."))
            i += 1
            continue
        m = _NAME_RE.match(text, i)
        if m:
            tokens.append(Tok("name", m.group(0)))
            i = m.end()
            continue
        if c in "+*/":
            tokens.append(Tok("op", c))
            i += 1
            continue
        if c == "%":
            prev = tokens[-1] if tokens else None
            binary = prev is not None and (prev.kind in ("int", "float", "str", "dqstr", "var")
                                           or (prev.kind == "punct" and prev.value in ")]"))
            tokens.append(Tok("op" if binary else "punct", "%"))
            i += 1
            continue
        tokens.append(Tok("punct", c))
        i += 1
    return tokens


# ---- conversions ------------------------------------------------------------------------------------

_DEC_RE = re.compile(r"[+-]?\d+")
_FLOAT_RE = re.compile(r"[+-]?(?:\d+\.\d*|\.\d+|\d+)(?:[eE][+-]?\d+)?")
_HEX_RE = re.compile(r"0[xX][0-9a-fA-F]+")


def lookup(variables: dict, name: str):
    """A variable's value. PowerShell compares names without regard to case; the walk keys them in lower case."""
    found = variables.get(name, _MISSING)
    if found is _MISSING:
        found = variables.get(name.lower(), UNKNOWN)
    return found


_MISSING = object()


def plain(text: str) -> bool:
    """Printable ASCII, tab and line breaks: text on which .NET's culture rules and Python's agree."""
    return all(" " <= c <= "~" or c in "\t\r\n" for c in text)


def is_number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def to_number(value):
    """What an arithmetic operator makes of `value`: an int or a float, or UNKNOWN where PowerShell would
    throw or where the answer is not worth guessing."""
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, Char):
        return ord(value)
    if isinstance(value, str):
        text = value.strip(" \t\r\n")
        if _DEC_RE.fullmatch(text):
            number = int(text)
            return number if LONG_MIN <= number <= LONG_MAX else UNKNOWN
        if _HEX_RE.fullmatch(text):
            return _hex_value(text[2:], False) if len(text) <= 18 else UNKNOWN
        if _FLOAT_RE.fullmatch(text):
            number = float(text)
            return number if math.isfinite(number) else UNKNOWN
    return UNKNOWN


def to_text(value):
    """`"$value"`: the string PowerShell makes of a scalar, or UNKNOWN (arrays join on $OFS, doubles are
    formatted to 15 digits)."""
    if isinstance(value, str):
        return str(value)
    if isinstance(value, bool):
        return "True" if value else "False"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float) and value.is_integer() and abs(value) < 1e15:
        return str(int(value))
    return UNKNOWN


def to_bool(value):
    if isinstance(value, bool):
        return value
    if is_number(value):
        return value != 0
    if isinstance(value, str):
        return len(value) > 0
    if isinstance(value, list) and not value:
        return False
    return UNKNOWN


def as_int(value, limit: tuple = (INT_MIN, INT_MAX)):
    """The integer a bitwise operator or an [int] cast reads: ints, bools, characters, numeric strings and
    floats (rounded half to even, as .NET does), within `limit`."""
    number = to_number(value)
    if number is UNKNOWN:
        return UNKNOWN
    if isinstance(number, float):
        number = round(number)
    return number if limit[0] <= number <= limit[1] else UNKNOWN


def as_char(value):
    """[char]value: a code in 0..65535, or a one-character string."""
    if isinstance(value, bool):
        return UNKNOWN
    if isinstance(value, int) and 0 <= value <= 0xFFFF and not 0xD800 <= value <= 0xDFFF:
        return Char(chr(value))
    if isinstance(value, str) and len(value) == 1:
        return Char(value)
    return UNKNOWN


def _fits(left, right, result):
    """An int result that fits where its operands did. Overflow of two ints becomes a double in PowerShell."""
    if isinstance(result, float):
        return result if math.isfinite(result) else UNKNOWN
    wide = any(not INT_MIN <= v <= INT_MAX for v in (left, right) if isinstance(v, int))
    low, high = (LONG_MIN, LONG_MAX) if wide else (INT_MIN, INT_MAX)
    return result if low <= result <= high else UNKNOWN


# ---- operators --------------------------------------------------------------------------------------

def add(left, right):
    if isinstance(left, str):
        text = to_text(right)
        return UNKNOWN if text is UNKNOWN else _cap(str(left) + text)
    if isinstance(left, list):
        if right is UNKNOWN or len(left) >= MAX_STRING_LEN:
            return UNKNOWN
        return left + right if isinstance(right, list) else left + [right]
    if isinstance(left, bool) or not is_number(left):
        return UNKNOWN
    number = to_number(right) if not isinstance(right, list) else UNKNOWN
    if number is UNKNOWN:
        return UNKNOWN
    return _fits(left, number, left + number)


def sub(left, right):
    return _arith(left, right, lambda a, b: a - b)


def mul(left, right):
    if isinstance(left, Char):
        return UNKNOWN
    if isinstance(left, str):
        count = to_number(right) if not isinstance(right, list) else UNKNOWN
        if isinstance(count, int) and 0 <= count and len(left) * count <= MAX_STRING_LEN:
            return str(left) * count
        return UNKNOWN
    if isinstance(left, list):
        if isinstance(right, int) and not isinstance(right, bool) and 0 <= right and len(left) * right <= MAX_STRING_LEN:
            return left * right
        return UNKNOWN
    return _arith(left, right, lambda a, b: a * b)


def _operands(left, right):
    """Both operands of `- / %` as numbers, or None. A character or a boolean on the left is not read."""
    if isinstance(left, (list, Char, bool)) or isinstance(right, list):
        return None
    a, b = to_number(left), to_number(right)
    return None if a is UNKNOWN or b is UNKNOWN else (a, b)


def _arith(left, right, op):
    pair = _operands(left, right)
    return UNKNOWN if pair is None else _fits(*pair, op(*pair))


def div(left, right):
    pair = _operands(left, right)
    if pair is None or pair[1] == 0:
        return UNKNOWN
    a, b = pair
    if isinstance(a, int) and isinstance(b, int) and a % b == 0:
        return _fits(a, b, a // b)
    return _fits(a, b, a / b)


def mod(left, right):
    pair = _operands(left, right)
    if pair is None or pair[1] == 0:
        return UNKNOWN
    a, b = pair
    if isinstance(a, int) and isinstance(b, int):
        remainder = abs(a) % abs(b)           # the dividend's sign, as in .NET
        return remainder if a >= 0 else -remainder
    return _fits(a, b, math.fmod(a, b))


def _wild(pattern: str, case_sensitive: bool):
    """A -like pattern as a regular expression: `*` and `?` only; brackets and escapes are not read."""
    if not plain(pattern) or any(c in pattern for c in "[]`"):
        return None
    body = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
    return re.compile(body, 0 if case_sensitive else re.IGNORECASE | re.DOTALL)


def equals(left, right, case_sensitive: bool):
    """`left -eq right`: the right operand is converted to the left's type."""
    if isinstance(left, Char):
        other = as_char(right) if isinstance(right, (str, int)) else UNKNOWN
        if other is UNKNOWN or not plain(left + other):
            return UNKNOWN
        return str(left) == str(other) if case_sensitive else left.lower() == other.lower()
    if isinstance(left, str):
        other = to_text(right)
        if other is UNKNOWN or not plain(left + other):
            return UNKNOWN
        return left == other if case_sensitive else left.lower() == other.lower()
    if isinstance(left, bool):
        other = to_bool(right)
        return UNKNOWN if other is UNKNOWN else left == other
    if is_number(left):
        other = to_number(right) if not isinstance(right, list) else UNKNOWN
        return UNKNOWN if other is UNKNOWN else left == other
    return UNKNOWN


def order(left, right, op: str):
    if isinstance(left, bool) or not is_number(left) or isinstance(right, list):
        return UNKNOWN
    other = to_number(right)
    if other is UNKNOWN:
        return UNKNOWN
    return {"gt": left > other, "ge": left >= other, "lt": left < other, "le": left <= other}[op]


def contains(collection, item, case_sensitive: bool):
    items = collection if isinstance(collection, list) else [collection]
    for element in items:
        found = equals(element, item, case_sensitive)
        if found is UNKNOWN:
            return UNKNOWN
        if found:
            return True
    return False


def bitwise(op: str, left, right):
    if isinstance(left, (bool, list)) or left is UNKNOWN or isinstance(right, list):
        return UNKNOWN
    a, b = to_number(left), to_number(right)
    if not isinstance(a, int) or not isinstance(b, int):
        return UNKNOWN                  # only whole numbers: a double or a text that is not a number is left alone
    if not (LONG_MIN <= a <= LONG_MAX and LONG_MIN <= b <= LONG_MAX):
        return UNKNOWN
    if op == "band":
        return a & b
    if op == "bor":
        return a | b
    if op == "bxor":
        return a ^ b
    if op in ("shl", "shr"):
        return _shift(a, b, to_left=op == "shl")
    return UNKNOWN


def logical(op: str, left, right):
    a, b = to_bool(left), to_bool(right)
    if a is UNKNOWN or b is UNKNOWN:
        return UNKNOWN
    return a and b if op == "and" else a or b if op == "or" else a != b


def join(left, right):
    items = left if isinstance(left, list) else [left]
    sep = to_text(right) if not isinstance(right, list) else UNKNOWN
    if sep is UNKNOWN or any(isinstance(x, list) or x is UNKNOWN for x in items):
        return UNKNOWN
    pieces = [to_text(x) for x in items]
    return UNKNOWN if any(p is UNKNOWN for p in pieces) else _cap(sep.join(pieces))


def split(left, right, case_sensitive: bool):
    text = to_text(left) if not isinstance(left, list) else UNKNOWN
    if text is UNKNOWN or len(text) > MAX_STRING_LEN or not plain(text):
        return UNKNOWN
    limit = 0
    if isinstance(right, list):                    # -split 'sep', max
        if len(right) != 2 or not isinstance(right[1], int) or isinstance(right[1], bool) or right[1] < 1:
            return UNKNOWN
        right, limit = right[0], right[1] - 1
    pattern = to_text(right) if not isinstance(right, list) else UNKNOWN
    if pattern is UNKNOWN or _regex_is_risky(pattern) or not plain(pattern):
        return UNKNOWN
    try:
        return re.split(pattern, text, maxsplit=limit, flags=0 if case_sensitive else re.IGNORECASE)
    except re.error:
        return UNKNOWN


def split_whitespace(operand):
    text = to_text(operand) if not isinstance(operand, list) else UNKNOWN
    if text is UNKNOWN or not plain(text):
        return UNKNOWN
    return text.split()


def replace(left, right, case_sensitive: bool):
    text = to_text(left) if not isinstance(left, list) else UNKNOWN
    if text is UNKNOWN or len(text) > MAX_STRING_LEN:
        return UNKNOWN
    if isinstance(right, list):
        if len(right) != 2:
            return UNKNOWN
        old, new = right
    else:
        old, new = right, ""                  # -replace 'x' alone deletes x
    pattern = to_text(old) if not isinstance(old, list) else UNKNOWN
    replacement = to_text(new) if not isinstance(new, list) else UNKNOWN
    if pattern is UNKNOWN or replacement is UNKNOWN or _regex_is_risky(pattern) or not plain(pattern + text):
        return UNKNOWN
    try:
        compiled = re.compile(pattern, 0 if case_sensitive else re.IGNORECASE)
        return _cap(compiled.sub(_dotnet_replacement(replacement), text))
    except Exception:
        return UNKNOWN


def match(left, right, case_sensitive: bool):
    text = to_text(left) if not isinstance(left, list) else UNKNOWN
    pattern = to_text(right) if not isinstance(right, list) else UNKNOWN
    if text is UNKNOWN or pattern is UNKNOWN or _regex_is_risky(pattern) or not plain(pattern + text):
        return UNKNOWN
    try:
        return re.search(pattern, text, 0 if case_sensitive else re.IGNORECASE) is not None
    except re.error:
        return UNKNOWN


def like(left, right, case_sensitive: bool):
    text = to_text(left) if not isinstance(left, list) else UNKNOWN
    pattern = to_text(right) if not isinstance(right, list) else UNKNOWN
    if text is UNKNOWN or pattern is UNKNOWN or not plain(text):
        return UNKNOWN
    compiled = _wild(pattern, case_sensitive)
    return UNKNOWN if compiled is None else compiled.fullmatch(text) is not None


def format_operator(template, args):
    if not isinstance(template, str) or isinstance(template, Char):
        return UNKNOWN
    values = args if isinstance(args, list) else [args]
    if any(isinstance(v, list) or v is UNKNOWN or isinstance(v, float) for v in values):
        return UNKNOWN
    residue = _FORMAT_RE.sub("", template)
    if "{" in residue or "}" in residue:
        return UNKNOWN
    failed = False

    def fill(m: re.Match):
        nonlocal failed
        whole = m.group(0)
        if whole in ("{{", "}}"):
            return whole[0]
        index = int(m.group(1))
        if index >= len(values):
            failed = True
            return ""
        piece = _format_one(values[index], m.group(3)) if m.group(3) else to_text(values[index])
        if piece is UNKNOWN:
            failed = True
            return ""
        if m.group(2):
            width = int(m.group(2))
            if abs(width) > MAX_STRING_LEN:
                failed = True
                return ""
            piece = piece.ljust(-width) if width < 0 else piece.rjust(width)
        return piece

    result = _FORMAT_RE.sub(fill, template)
    return UNKNOWN if failed else _cap(result)


def make_range(left, right):
    a = to_number(left) if not isinstance(left, (list, Char)) else UNKNOWN
    b = to_number(right) if not isinstance(right, (list, Char)) else UNKNOWN
    if not isinstance(a, int) or not isinstance(b, int) or abs(b - a) + 1 > MAX_STRING_LEN:
        return UNKNOWN
    return list(range(a, b + (1 if b >= a else -1), 1 if b >= a else -1))


# ---- casts -------------------------------------------------------------------------------------------

def _each(value, convert):
    items = value if isinstance(value, list) else [value]
    out = [convert(v) for v in items]
    return UNKNOWN if any(v is UNKNOWN for v in out) else out


def cast(type_name: str, value):
    """`[type]value`, or UNKNOWN where PowerShell throws (those scripts do not run) or the answer is not modelled."""
    if value is UNKNOWN:
        return UNKNOWN
    if type_name in ("char", "system.char"):
        return as_char(value)
    if type_name in ("string", "system.string"):
        return to_text(value)
    if type_name in ("int", "int32", "system.int32"):
        return as_int(value)
    if type_name in ("long", "int64", "system.int64"):
        return as_int(value, (LONG_MIN, LONG_MAX))
    if type_name in ("byte", "system.byte"):
        return as_int(value, (0, 255))
    if type_name in ("double", "float", "system.double"):
        number = to_number(value)
        return float(number) if number is not UNKNOWN else UNKNOWN
    if type_name in ("bool", "boolean", "system.boolean"):
        return to_bool(value)
    if type_name in ("char[]", "system.char[]"):
        if isinstance(value, str) and not isinstance(value, Char):
            return [Char(c) for c in value] if len(value) <= MAX_STRING_LEN else UNKNOWN
        return _each(value, as_char)
    if type_name in ("int[]", "int32[]", "system.int32[]", "long[]", "byte[]", "system.byte[]"):
        if not isinstance(value, list) and not (isinstance(value, int) and not isinstance(value, bool)):
            return UNKNOWN            # a lone string is not read as an array of numbers
        limit = (0, 255) if type_name.startswith(("byte", "system.byte")) else (INT_MIN, INT_MAX)
        return _each(value, lambda v: as_int(v, limit))
    if type_name in ("string[]", "system.string[]"):
        return _each(value, to_text)
    if type_name in ("object[]", "system.object[]"):
        return value if isinstance(value, list) else [value]
    return UNKNOWN


# ---- method calls ------------------------------------------------------------------------------------

def _is_text(value) -> bool:
    return isinstance(value, str)


def method(target, name: str, args: list):
    if target is UNKNOWN or any(a is UNKNOWN for a in args):
        return UNKNOWN
    if name == "tostring" and not args:
        return to_text(target)
    if not _is_text(target) or isinstance(target, Char):
        return UNKNOWN
    text = str(target)
    try:
        return _string_method(text, name, args)
    except Exception:
        return UNKNOWN


def _int_arg(value):
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _text_arg(value):
    return str(value) if isinstance(value, str) else None


def _string_method(text: str, name: str, args: list):
    n = len(args)
    if name == "replace" and n == 2 and all(_text_arg(a) is not None for a in args):
        old, new = (str(a) for a in args)
        return _cap(text.replace(old, new)) if old else UNKNOWN
    if name == "split":
        return _split_method(text, args)
    if name == "tochararray" and n == 0:
        return [Char(c) for c in text] if len(text) <= MAX_STRING_LEN else UNKNOWN
    if name in ("toupper", "tolower", "toupperinvariant", "tolowerinvariant") and n == 0 and plain(text):
        return text.upper() if "upper" in name else text.lower()
    if name in ("trim", "trimstart", "trimend") and plain(text):
        cut = None
        if args:
            chars = []
            for a in args:
                for item in (a if isinstance(a, list) else [a]):
                    if not _is_text(item) or len(item) != 1:
                        return UNKNOWN
                    chars.append(str(item))
            cut = "".join(chars) or None
        if cut is None:
            cut = " \t\r\n\x0b\x0c"
        return text.strip(cut) if name == "trim" else text.lstrip(cut) if name == "trimstart" else text.rstrip(cut)
    if name == "substring" and 1 <= n <= 2 and all(_int_arg(a) is not None for a in args):
        start = args[0]
        if not 0 <= start <= len(text):
            return UNKNOWN
        if n == 1:
            return text[start:]
        return text[start:start + args[1]] if 0 <= args[1] and start + args[1] <= len(text) else UNKNOWN
    if name == "insert" and n == 2 and _int_arg(args[0]) is not None and _text_arg(args[1]) is not None:
        return _cap(text[:args[0]] + str(args[1]) + text[args[0]:]) if 0 <= args[0] <= len(text) else UNKNOWN
    if name == "remove" and 1 <= n <= 2 and all(_int_arg(a) is not None for a in args):
        start = args[0]
        if n == 1:
            return text[:start] if 0 <= start < len(text) else UNKNOWN       # .NET throws at start == Length
        if not 0 <= start <= len(text):
            return UNKNOWN
        return text[:start] + text[start + args[1]:] if 0 <= args[1] and start + args[1] <= len(text) else UNKNOWN
    if name in ("padleft", "padright") and 1 <= n <= 2 and _int_arg(args[0]) is not None:
        width = args[0]
        fill = " "
        if n == 2:
            if not _is_text(args[1]) or len(args[1]) != 1:
                return UNKNOWN
            fill = str(args[1])
        if not 0 <= width <= MAX_STRING_LEN:
            return UNKNOWN
        return text.rjust(width, fill) if name == "padleft" else text.ljust(width, fill)
    if name in ("indexof", "lastindexof", "contains", "startswith", "endswith") and n == 1 and _is_text(args[0]) \
            and plain(text + str(args[0])):
        needle = str(args[0])
        if name == "indexof":
            return text.find(needle)
        if name == "lastindexof":
            return text.rfind(needle) if needle else UNKNOWN
        if name == "contains":
            return needle in text
        return text.startswith(needle) if name == "startswith" else text.endswith(needle)
    return UNKNOWN


def _split_method(text: str, args: list):
    """.Split() in Windows PowerShell 5.1: a char or chars, not a substring. A one-character separator reads the
    same in every version; anything longer is left alone."""
    if not plain(text):
        return UNKNOWN
    if not args:
        return re.split(r"[ \t\r\n\x0b\x0c]", text)
    separator = args[0]
    if not _is_text(separator) or len(separator) != 1 or len(args) > 2:
        return UNKNOWN
    if len(args) == 2:
        count = _int_arg(args[1])
        if count is None or count < 1:
            return UNKNOWN
        return text.split(str(separator), count - 1)
    return text.split(str(separator))


# ---- static calls ------------------------------------------------------------------------------------

_ENCODINGS = {"utf8": "utf-8", "unicode": "utf-16-le", "bigendianunicode": "utf-16-be", "utf32": "utf-32-le"}


def _bytes(value):
    if isinstance(value, list) and all(isinstance(b, int) and not isinstance(b, bool) and 0 <= b <= 255 for b in value):
        return bytes(value)
    return None


def _decode(encoding: str, value):
    raw = _bytes(value)
    if raw is None:
        return UNKNOWN
    try:
        if encoding == "ascii":
            return _cap("".join(chr(b) if b < 128 else "?" for b in raw))
        codec = _ENCODINGS.get(encoding)
        return _cap(raw.decode(codec)) if codec else UNKNOWN
    except (UnicodeDecodeError, ValueError):
        return UNKNOWN


def _encode(encoding: str, value):
    """`[Text.Encoding]::X.GetBytes(text)` as the list of byte values. A string, or a char array; text the encoding
    would have to replace characters in (ASCII past 127, a lone surrogate) is not modelled."""
    if isinstance(value, list) and value and all(isinstance(c, Char) for c in value):
        value = "".join(value)
    if not isinstance(value, str) or isinstance(value, Char) or len(value) > MAX_STRING_LEN:
        return UNKNOWN
    try:
        if encoding == "ascii":
            return list(value.encode("ascii"))
        codec = _ENCODINGS.get(encoding)
        return list(value.encode(codec)) if codec else UNKNOWN
    except (UnicodeEncodeError, ValueError):
        return UNKNOWN


def static_call(type_name: str, member: str, args: list):
    if any(a is UNKNOWN for a in args):
        return UNKNOWN
    if type_name in ("convert", "system.convert"):
        value = _convert_static(member, args)
        if member == "tochar" and isinstance(value, str):
            return Char(value)
        return value
    if type_name in ("string", "system.string"):
        if member == "join" and len(args) >= 2:
            items = args[1] if len(args) == 2 and isinstance(args[1], list) else args[1:]
            return join(items, args[0]) if not isinstance(args[0], list) else UNKNOWN
        chars = args[0] if len(args) == 1 and isinstance(args[0], list) else None
        if member == "new" and chars and all(isinstance(c, Char) for c in chars):
            return _cap("".join(chars))                 # [string]::new([char[]](...))
        if member == "concat" and len(args) == 1 and isinstance(args[0], list):
            args = args[0]                              # one array is the list of pieces: Concat(object[])
        if member == "concat" and args and not any(isinstance(a, list) for a in args):
            pieces = [to_text(a) for a in args]
            return UNKNOWN if any(p is UNKNOWN for p in pieces) else _cap("".join(pieces))
        if member == "format" and len(args) >= 2 and isinstance(args[0], str):
            rest = list(args[1:])
            if len(rest) == 1 and isinstance(rest[0], list):
                rest = list(rest[0])                    # one array is the argument list: Format(string, params object[])
            if not any(isinstance(a, list) for a in rest):
                return format_operator(args[0], rest)   # the same template language as -f
        if member == "new" and len(args) == 2 and isinstance(args[0], str) and len(args[0]) == 1 and isinstance(args[1], int) \
                and not isinstance(args[1], bool) and 0 <= args[1] <= MAX_STRING_LEN:
            return args[0] * args[1]                    # [string]::new('a', 3), a character and a count
        if member == "isnullorempty" and len(args) == 1 and isinstance(args[0], str):
            return not args[0]
        return UNKNOWN
    if type_name in ("char", "system.char") and member == "convertfromutf32" and len(args) == 1:
        code = args[0]
        if isinstance(code, int) and not isinstance(code, bool) and 0 <= code <= 0x10FFFF and not 0xD800 <= code <= 0xDFFF:
            return chr(code)
    return UNKNOWN


# ---- the parser --------------------------------------------------------------------------------------

class Parser:
    def __init__(self, tokens: list[Tok], variables: dict, depth: int = 0):
        self.t = tokens
        self.i = 0
        self.vars = variables
        self.depth = 0
        self.nesting = depth
        self.no_comma = False

    def peek(self, offset: int = 0) -> Tok | None:
        index = self.i + offset
        return self.t[index] if index < len(self.t) else None

    def next(self) -> Tok | None:
        tok = self.peek()
        if tok is not None:
            self.i += 1
        return tok

    def is_punct(self, value: str, offset: int = 0) -> bool:
        tok = self.peek(offset)
        return tok is not None and tok.kind == "punct" and tok.value == value

    def expect(self, value: str) -> bool:
        if self.is_punct(value):
            self.i += 1
            return True
        return False

    def parse(self):
        value = self.pipeline()
        return value if self.i == len(self.t) else UNKNOWN

    # levels, loosest first
    def pipeline(self):
        left = self.binary(1)
        while self.is_punct("|"):
            self.next()
            left = self.foreach(left)
            if left is UNKNOWN:
                return UNKNOWN
        return left

    def binary(self, minimum: int):
        left = self.array_literal()
        while True:
            tok = self.peek()
            level = _PREC.get(tok.value) if tok is not None and tok.kind == "op" else None
            if level is None or level < minimum:
                return left
            self.next()
            op = tok.value
            if op in ("-as", "-is", "-isnot"):
                right = self.type_literal()
            else:
                right = self.binary(level + 1)
            if left is UNKNOWN or right is UNKNOWN:
                left = UNKNOWN
                continue
            left = self.apply(op, left, right)

    def array_literal(self):
        first = self.unary()
        if self.no_comma or not self.is_punct(","):
            return first
        items = [first]
        while self.is_punct(","):
            self.next()
            items.append(self.unary())
        return UNKNOWN if any(v is UNKNOWN for v in items) else items

    def unary(self):
        tok = self.peek()
        if tok is None:
            return UNKNOWN
        if tok.kind == "op":
            op = tok.value
            if op in ("-not", "!"):
                self.next()
                value = to_bool(self.unary())
                return UNKNOWN if value is UNKNOWN else not value
            if op == "-bnot":
                self.next()
                value = as_int(self.unary(), (LONG_MIN, LONG_MAX))
                return UNKNOWN if value is UNKNOWN else ~value
            if op in ("-", "+"):
                self.next()
                operand = self.unary()
                number = to_number(operand) if not isinstance(operand, (list, Char, bool)) else UNKNOWN
                if number is UNKNOWN:
                    return UNKNOWN
                return _fits(number, 0, -number if op == "-" else number)
            if op == "-join":
                self.next()
                return join(self.unary(), "")
            if op == "-split":
                self.next()
                return split_whitespace(self.unary())
        if tok.kind == "punct":
            if tok.value == "!":
                self.next()
                value = to_bool(self.unary())
                return UNKNOWN if value is UNKNOWN else not value
            if tok.value == ",":
                self.next()
                value = self.unary()
                return UNKNOWN if value is UNKNOWN else [value]
            if tok.value == "[":
                return self.typed()
        return self.postfix(self.primary())

    def read_type(self) -> str | None:
        """`[type.name[]]` as lower-case text; the cursor is on the opening bracket."""
        start = self.i
        self.next()
        parts, depth = [], 1
        while True:
            tok = self.next()
            if tok is None:
                self.i = start
                return None
            if tok.kind == "punct" and tok.value == "[":
                depth += 1
            elif tok.kind == "punct" and tok.value == "]":
                depth -= 1
                if depth == 0:
                    return "".join(str(p) for p in parts).lower()
            elif tok.kind not in ("name", "punct"):
                self.i = start
                return None
            parts.append(tok.value)

    def type_literal(self):
        if not self.is_punct("["):
            return UNKNOWN
        name = self.read_type()
        return UNKNOWN if name is None else ("type", name)

    def typed(self):
        name = self.read_type()
        if name is None:
            return UNKNOWN
        if self.is_punct(":") and self.is_punct(":", 1):
            self.next()
            self.next()
            return self.postfix(self.static_member(name))
        return cast(name, self.unary())

    def static_member(self, type_name: str):
        member = self.next()
        if member is None or member.kind != "name":
            return UNKNOWN
        key = member.value.lower()
        if type_name in ("text.encoding", "system.text.encoding"):
            wanted = (self.peek(1) or Tok("", "")).value.lower() if self.is_punct(".") else ""
            if wanted not in ("getstring", "getbytes") or (self.peek(1) or Tok("", "")).kind != "name":
                return UNKNOWN
            self.next()
            self.next()
            args = self.arguments()
            if args is None or len(args) != 1:
                return UNKNOWN
            return _decode(key, args[0]) if wanted == "getstring" else _encode(key, args[0])
        args = self.arguments()
        return UNKNOWN if args is None else static_call(type_name, key, args)

    def arguments(self) -> list | None:
        if not self.expect("("):
            return None
        saved, self.no_comma = self.no_comma, True
        self.depth += 1
        try:
            if self.depth > MAX_DEPTH:
                return None
            args = []
            if self.expect(")"):
                return args
            args.append(self.binary(1))
            while self.expect(","):
                args.append(self.binary(1))
            return args if self.expect(")") else None
        finally:
            self.no_comma = saved
            self.depth -= 1

    def nested(self, closer: str):
        """An expression inside brackets or parentheses: commas and pipelines are back in play."""
        saved, self.no_comma = self.no_comma, False
        self.depth += 1
        try:
            if self.depth > MAX_DEPTH:
                return UNKNOWN
            value = self.pipeline()
            return value if self.expect(closer) else UNKNOWN
        finally:
            self.no_comma = saved
            self.depth -= 1

    def primary(self):
        tok = self.next()
        if tok is None:
            return UNKNOWN
        if tok.kind == "str":
            return tok.value
        if tok.kind == "dqstr":
            return expand(tok.value, self.vars, self.nesting + 1)
        if tok.kind in ("int", "float"):
            return tok.value
        if tok.kind == "var":
            name = tok.value
            lowered = name.lower()
            if lowered == "true":
                return True
            if lowered == "false":
                return False
            return lookup(self.vars, name)
        if tok.kind == "punct":
            if tok.value == "(":
                return self.nested(")")
            if tok.value == "$" and self.is_punct("("):
                self.next()
                return self.nested(")")
            if tok.value == "@" and self.is_punct("("):
                self.next()
                if self.expect(")"):
                    return []
                value = self.nested(")")
                return UNKNOWN if value is UNKNOWN else list(value) if isinstance(value, list) else [value]
        return UNKNOWN

    def postfix(self, value):
        while True:
            if value is UNKNOWN:
                return UNKNOWN
            if self.is_punct(".") and (self.peek(1) or Tok("", "")).kind == "name":
                self.next()
                name = self.next().value.lower()
                if self.is_punct("("):
                    args = self.arguments()
                    value = UNKNOWN if args is None else method(value, name, args)
                else:
                    value = self.property(value, name)
            elif self.is_punct("["):
                self.next()
                index = self.nested("]")
                value = self.index(value, index)
            else:
                return value

    @staticmethod
    def property(value, name: str):
        if isinstance(value, Hashtable):
            # A key wins over a member of the .NET type with the same name (`@{ Count = 7 }.Count` is 7: measured
            # on Windows PowerShell 5.1, also for Keys, Values and IsReadOnly).
            if name in value:
                return value[name]
            return len(value) if name == "count" else UNKNOWN      # a key that is not there is $null
        if name == "length" and isinstance(value, (list, str)) and not isinstance(value, Char):
            return len(value)
        if name == "count" and isinstance(value, list):
            return len(value)
        if name == "count" and isinstance(value, str):
            return 1
        return UNKNOWN

    @staticmethod
    def index(value, index):
        if isinstance(value, Hashtable):
            if isinstance(index, (str, int)) and not isinstance(index, bool) and index in value:
                return value[index]
            return UNKNOWN              # a key that is not there is $null
        if not isinstance(value, (str, list)) or isinstance(value, Char) or index is UNKNOWN:
            return UNKNOWN
        picks = index if isinstance(index, list) else [index]
        if not picks or any(not isinstance(p, int) or isinstance(p, bool) for p in picks):
            return UNKNOWN
        out = []
        for p in picks:
            real = p + len(value) if p < 0 else p
            if not 0 <= real < len(value):
                return UNKNOWN              # PowerShell gives $null
            out.append(Char(value[real]) if isinstance(value, str) else value[real])
        return out if isinstance(index, list) else out[0]

    def foreach(self, source):
        tok = self.next()
        if tok is None or source is UNKNOWN:
            return UNKNOWN
        if tok.kind == "punct" and tok.value == "%":
            pass
        elif tok.kind == "name" and tok.value.lower() == "foreach":
            nxt, after = self.peek(), self.peek(1)
            if nxt and nxt.kind == "op" and nxt.value == "-" and after and after.kind == "name" \
                    and after.value.lower() == "object":
                self.next()
                self.next()
        else:
            return UNKNOWN
        if not self.expect("{"):
            return UNKNOWN
        body, depth = [], 1
        while True:
            tok = self.next()
            if tok is None:
                return UNKNOWN
            if tok.kind == "punct" and tok.value == "{":
                depth += 1
            elif tok.kind == "punct" and tok.value == "}":
                depth -= 1
                if depth == 0:
                    break
            body.append(tok)
        if not body:
            return UNKNOWN
        results = []
        for item in (source if isinstance(source, list) else [source]):
            scope = dict(self.vars)
            scope["_"] = item
            value = Parser(list(body), scope, self.nesting).parse()
            if value is UNKNOWN:
                return UNKNOWN
            results.extend(value if isinstance(value, list) else [value])
            if len(results) > MAX_STRING_LEN:
                return UNKNOWN
        # A pipeline that produced one object gives that object, not an array of one.
        return results[0] if len(results) == 1 else results if results else UNKNOWN

    def apply(self, op: str, left, right):
        if op == "+":
            return add(left, right)
        if op == "-":
            return sub(left, right)
        if op == "*":
            return mul(left, right)
        if op == "/":
            return div(left, right)
        if op == "%":
            return mod(left, right)
        if op == "..":
            return make_range(left, right)
        if op == "-f":
            return format_operator(left, right)
        word = op[1:]
        if word in ("and", "or", "xor"):
            return logical(word, left, right)
        if word in ("band", "bor", "bxor", "shl", "shr"):
            return bitwise(word, left, right)
        if word == "join":
            return join(left, right)
        if word in ("as", "is", "isnot"):
            if word == "as" and isinstance(right, tuple):
                return cast(right[1], left)
            return UNKNOWN
        case_sensitive = word.startswith("c") and word[1:] in _COMPARISON_BASES
        base = word[1:] if word[:1] in _CASE_FLAGS and word[1:] in _COMPARISON_BASES else word
        if base in ("eq", "ne"):
            found = equals(left, right, case_sensitive)
            return found if found is UNKNOWN or base == "eq" else not found
        if base in ("gt", "ge", "lt", "le"):
            return order(left, right, base)
        if base in ("contains", "notcontains"):
            found = contains(left, right, case_sensitive)
            return found if found is UNKNOWN or base == "contains" else not found
        if base in ("in", "notin"):
            found = contains(right, left, case_sensitive)
            return found if found is UNKNOWN or base == "in" else not found
        if base in ("like", "notlike"):
            found = like(left, right, case_sensitive)
            return found if found is UNKNOWN or base == "like" else not found
        if base in ("match", "notmatch"):
            found = match(left, right, case_sensitive)
            return found if found is UNKNOWN or base == "match" else not found
        if base == "replace":
            return replace(left, right, case_sensitive)
        if base == "split":
            return split(left, right, case_sensitive)
        return UNKNOWN


# ---- entry points ------------------------------------------------------------------------------------

@lru_cache(maxsize=2048)
def _short_tokens(expression: str):
    return tokenize(expression)


def evaluate(expression: str, variables: dict, nesting: int = 0):
    """The value of one expression, or UNKNOWN. Every token has to be read."""
    if nesting > MAX_NESTING:
        return UNKNOWN
    # A loop asks for the same few short expressions again and again: the tokens are kept (the parser only reads them).
    tokens = _short_tokens(expression) if len(expression) <= 400 else tokenize(expression)
    if tokens is None:
        return UNKNOWN
    try:
        return Parser(tokens, variables, nesting).parse()
    except Exception:
        return UNKNOWN


_STOP_RE = re.compile(r"[`$]")


def _group_end(raw: str, open_at: int) -> int | None:
    """Index just past the `)` that closes the `(` at `open_at`, skipping quoted text."""
    depth, i, n = 0, open_at, len(raw)
    while i < n:
        c = raw[i]
        if c == "`":
            i += 2
            continue
        if c in "'\"":
            j = raw.find(c, i + 1)
            if j == -1:
                return None
            i = j + 1
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return None


def expand(raw: str, variables: dict, nesting: int = 1):
    """The text of a double-quoted string body: escapes, `$name`, `${name}` and `$( )` as PowerShell reads them.
    UNKNOWN when any part is not known (`$a.b` is `$a` then text, but `$env:x`, `$5` and `$$` are not read)."""
    out, i, n = [], 0, len(raw)
    while i < n:
        stop = _STOP_RE.search(raw, i)
        if stop is None:
            out.append(raw[i:])
            break
        if stop.start() > i:
            out.append(raw[i:stop.start()])
            i = stop.start()
        c = raw[i]
        if c == "`":
            if i + 1 >= n:
                return UNKNOWN
            out.append(_ESCAPES.get(raw[i + 1], raw[i + 1]))
            i += 2
            continue
        nxt = raw[i + 1] if i + 1 < n else ""
        if nxt == "(":
            end = _group_end(raw, i + 1)
            if end is None:
                return UNKNOWN
            piece = to_text(evaluate(raw[i + 2:end - 1], variables, nesting))
        elif nxt == "{":
            close = raw.find("}", i + 2)
            if close == -1:
                return UNKNOWN
            piece = to_text(lookup(variables, raw[i + 2:close]))
            end = close + 1
        elif nxt == "_" or nxt.isalpha():
            m = _NAME_RE.match(raw, i + 1)
            if m is None:
                return UNKNOWN              # a name that starts with a letter outside ASCII
            end = m.end()
            if raw[end:end + 1] == ":":
                return UNKNOWN
            piece = to_text(lookup(variables, m.group(0)))
        elif nxt.isdigit() or nxt in "$?^":
            return UNKNOWN
        else:
            out.append("$")
            i += 1
            continue
        if piece is UNKNOWN:
            return UNKNOWN
        out.append(piece)
        i = end
    return _cap("".join(out))
