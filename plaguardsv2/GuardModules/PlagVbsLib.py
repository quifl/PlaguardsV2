"""The values and the pure library of the bounded VBScript interpreter (PlagInterpVbs).

A value is a string, a whole number (Integer, Long and Byte are not told apart), a float (a Double), a boolean,
Empty, Null, an array, or `unknown`. Every operation here gives what the real interpreter gives, or says it does not
know:

- `UNKNOWN` comes back when an operand is unknown or when the answer depends on the machine (the decimal separator
  and the words True and False follow its language, Chr and Asc above 127 its code page, Hex of a small negative
  number whether the number was an Integer or a Long);
- `Unsupported` is raised where VBScript raises an error (a Mid at position 0, a Chr past 255, a Type mismatch,
  an Overflow): the statement did not complete in the real script, so the caller does not keep what it computed.

Numbers follow VBScript's arithmetic: a whole-number result past a Long is a Double, `/` and `^` give Doubles, `\\`
and `Mod` round their operands to Longs with banker's rounding, a boolean is -1 or 0, a numeric string used as a number
is a Double, and `And`, `Or`, `Xor`, `Eqv`, `Imp` and `Not` work on Longs (or on booleans, giving a boolean).
Nothing is executed.
"""
from __future__ import annotations

import math
import re

from . import PlagEval
from .PlagInterpCore import Unsupported

UNKNOWN = PlagEval.UNKNOWN
MAX_STRING = 200_000
MAX_ARRAY = 200_000
LONG_MIN, LONG_MAX = -(1 << 31), (1 << 31) - 1


class VbsError(Unsupported):
    """The real interpreter raises an error here (Type mismatch, Overflow, Invalid procedure call): the statement does
    not complete, and without `On Error Resume Next` the script ends. Other Unsupported means only that this reader
    cannot follow the statement."""


class _Named:
    def __init__(self, name):
        self.name = name

    def __repr__(self):
        return self.name


EMPTY = _Named("Empty")
NULL = _Named("Null")


class VbsArray(list):
    """An array. `tainted`: it was handed to code this reader does not see, so what it holds is not known."""
    tainted = False


def copy_value(value):
    """Arrays are values in VBScript: assigning one, or passing it by value, copies it."""
    if isinstance(value, VbsArray):
        copy = VbsArray(copy_value(item) for item in value)
        copy.tainted = value.tainted
        return copy
    return value


# ---- conversions --------------------------------------------------------------------------------------

_INT_RE = re.compile(r" *[+-]?\d{1,15} *")
_HEX_RE = re.compile(r" *&[hH]([0-9A-Fa-f]{1,8}) *")


def parse_number(text: str):
    """The number a string holds when it is a plain whole number (spaces round it), else None. The decimal point
    and the thousands separator follow the machine's language, so a string that has them is not read."""
    if _INT_RE.fullmatch(text):
        value = int(text)
        return value if LONG_MIN <= value <= LONG_MAX else float(value)
    return None


def _not_a_number(text: str) -> bool:
    """A string no language setting turns into a number: empty, or only letters that are not part of a number."""
    if not text.strip(" "):
        return True
    return text.isascii() and text.replace(" ", "").isalpha() and not set(text.lower()) <= set("edho")


def num(value):
    """A value as the number an arithmetic operator uses."""
    if value is UNKNOWN or value is NULL:
        return UNKNOWN
    if isinstance(value, bool):
        return -1 if value else 0
    if isinstance(value, (int, float)):
        return value
    if value is EMPTY:
        return 0
    if isinstance(value, str):
        parsed = parse_number(value)
        if parsed is None:
            if _not_a_number(value):
                raise VbsError("a string that is not a number")
            raise Unsupported("a string that may be a number in the machine's language")
        return float(parsed)                            # a string used as a number is a Double
    raise VbsError("an array where a number is needed")


def to_long(value):
    """A value rounded to a Long (banker's rounding), UNKNOWN, or Unsupported on an Overflow or a Type mismatch."""
    number = num(value)
    if number is UNKNOWN:
        return UNKNOWN
    if isinstance(number, float):
        if not math.isfinite(number):
            raise VbsError("overflow")
        number = round(number)
    if not LONG_MIN <= number <= LONG_MAX:
        raise VbsError("overflow")
    return number


def _result(number):
    """A whole-number result past a Long is a Double; a Double stays one."""
    if isinstance(number, float):
        if not math.isfinite(number):
            raise VbsError("overflow")
        return number
    if LONG_MIN <= number <= LONG_MAX:
        return number
    try:
        return float(number)
    except OverflowError:
        raise VbsError("overflow") from None


def _whole(number):
    """The whole number a number is exactly, or None."""
    if isinstance(number, float):
        return int(number) if number.is_integer() and abs(number) < 2 ** 53 else None
    return number


def _double_text(number: float):
    if not math.isfinite(number) or abs(number) >= 1e15 or not number.is_integer():
        return UNKNOWN                                  # the point and the exponent follow the machine's language
    if number == 0 and math.copysign(1.0, number) < 0:
        return UNKNOWN
    return str(int(number))


def text(value):
    """A value as the string `&` and CStr make of it."""
    if value is UNKNOWN or value is NULL:
        return UNKNOWN
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return UNKNOWN                                  # True and False are written in the machine's language
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return _double_text(value)
    if value is EMPTY:
        return ""
    raise VbsError("an array where a string is needed")


# ---- operators ----------------------------------------------------------------------------------------

def arith(op: str, a, b):
    x, y = num(a), num(b)
    if x is UNKNOWN or y is UNKNOWN:
        return UNKNOWN
    if op == "+":
        return _result(x + y)
    if op == "-":
        return _result(x - y)
    if op == "*":
        return _result(x * y)
    if op == "/":
        if y == 0:
            raise VbsError("division by zero")
        return _result(float(x) / float(y))
    if op == "^":
        base, power = _whole(x), _whole(y)
        if base is not None and power is not None and 0 <= power <= 64 and abs(base) <= LONG_MAX:
            try:
                return float(base ** power)             # always a Double
            except OverflowError:
                raise VbsError("overflow") from None
        return UNKNOWN
    i, j = to_long(x), to_long(y)
    if op == "\\":
        if j == 0:
            raise VbsError("division by zero")
        quotient = abs(i) // abs(j)
        quotient = -quotient if (i < 0) != (j < 0) else quotient
    elif op == "mod":
        if j == 0:
            raise VbsError("division by zero")
        remainder = abs(i) % abs(j)
        quotient = -remainder if i < 0 else remainder
    else:
        return UNKNOWN
    if not LONG_MIN <= quotient <= LONG_MAX:
        raise VbsError("overflow")
    return quotient


def negate(value):
    number = num(value)
    return UNKNOWN if number is UNKNOWN else _result(-number)


def concat(a, b):
    x, y = text(a), text(b)
    if x is UNKNOWN or y is UNKNOWN:
        return UNKNOWN
    joined = x + y
    return joined if len(joined) <= MAX_STRING else UNKNOWN


def _order(a, b):
    if isinstance(a, str) and isinstance(b, str):
        return (a > b) - (a < b)
    if a is EMPTY and b is EMPTY:
        return 0
    if (a is EMPTY and isinstance(b, str)) or (b is EMPTY and isinstance(a, str)):
        x, y = ("" if a is EMPTY else a), ("" if b is EMPTY else b)
        return (x > y) - (x < y)
    if isinstance(a, str) or isinstance(b, str):
        # A number and a string: a constant expression converts a numeric string, and a variable's value is never
        # converted (the number is less than the string, whatever they say): measured on cscript.
        return UNKNOWN
    x, y = num(a), num(b)
    return (x > y) - (x < y)


def compare(op: str, a, b):
    if a is UNKNOWN or b is UNKNOWN or a is NULL or b is NULL:
        return UNKNOWN
    if isinstance(a, VbsArray) or isinstance(b, VbsArray):
        raise VbsError("an array in a comparison")
    order = _order(a, b)
    if order is UNKNOWN:
        return UNKNOWN
    return {"=": order == 0, "<>": order != 0, "<": order < 0, ">": order > 0, "<=": order <= 0, ">=": order >= 0}[op]


def logic(op: str, a, b):
    if a is UNKNOWN or b is UNKNOWN or a is NULL or b is NULL:
        return UNKNOWN
    both = isinstance(a, bool) and isinstance(b, bool)
    x, y = to_long(a), to_long(b)
    result = {"and": x & y, "or": x | y, "xor": x ^ y, "eqv": ~(x ^ y), "imp": (~x) | y}[op]
    return bool(result) if both else result


def invert(value):
    if value is UNKNOWN or value is NULL:
        return UNKNOWN
    if isinstance(value, bool):
        return not value
    return ~to_long(value)


def truth(value):
    """A condition's value: True, False, or UNKNOWN."""
    if value is UNKNOWN or value is NULL:
        return UNKNOWN
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if value is EMPTY:
        return False
    if isinstance(value, str):
        parsed = parse_number(value)
        return UNKNOWN if parsed is None else parsed != 0   # "True" and "False" are read in the machine's language
    raise VbsError("an array as a condition")


# ---- the library --------------------------------------------------------------------------------------

def _check(args, low, high=None):
    if not low <= len(args) <= (low if high is None else high):
        raise VbsError("a wrong number of arguments")


def _string(value):
    return text(value)


def _compare_mode(args, index):
    """0 (binary) or 1 (text) when the call names it, else binary; None for a mode that is not known."""
    if len(args) <= index:
        return 0
    mode = to_long(args[index])
    return mode if mode in (0, 1) else None


def _fold(*strings):
    return all(s.isascii() for s in strings)


def f_len(args):
    _check(args, 1)
    value = _string(args[0])
    return UNKNOWN if value is UNKNOWN else len(value)


def f_left(args):
    _check(args, 2)
    value, count = _string(args[0]), to_long(args[1])
    if value is UNKNOWN or count is UNKNOWN:
        return UNKNOWN
    if count < 0:
        raise VbsError("a negative length")
    return value[:count]


def f_right(args):
    _check(args, 2)
    value, count = _string(args[0]), to_long(args[1])
    if value is UNKNOWN or count is UNKNOWN:
        return UNKNOWN
    if count < 0:
        raise VbsError("a negative length")
    return value[-count:] if count else ""


def f_mid(args):
    _check(args, 2, 3)
    value, start = _string(args[0]), to_long(args[1])
    length = to_long(args[2]) if len(args) == 3 else None
    if value is UNKNOWN or start is UNKNOWN or length is UNKNOWN:
        return UNKNOWN
    if start < 1 or (length is not None and length < 0):
        raise VbsError("a position or a length out of range")
    if start > len(value):
        return ""
    return value[start - 1:] if length is None else value[start - 1:start - 1 + length]


def f_instr(args):
    _check(args, 2, 4)
    args = list(args)
    start = 1
    if len(args) >= 3:
        start = to_long(args.pop(0))                    # with three or four arguments the first is the start
    haystack, needle = _string(args[0]), _string(args[1])
    mode = _compare_mode(args, 2)
    if start is UNKNOWN or haystack is UNKNOWN or needle is UNKNOWN or mode is None:
        return UNKNOWN
    if start < 1:
        raise VbsError("a start out of range")
    if mode == 1:
        if not _fold(haystack, needle):
            return UNKNOWN
        haystack, needle = haystack.lower(), needle.lower()
    if start > len(haystack) or haystack == "":
        return 0
    if needle == "":
        return start
    return haystack.find(needle, start - 1) + 1


def f_instrrev(args):
    _check(args, 2, 4)
    haystack, needle = _string(args[0]), _string(args[1])
    start = to_long(args[2]) if len(args) >= 3 else -1
    mode = _compare_mode(args, 3)
    if haystack is UNKNOWN or needle is UNKNOWN or start is UNKNOWN or mode is None or start != -1:
        return UNKNOWN
    if mode == 1:
        if not _fold(haystack, needle):
            return UNKNOWN
        haystack, needle = haystack.lower(), needle.lower()
    if haystack == "":
        return 0
    if needle == "":
        return len(haystack)
    return haystack.rfind(needle) + 1


def f_replace(args):
    _check(args, 3, 6)
    value, find, replacement = _string(args[0]), _string(args[1]), _string(args[2])
    start = to_long(args[3]) if len(args) > 3 else 1
    count = to_long(args[4]) if len(args) > 4 else -1
    mode = _compare_mode(args, 5)
    if UNKNOWN in (value, find, replacement, start, count) or mode is None:
        return UNKNOWN
    if start < 1 or count < -1:
        raise VbsError("a start or a count out of range")
    if count == 0:
        return UNKNOWN
    if start > len(value):
        return ""
    value = value[start - 1:]
    if find == "":
        return value
    if mode == 1:
        if not _fold(value, find, replacement):
            return UNKNOWN
        result = re.sub(re.escape(find), lambda _m: replacement, value, count=0 if count == -1 else count, flags=re.IGNORECASE)
    else:
        result = value.replace(find, replacement, count)
    return result if len(result) <= MAX_STRING else UNKNOWN


def f_split(args):
    _check(args, 1, 4)
    value = _string(args[0])
    delimiter = _string(args[1]) if len(args) > 1 else " "
    limit = to_long(args[2]) if len(args) > 2 else -1
    mode = _compare_mode(args, 3)
    if value is UNKNOWN or delimiter is UNKNOWN or limit is UNKNOWN or mode is None:
        return UNKNOWN
    if limit < -1:
        return UNKNOWN
    if delimiter == "":
        return VbsArray([value]) if limit == -1 else UNKNOWN    # with no delimiter, the whole string, even when empty
    if value == "" or limit == 0:
        return VbsArray()                               # nothing to split, or no part asked for
    if limit == 1:
        return VbsArray([value])
    maximum = limit - 1 if limit > 0 else -1
    if mode == 1:
        if not _fold(value, delimiter):
            return UNKNOWN
        parts = re.split(re.escape(delimiter), value, maxsplit=max(maximum, 0), flags=re.IGNORECASE)
    else:
        parts = value.split(delimiter, maximum)
    return VbsArray(parts) if len(parts) <= MAX_ARRAY else UNKNOWN


def f_join(args):
    _check(args, 1, 2)
    array = args[0]
    delimiter = _string(args[1]) if len(args) > 1 else " "
    if not isinstance(array, VbsArray):
        raise VbsError("Join of something that is not an array")
    if array.tainted or delimiter is UNKNOWN:
        return UNKNOWN
    parts = []
    for item in array:
        piece = _string(item)
        if piece is UNKNOWN:
            return UNKNOWN
        parts.append(piece)
    joined = delimiter.join(parts)
    return joined if len(joined) <= MAX_STRING else UNKNOWN


def _case(args, upper):
    _check(args, 1)
    value = _string(args[0])
    if value is UNKNOWN or not value.isascii():
        return UNKNOWN                                  # what a letter outside ASCII becomes follows the machine
    return value.upper() if upper else value.lower()


def f_ucase(args):
    return _case(args, True)


def f_lcase(args):
    return _case(args, False)


def _trim(args, left, right):
    _check(args, 1)
    value = _string(args[0])
    if value is UNKNOWN:
        return UNKNOWN
    if left:
        value = value.lstrip(" ")
    if right:
        value = value.rstrip(" ")
    return value


def f_trim(args):
    return _trim(args, True, True)


def f_ltrim(args):
    return _trim(args, True, False)


def f_rtrim(args):
    return _trim(args, False, True)


def f_space(args):
    _check(args, 1)
    count = to_long(args[0])
    if count is UNKNOWN or count > MAX_STRING:
        return UNKNOWN
    if count < 0:
        raise VbsError("a negative count")
    return " " * count


def f_string(args):
    _check(args, 2)
    count, char = to_long(args[0]), args[1]
    if count is UNKNOWN or char is UNKNOWN or count > MAX_STRING:
        return UNKNOWN
    if count < 0:
        raise VbsError("a negative count")
    if isinstance(char, str):
        if char == "":
            raise VbsError("an empty character")
        return char[0] * count
    code = to_long(char)
    return UNKNOWN if code is UNKNOWN or not 0 <= code <= 127 else chr(code) * count


def f_strreverse(args):
    _check(args, 1)
    value = _string(args[0])
    return UNKNOWN if value is UNKNOWN else value[::-1]


def f_chr(args):
    _check(args, 1)
    code = to_long(args[0])
    if code is UNKNOWN or not 0 <= code <= 127:
        return UNKNOWN                                  # past 127 it is a character of the machine's code page
    return chr(code)


def f_chrw(args):
    _check(args, 1)
    code = to_long(args[0])
    if code is UNKNOWN:
        return UNKNOWN
    if -32768 <= code < 0:
        code += 65536
    if not 0 <= code <= 0xFFFF:
        raise VbsError("a character code out of range")
    return UNKNOWN if 0xD800 <= code <= 0xDFFF else chr(code)


def f_asc(args):
    _check(args, 1)
    value = _string(args[0])
    if value is UNKNOWN:
        return UNKNOWN
    if value == "":
        raise VbsError("Asc of an empty string")
    return ord(value[0]) if ord(value[0]) < 128 else UNKNOWN


def f_ascw(args):
    _check(args, 1)
    value = _string(args[0])
    if value is UNKNOWN:
        return UNKNOWN
    if value == "":
        raise VbsError("AscW of an empty string")
    code = ord(value[0])
    return code - 65536 if code >= 0x8000 else code


def f_cstr(args):
    _check(args, 1)
    return _string(args[0])


def _hex_string(value, bits):
    """The number a `&H` string holds, for the given width (16: CInt, 32: CLng), or UNKNOWN."""
    match = _HEX_RE.fullmatch(value)
    if match is None:
        return None
    number = int(match.group(1), 16)
    if bits == 16:
        if number > 0xFFFF:
            raise VbsError("overflow")
        return number - 0x10000 if number > 0x7FFF else number
    return number if number <= LONG_MAX else UNKNOWN


def f_cint(args):
    _check(args, 1)
    value = args[0]
    if isinstance(value, str):
        hexed = _hex_string(value, 16)
        if hexed is not None:
            return hexed
    number = to_long(value)
    if number is UNKNOWN:
        return UNKNOWN
    if not -32768 <= number <= 32767:
        raise VbsError("overflow")
    return number


def f_clng(args):
    _check(args, 1)
    value = args[0]
    if isinstance(value, str):
        hexed = _hex_string(value, 32)
        if hexed is not None:
            return hexed
    return to_long(value)


def f_cbyte(args):
    _check(args, 1)
    number = to_long(args[0])
    if number is UNKNOWN:
        return UNKNOWN
    if not 0 <= number <= 255:
        raise VbsError("overflow")
    return number


def f_cdbl(args):
    _check(args, 1)
    number = num(args[0])
    return UNKNOWN if number is UNKNOWN else float(number)


def f_int(args):
    _check(args, 1)
    number = num(args[0])
    if number is UNKNOWN:
        return UNKNOWN
    return _result(math.floor(number)) if isinstance(number, float) else number


def f_fix(args):
    _check(args, 1)
    number = num(args[0])
    if number is UNKNOWN:
        return UNKNOWN
    return _result(math.trunc(number)) if isinstance(number, float) else number


def f_abs(args):
    _check(args, 1)
    number = num(args[0])
    return UNKNOWN if number is UNKNOWN else _result(abs(number))


def f_sgn(args):
    _check(args, 1)
    number = num(args[0])
    return UNKNOWN if number is UNKNOWN else (number > 0) - (number < 0)


def f_round(args):
    _check(args, 1, 2)
    if isinstance(args[0], bool) and len(args) == 1:
        return args[0]                                  # Round(True) is True: a Boolean comes back as it is
    number = num(args[0])
    digits = to_long(args[1]) if len(args) == 2 else 0
    if number is UNKNOWN or digits is UNKNOWN or digits != 0:
        return UNKNOWN
    return _result(round(number)) if isinstance(number, float) else number


def _radix(args, base):
    _check(args, 1)
    value = args[0]
    if value is UNKNOWN or isinstance(value, bool):
        return UNKNOWN
    if value is EMPTY:
        return "0"
    if isinstance(value, str):
        parsed = parse_number(value)
        if parsed is None or parsed < 0:
            return UNKNOWN
        value = float(parsed)
    number = to_long(value)
    if number is UNKNOWN:
        return UNKNOWN
    if number < 0:
        if isinstance(value, int) and number >= -32768:
            return UNKNOWN                              # an Integer or a Long: the digits tell which
        number &= 0xFFFFFFFF
    return format(number, "X" if base == 16 else "o")


def f_hex(args):
    return _radix(args, 16)


def f_oct(args):
    return _radix(args, 8)


def f_ubound(args):
    _check(args, 1, 2)
    array = args[0]
    if array is UNKNOWN:
        return UNKNOWN
    if not isinstance(array, VbsArray):
        raise VbsError("UBound of something that is not an array")
    if len(args) == 2 and to_long(args[1]) != 1:
        return UNKNOWN
    return UNKNOWN if array.tainted else len(array) - 1


def f_lbound(args):
    _check(args, 1, 2)
    if args[0] is UNKNOWN:
        return UNKNOWN
    if not isinstance(args[0], VbsArray):
        raise VbsError("LBound of something that is not an array")
    return UNKNOWN if len(args) == 2 and to_long(args[1]) != 1 else 0


def f_array(args):
    return VbsArray(copy_value(item) for item in args)


def f_isarray(args):
    _check(args, 1)
    return UNKNOWN if args[0] is UNKNOWN else isinstance(args[0], VbsArray)


def f_isempty(args):
    _check(args, 1)
    return UNKNOWN if args[0] is UNKNOWN else args[0] is EMPTY


def f_isnull(args):
    _check(args, 1)
    return UNKNOWN if args[0] is UNKNOWN else args[0] is NULL


def f_isnumeric(args):
    _check(args, 1)
    value = args[0]
    if value is UNKNOWN or value is NULL:
        return UNKNOWN
    if isinstance(value, (bool, int, float)):
        return True
    if value is EMPTY:
        return True
    if isinstance(value, VbsArray):
        return False
    if parse_number(value) is not None:
        return True
    return False if not any(c.isdigit() for c in value) and value.isascii() and value.replace(" ", "").isalpha() else UNKNOWN


def f_strcomp(args):
    _check(args, 2, 3)
    a, b = _string(args[0]), _string(args[1])
    mode = _compare_mode(args, 2)
    if a is UNKNOWN or b is UNKNOWN or mode is None:
        return UNKNOWN
    if mode == 1:
        if not _fold(a, b):
            return UNKNOWN
        a, b = a.lower(), b.lower()
    return (a > b) - (a < b)


def f_typename(args):
    _check(args, 1)
    value = args[0]
    if value is UNKNOWN:
        return UNKNOWN
    if isinstance(value, str):
        return "String"
    if isinstance(value, bool):
        return "Boolean"
    if isinstance(value, float):
        return "Double"
    if isinstance(value, VbsArray):
        return "Variant()"
    if value is EMPTY:
        return "Empty"
    if value is NULL:
        return "Null"
    return UNKNOWN


BUILTINS = {
    "len": f_len, "left": f_left, "right": f_right, "mid": f_mid, "instr": f_instr, "instrrev": f_instrrev,
    "replace": f_replace, "split": f_split, "join": f_join, "ucase": f_ucase, "lcase": f_lcase, "trim": f_trim,
    "ltrim": f_ltrim, "rtrim": f_rtrim, "space": f_space, "string": f_string, "strreverse": f_strreverse,
    "chr": f_chr, "chrw": f_chrw, "asc": f_asc, "ascw": f_ascw, "cstr": f_cstr, "cint": f_cint, "clng": f_clng,
    "cbyte": f_cbyte, "cdbl": f_cdbl, "int": f_int, "fix": f_fix, "abs": f_abs, "sgn": f_sgn, "round": f_round,
    "hex": f_hex, "oct": f_oct, "ubound": f_ubound, "lbound": f_lbound, "array": f_array, "isarray": f_isarray,
    "isempty": f_isempty, "isnull": f_isnull, "isnumeric": f_isnumeric, "strcomp": f_strcomp,
    "typename": f_typename,
}

# Functions of the language that depend on the machine, the clock or an object. They change no variable.
PURE_UNKNOWN = frozenset({
    "now", "date", "time", "timer", "rnd", "year", "month", "day", "hour", "minute", "second", "weekday",
    "dateadd", "datediff", "datepart", "dateserial", "timeserial", "datevalue", "timevalue", "cdate", "csng", "ccur",
    "cbool", "sqr", "log", "exp", "sin", "cos", "tan", "atn", "createobject", "getobject", "getref", "msgbox",
    "inputbox", "formatnumber", "formatcurrency", "formatpercent", "formatdatetime", "monthname", "weekdayname",
    "scriptengine", "scriptenginebuildversion", "scriptenginemajorversion", "scriptengineminorversion", "vartype",
    "isdate", "isobject", "filter", "lenb", "midb", "leftb", "rightb", "ascb", "chrb", "instrb", "getlocale",
    "setlocale", "loadpicture",
})

# The constants the language defines, with the values the real interpreter gives them.
CONSTANTS = {
    "vbcr": "\r", "vblf": "\n", "vbcrlf": "\r\n", "vbnewline": "\r\n", "vbtab": "\t", "vbback": "\b",
    "vbformfeed": "\f", "vbverticaltab": "\v", "vbnullchar": "\x00", "vbnullstring": "",
    "vbbinarycompare": 0, "vbtextcompare": 1, "vbtrue": -1, "vbfalse": 0,
}

# Names the host (the Windows Script Host) defines: a read of one is not an undeclared variable.
HOST_NAMES = frozenset({"wscript", "wsh", "err", "scriptengine", "window", "document", "self", "location",
                        "navigator", "top", "parent", "frames", "event", "history", "screen", "opener", "console"})

# Methods of host objects that take their arguments by value in every use this reader has met.
SAFE_METHODS = frozenset({"echo", "run", "exec", "popup", "write", "writeline", "sleep", "quit", "regwrite",
                          "regread", "expandenvironmentstrings", "sendkeys", "appactivate", "logevent"})
