"""Independent serializer for BESA V1's ECMAScript JSON canonical subset."""

import json
import math
from decimal import Decimal


def number(value):
    try:
        value = float(value)
    except OverflowError as error:
        raise ValueError("non-finite number") from error
    if not math.isfinite(value):
        raise ValueError("non-finite number")
    if value == 0:
        return "0"
    sign = "-" if value < 0 else ""
    value = abs(value)
    # Python and ECMAScript both select a shortest round-tripping decimal;
    # their fixed/exponential display thresholds differ.
    decimal = Decimal(repr(value))
    digits = "".join(map(str, decimal.as_tuple().digits))
    exponent = decimal.as_tuple().exponent
    while digits.endswith("0"):
        digits = digits[:-1]
        exponent += 1
    point = len(digits) + exponent
    if 1e-6 <= value < 1e21:
        if point <= 0:
            return sign + "0." + "0" * -point + digits
        if point >= len(digits):
            return sign + digits + "0" * (point - len(digits))
        return sign + digits[:point] + "." + digits[point:]
    power = point - 1
    return sign + digits[0] + ("." + digits[1:] if len(digits) > 1 else "") + "e" + ("+" if power >= 0 else "") + str(power)


def key_order(key):
    if key.isascii() and key.isdigit() and (key == "0" or not key.startswith("0")) and len(key) <= 10:
        index = int(key)
        if index < 2**32 - 1:
            return (0, index)
    return (1, key.encode("utf-16-be", "surrogatepass"))


def canonical(value):
    nodes = 0

    def encode(item, depth):
        nonlocal nodes
        nodes += 1
        if depth > 64 or nodes > 100000:
            raise ValueError("canonical bounds exceeded")
        if item is None or type(item) is bool:
            return json.dumps(item)
        if type(item) in (int, float):
            return number(item)
        if type(item) is str:
            item.encode("utf-8", "strict")
            return json.dumps(item, ensure_ascii=False, separators=(",", ":"))
        if type(item) is list:
            return "[" + ",".join(encode(child, depth + 1) for child in item) + "]"
        if type(item) is dict and all(type(key) is str for key in item):
            return "{" + ",".join(string_key(key) + ":" + encode(item[key], depth + 1)
                                  for key in sorted(item, key=key_order)) + "}"
        raise ValueError("not a JSON value")

    result = encode(value, 0).encode("utf-8")
    if len(result) > 1048576:
        raise ValueError("canonical byte limit exceeded")
    return result


def string_key(key):
    key.encode("utf-8", "strict")
    return json.dumps(key, ensure_ascii=False)


def parse(raw):
    if len(raw) > 1048576:
        raise ValueError("input byte limit exceeded")

    def pairs(items):
        result = dict(items)
        if len(result) != len(items):
            raise ValueError("duplicate key")
        return result

    def numeric(token):
        value = float(token)
        if not math.isfinite(value) or Decimal(token) != Decimal(number(value)):
            raise ValueError("number loses meaning in binary64 serialization")
        return int(value) if value.is_integer() and abs(value) <= 2**53 - 1 else value

    def invalid(_):
        raise ValueError("invalid JSON constant")

    try:
        value = json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=pairs,
                           parse_int=numeric, parse_float=numeric, parse_constant=invalid)
        canonical(value)
        return value
    except (RecursionError, ArithmeticError, UnicodeError) as error:
        raise ValueError("invalid canonical JSON") from error
