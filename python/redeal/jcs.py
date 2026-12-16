"""Strict integer-only JSON parser and RFC 8785 JCS (spec 3.1)."""

import hashlib
import itertools
import json
import re

MAX_DEPTH = 64
I64_MIN = -(2**63)
U64_MAX = 2**64 - 1
MAX_BID = 2**62 - 1
_HEX = re.compile(r"\A[0-9a-f]+\Z")


class JcsError(ValueError):
    def __init__(self, code, message=None):
        super().__init__(message or code)
        self.code = code


def _err(code):
    raise JcsError(code)


def _int(text):
    if len(text.lstrip("-")) > 20 or not I64_MIN <= (v := int(text)) <= U64_MAX:
        raise JcsError("NON_INTEGER_NUMBER")
    return v


def _pairs(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise JcsError("INVALID_JSON")
        obj[key] = value
    return obj


def validate_value(root, err=JcsError):
    stack = [(root, 0)]
    while stack:
        v, depth = stack.pop()
        if depth > MAX_DEPTH:
            raise err("too deep" if err is ValueError else "INVALID_JSON")
        if type(v) is int:
            if not I64_MIN <= v <= U64_MAX:
                raise err("bad int" if err is ValueError else "NON_INTEGER_NUMBER")
        elif isinstance(v, str):
            try:
                v.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise err("INVALID_JSON") from exc
        elif isinstance(v, list):
            stack.extend((x, depth + 1) for x in v)
        elif isinstance(v, dict):
            for k, x in v.items():
                if not isinstance(k, str):
                    raise err("INVALID_JSON")
                stack.extend(((k, depth + 1), (x, depth + 1)))
        elif v is not None and type(v) is not bool:
            raise err("bad value" if err is ValueError else "INVALID_JSON")


def _scan(text):
    i, in_str, esc, n = 0, False, False, len(text)
    while i < n:
        ch = text[i]
        if in_str:
            in_str, esc = (True, False) if esc else (ch != '"', ch == "\\")
            i += 1
        elif ch == '"':
            in_str, i = True, i + 1
        elif ch == "+":
            raise JcsError("NON_INTEGER_NUMBER")
        elif "0" <= ch <= "9" or (ch == "-" and i + 1 < n and "0" <= text[i + 1] <= "9"):
            j = start = i + 1 if ch == "-" else i
            while j < n and "0" <= text[j] <= "9":
                j += 1
            if (j - start > 1 and text[start] == "0") or (j < n and text[j] in "eE."):
                raise JcsError("NON_INTEGER_NUMBER")
            i = j
        else:
            i += 1


def parse_strict(text):
    try:
        if isinstance(text, bytes):
            text = text.decode("utf-8")
        if not isinstance(text, str):
            raise JcsError("INVALID_JSON")
        _scan(text)
        value = json.loads(
            text,
            object_pairs_hook=_pairs,
            parse_float=lambda _: _err("NON_INTEGER_NUMBER"),
            parse_constant=lambda _: _err("INVALID_JSON"),
            parse_int=_int,
        )
    except JcsError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise JcsError("INVALID_JSON") from exc
    validate_value(value)
    return value


_ESC = dict(zip('"\\' + "\b\t\n\f\r", ('\\"', "\\\\", "\\b", "\\t", "\\n", "\\f", "\\r")))


def _jstr(text):
    g = _ESC.get
    try:
        return ('"' + "".join(g(c) or (f"\\u{ord(c):04x}" if ord(c) < 32 else c) for c in text) + '"').encode("utf-8")
    except (UnicodeEncodeError, AttributeError) as exc:
        raise JcsError("INVALID_JSON") from exc


def jcs_bytes(value):
    if value is None:
        return b"null"
    if type(value) is bool:
        return b"true" if value else b"false"
    if isinstance(value, float) or (type(value) is int and not I64_MIN <= value <= U64_MAX):
        raise JcsError("NON_INTEGER_NUMBER")
    if isinstance(value, int):
        return str(value).encode()
    if isinstance(value, str):
        return _jstr(value)
    if isinstance(value, list):
        return b"[" + b",".join(jcs_bytes(v) for v in value) + b"]"
    if isinstance(value, dict):
        if any(not isinstance(k, str) for k in value):
            raise JcsError("INVALID_JSON")
        try:
            keys = sorted(value, key=lambda k: k.encode("utf-16-be"))
        except UnicodeEncodeError as exc:
            raise JcsError("INVALID_JSON") from exc
        return b"{" + b",".join(_jstr(k) + b":" + jcs_bytes(value[k]) for k in keys) + b"}"
    raise JcsError("INVALID_JSON")


def is_lower_hex(value, min_bytes=0, max_bytes=None):
    if not isinstance(value, str) or not _HEX.match(value) or len(value) % 2:
        return False
    return min_bytes <= len(value) // 2 and (max_bytes is None or len(value) // 2 <= max_bytes)


def validate_salt(salt):
    if not is_lower_hex(salt, 16, 64):
        raise ValueError("salt must be lowercase hex encoding 16..64 bytes")
    return salt


def validate_overlap_input(value, max_items):
    if type(max_items) is not int or not 1 <= max_items <= 1000:
        raise ValueError("max_items must be an integer in 1..1000")
    if not isinstance(value, dict) or set(value) != {"tags"}:
        raise ValueError("overlap.v1 input must be exactly {tags}")
    tags = value["tags"]
    if not isinstance(tags, list) or len(tags) > max_items:
        raise ValueError(f"tags must be a list of at most {max_items} items")
    if not all(is_lower_hex(t, 32, 32) for t in tags):
        raise ValueError("each tag must be 64 lowercase hex chars")
    if any(a >= b for a, b in itertools.pairwise(tags)):
        raise ValueError("tags must be strictly ascending and unique")
    return value


def commitment_of(value, salt_hex):
    validate_salt(salt_hex)
    digest = hashlib.sha256(jcs_bytes(value) + bytes.fromhex(salt_hex)).hexdigest()
    return "sha256:" + digest
