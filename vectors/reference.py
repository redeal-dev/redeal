"""Independent Python reference implementation for Redeal 2.0 vectors.

Written before the Rust engine. Provides the strict integer-only JSON
parser, RFC 8785 JCS serialization, commitment hash, mechanism outcomes
and FIPS 204 helpers used to generate vectors/*.json.
"""

import hashlib
import json
import struct

MAX_DEPTH = 64
I64_MIN = -(2**63)
U64_MAX = 2**64 - 1
MAX_BID = 2**62 - 1
SPKI_HEADER = bytes.fromhex(
    "308207b2300b0609608648016503040312038207a100"
)


class RefError(ValueError):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _reject_float(_text):
    raise RefError("NON_INTEGER_NUMBER")


def _reject_constant(_text):
    raise RefError("INVALID_JSON")


def _parse_int(text):
    if len(text.lstrip("-")) > 20:
        raise RefError("NON_INTEGER_NUMBER")
    value = int(text)
    if value < I64_MIN or value > U64_MAX:
        raise RefError("NON_INTEGER_NUMBER")
    return value


def _object_pairs(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise RefError("INVALID_JSON")
        obj[key] = value
    return obj


def _check_depth(value, depth=0):
    if depth > MAX_DEPTH:
        raise RefError("INVALID_JSON")
    if isinstance(value, list):
        for item in value:
            _check_depth(item, depth + 1)
    elif isinstance(value, dict):
        for item in value.values():
            _check_depth(item, depth + 1)


def _check_strings(value):
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise RefError("INVALID_JSON") from exc
    elif isinstance(value, list):
        for item in value:
            _check_strings(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            _check_strings(key)
            _check_strings(item)


_NUMBER_HINTS = ("e", "E", ".")
def _scan_numbers(text):
    """Classify non-integer numbers JSON would reject ambiguously."""
    i = 0
    in_str = False
    esc = False
    while i < len(text):
        ch = text[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            i += 1
            continue
        if ch == "+":
            raise RefError("NON_INTEGER_NUMBER")
        if "0" <= ch <= "9" or (
            ch == "-" and i + 1 < len(text) and "0" <= text[i + 1] <= "9"
        ):
            j = i + 1 if ch == "-" else i
            start = j
            while j < len(text) and "0" <= text[j] <= "9":
                j += 1
            digits = text[start:j]
            if len(digits) > 1 and digits.startswith("0"):
                raise RefError("NON_INTEGER_NUMBER")
            if j < len(text) and text[j] in _NUMBER_HINTS:
                raise RefError("NON_INTEGER_NUMBER")
            i = j
            continue
        i += 1


def parse_strict(text):
    if isinstance(text, bytes):
        try:
            text = text.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise RefError("INVALID_JSON") from exc
    _scan_numbers(text)
    try:
        value = json.loads(
            text,
            object_pairs_hook=_object_pairs,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
            parse_int=_parse_int,
        )
    except RefError:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise RefError("INVALID_JSON") from exc
    _check_depth(value)
    _check_strings(value)
    return value


_ESCAPES = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\t": "\\t",
    "\n": "\\n",
    "\f": "\\f",
    "\r": "\\r",
}


def _escape_string(text):
    out = ['"']
    for ch in text:
        if ch in _ESCAPES:
            out.append(_ESCAPES[ch])
        elif ord(ch) < 0x20:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def jcs_bytes(value):
    if value is None:
        return b"null"
    if value is True:
        return b"true"
    if value is False:
        return b"false"
    if isinstance(value, int):
        return str(value).encode()
    if isinstance(value, str):
        return _escape_string(value).encode("utf-8")
    if isinstance(value, list):
        return b"[" + b",".join(jcs_bytes(v) for v in value) + b"]"
    if isinstance(value, dict):
        keys = sorted(value, key=lambda k: k.encode("utf-16-be"))
        items = [
            _escape_string(k).encode("utf-8") + b":" + jcs_bytes(value[k])
            for k in keys
        ]
        return b"{" + b",".join(items) + b"}"
    raise RefError("INVALID_JSON")


def commitment_of(value, salt_hex):
    digest = hashlib.sha256(jcs_bytes(value) + bytes.fromhex(salt_hex))
    return "sha256:" + digest.hexdigest()


def _sha(data):
    return hashlib.sha256(data).digest()


def auction_result(deal_id, params, parties, inputs):
    active = list(range(len(inputs)))
    bound = params.get("bound")
    qualifying = []
    for i in active:
        bid = inputs[i]["bid"]
        if bound is None or (params["direction"] == "reverse" and bid <= bound) or (params["direction"] == "forward" and bid >= bound):
            qualifying.append(i)
    result = {
        "method": "sealed_auction",
        "direction": params["direction"],
        "outcome": "no_award",
        "winner": None,
        "winner_index": None,
        "price": None,
        "unit": params["unit"],
        "min_commits": params.get("min_commits", 2),
        "bid_count": len(inputs),
        "qualifying_count": len(qualifying),
    }
    if bound is not None:
        result["bound"] = bound
    if qualifying:
        if params["direction"] == "reverse":
            best = min(inputs[i]["bid"] for i in qualifying)
        else:
            best = max(inputs[i]["bid"] for i in qualifying)
        tied = [i for i in qualifying if inputs[i]["bid"] == best]
        winner = tied[0]
        if len(tied) > 1:
            c_all = ":".join(p["commitment"] for p in parties)
            best_score = None
            for i in tied:
                pre = (
                    f"redeal/tie:{deal_id}:{c_all}:{parties[i].get('index', i)}:"
                    f"{parties[i]['commitment']}"
                ).encode()
                score = _sha(pre)
                if best_score is None or score < best_score:
                    best_score = score
                    winner = i
        result["outcome"] = "awarded"
        result["winner"] = parties[winner]["label"]
        result["winner_index"] = parties[winner].get("index", winner)
        result["price"] = best
    return result, ["sealed_bidding"]


def settle_result(deal_id, params, parties, inputs):
    buyer, seller = inputs[0]["bound"], inputs[1]["bound"]
    if buyer < seller:
        outcome, price = "no_deal", None
    else:
        total = buyer + seller
        price = total // 2
        if total % 2 == 1:
            pre = (
                f"redeal/settle-round:{deal_id}:"
                f"{parties[0]['commitment']}:{parties[1]['commitment']}"
            ).encode()
            price += _sha(pre)[0] & 1
        outcome = "settled"
    result = {
        "method": "double_blind_midpoint",
        "outcome": outcome,
        "price": price,
        "unit": params["unit"],
    }
    props = ["sealed_offers", "individual_rationality", "budget_balance"]
    return result, props


def flip_entropy(deal_id, nonces_hex):
    pre = b"redeal/flip-entropy:" + deal_id.encode()
    for nonce in nonces_hex:
        raw = bytes.fromhex(nonce)
        pre += struct.pack(">H", len(raw)) + raw
    return _sha(pre)


def flip_result(deal_id, params, parties, inputs, salts):
    candidates = sorted(
        params["candidates"], key=lambda s: s.encode("utf-8")
    )
    pick = params.get("pick", 1)
    nonces = [inp["nonce"] for inp in inputs]
    entropy = flip_entropy(deal_id, nonces)
    arr = list(candidates)
    m = len(arr)
    for k in range(min(pick, m - 1)):
        digest = _sha(
            b"redeal/flip-step:" + entropy + b":" + str(k).encode()
        )
        rem = 0
        for byte in digest:
            rem = (rem * 256 + byte) % (m - k)
        arr[k], arr[k + rem] = arr[k + rem], arr[k]
    selected = arr[:pick]
    reveals = [
        {"index": i, "nonce": nonces[i], "salt": salts[i]}
        for i in range(len(inputs))
    ]
    result = {
        "method": "fisher_yates_sha256",
        "winner": selected[0],
        "selected": selected,
        "candidates": candidates,
        "pick": pick,
        "entropy": "sha256:" + entropy.hex(),
        "reveals": reveals,
    }
    return result, ["verifiability", "commit_reveal_randomness"]


def overlap_result(deal_id, params, parties, inputs):
    tags0 = set(inputs[0]["tags"])
    tags1 = set(inputs[1]["tags"])
    matched = sorted(tags0 & tags1)
    mode = params["mode"]
    result = {
        "method": "sealed_overlap",
        "mode": mode,
        "max_items": params["max_items"],
        "overlap": bool(matched),
    }
    if mode == "count":
        result["overlap_count"] = len(matched)
    elif mode == "tags":
        result["overlap_count"] = len(matched)
        result["matched_tags"] = matched
    return result, ["sealed_sets"]


def external_mu(pk_raw, msg):
    inner = hashlib.shake_256(pk_raw).digest(64)
    return hashlib.shake_256(inner + b"\x00\x00" + msg).digest(64)
