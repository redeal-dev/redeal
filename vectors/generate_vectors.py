"""Generate vectors/*.json from reference.py. Run once; outputs freeze."""

import json
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from reference import (  # noqa: E402
    RefError,
    auction_result,
    commitment_of,
    flip_result,
    jcs_bytes,
    overlap_result,
    parse_strict,
    settle_result,
)

HERE = os.path.dirname(os.path.abspath(__file__))
DEAL = "d_" + "41" * 32 if False else (
    "d_41c9e072ab1388f01234567890abcdef41c9e072ab1388f01234567890abcdef"
)
SALT = "aa" * 32


def write(name, data):
    path = os.path.join(HERE, name)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=1, sort_keys=False)
        fh.write("\n")
    print("wrote", name)


def parties_with(labels, inputs, salts=None):
    salts = salts or [SALT] * len(inputs)
    out = []
    for i, (label, inp) in enumerate(zip(labels, inputs)):
        out.append({
            "index": i,
            "label": label,
            "commitment": commitment_of(inp, salts[i]),
        })
    return out


def gen_auction():
    cases = []

    def case(name, params, labels, bids):
        inputs = [{"bid": b} for b in bids]
        parties = parties_with(labels, inputs)
        norm = dict(params)
        norm.setdefault("min_commits", 2)
        result, props = auction_result(DEAL, norm, parties, inputs)
        cases.append({
            "name": name, "deal_id": DEAL, "params": norm,
            "parties": parties, "inputs": inputs,
            "result": result, "properties": props,
        })

    case("reverse_awarded", {"direction": "reverse", "unit": "USD_CENTS",
         "bound": 500000}, ["vendor_a", "vendor_b", "vendor_c"],
         [420000, 380000, 450000])
    case("forward_awarded", {"direction": "forward", "unit": "USD"},
         ["a", "b"], [100, 250])
    case("no_award_bound", {"direction": "reverse", "unit": "USD_CENTS",
         "bound": 100}, ["a", "b"], [200, 300])
    case("tie_break", {"direction": "reverse", "unit": "USD"},
         ["a", "b", "c"], [100, 100, 150])
    case("max_bid", {"direction": "forward", "unit": "USD_CENTS"},
         ["a", "b"], [2**62 - 1, 5])
    case("zero_bid", {"direction": "reverse", "unit": "USD"},
         ["a", "b"], [0, 0])
    write("auction_v1.json", {"cases": cases})


def gen_settle():
    cases = []

    def case(name, buyer, seller):
        inputs = [{"bound": buyer}, {"bound": seller}]
        parties = parties_with(["buyer_co", "seller_co"], inputs)
        parties[0]["role"] = "buyer"
        parties[1]["role"] = "seller"
        params = {"unit": "USD_CENTS"}
        result, props = settle_result(DEAL, params, parties, inputs)
        cases.append({
            "name": name, "deal_id": DEAL, "params": params,
            "parties": parties, "inputs": inputs,
            "result": result, "properties": props,
        })

    case("settled_even", 1000, 600)
    case("settled_odd_rounding", 1001, 600)
    case("settled_equal", 500, 500)
    case("no_deal", 400, 600)
    write("settle_v1.json", {"cases": cases})


def gen_flip():
    cases = []

    def case(name, params, labels, nonces):
        inputs = [{"nonce": n} for n in nonces]
        salts = ["bb" * 32] * len(nonces)
        parties = parties_with(labels, inputs, salts)
        norm = dict(params)
        norm["candidates"] = sorted(
            norm.get("candidates", labels),
            key=lambda s: s.encode("utf-8"))
        norm.setdefault("pick", 1)
        result, props = flip_result(DEAL, norm, parties, inputs, salts)
        cases.append({
            "name": name, "deal_id": DEAL, "params": norm,
            "parties": parties, "inputs": inputs, "salts": salts,
            "result": result, "properties": props,
        })

    case("default_pick1", {}, ["alice", "bob"],
         ["11" * 32, "22" * 32])
    case("pick2_custom", {"candidates": ["zoe", "amy", "max"], "pick": 2},
         ["amy", "max", "zoe"], ["aa" * 16, "bb" * 20, "cc" * 32])
    write("flip_v1.json", {"cases": cases})


def gen_overlap():
    cases = []

    def tag(n):
        return f"{n:064x}"

    def case(name, params, tags0, tags1):
        inputs = [{"tags": tags0}, {"tags": tags1}]
        parties = parties_with(["party_a", "party_b"], inputs)
        result, props = overlap_result(DEAL, params, parties, inputs)
        cases.append({
            "name": name, "deal_id": DEAL, "params": params,
            "parties": parties, "inputs": inputs,
            "result": result, "properties": props,
        })

    t1, t2, t3, t4 = tag(1), tag(2), tag(3), tag(4)
    case("exists_match", {"mode": "exists", "max_items": 10},
         [t1, t2], [t2, t3])
    case("exists_disjoint", {"mode": "exists", "max_items": 10},
         [t1, t3], [t2, t4])
    case("count_zero", {"mode": "count", "max_items": 10},
         [t1], [t2])
    case("count_partial", {"mode": "count", "max_items": 10},
         [t1, t2, t3], [t2, t3, t4])
    case("count_full", {"mode": "count", "max_items": 10},
         [t1, t2], [t1, t2])
    case("tags_empty_both", {"mode": "tags", "max_items": 10},
         [], [])
    case("tags_empty_one", {"mode": "tags", "max_items": 10},
         [t1, t2], [])
    case("tags_partial", {"mode": "tags", "max_items": 10},
         [t1, t2, t4], [t2, t3, t4])
    big_a = [tag(i) for i in range(1, 1001)]
    big_b = [tag(i) for i in range(501, 1501)]
    case("tags_max_1000", {"mode": "tags", "max_items": 1000}, big_a, big_b)
    write("overlap_v1.json", {"cases": cases})


def torture_cases():
    raw = [
        ('{"b":2,"a":1}', True, '{"a":1,"b":2}'),
        ("-0", True, "0"),
        ("0", True, "0"),
        ("9007199254740993", True, "9007199254740993"),
        ("4611686018427387903", True, "4611686018427387903"),
        ("-9223372036854775808", True, "-9223372036854775808"),
        ("18446744073709551615", True, "18446744073709551615"),
        ("18446744073709551616", False, "NON_INTEGER_NUMBER"),
        ("-9223372036854775809", False, "NON_INTEGER_NUMBER"),
        ("1e0", False, "NON_INTEGER_NUMBER"),
        ("1.0", False, "NON_INTEGER_NUMBER"),
        ("-0.0", False, "NON_INTEGER_NUMBER"),
        ("01", False, "NON_INTEGER_NUMBER"),
        ("-01", False, "NON_INTEGER_NUMBER"),
        ("+1", False, "NON_INTEGER_NUMBER"),
        ("1.", False, "NON_INTEGER_NUMBER"),
        ('{"a":1,"\\u0061":2}', False, "INVALID_JSON"),
        ('"\\uD800"', False, "INVALID_JSON"),
        ('"\\uDC00"', False, "INVALID_JSON"),
        ('"\\uD83D\\uDE00"', True, '"\U0001F600"'),
        ('"\\uFFFD"', True, '"\uFFFD"'),
        ('{"__proto__":1,"constructor":2}', True,
         '{"__proto__":1,"constructor":2}'),
        ("True", False, "INVALID_JSON"),
        ("true", True, "true"),
        ("false", True, "false"),
        ("null", True, "null"),
        ('"\\/"', True, '"/"'),
        ('"\\b\\t\\n\\f\\r\\"\\\\"', True, '"\\b\\t\\n\\f\\r\\"\\\\"'),
        ('"\\u0000\\u001f"', True, '"\\u0000\\u001f"'),
        ('{"\\uFFFD":1,"\\uD800\\uDC00":2}', True,
         '{"\U00010000":2,"\uFFFD":1}'),
        ('{"\\u20ac":9,"\\uffff":8,"\\ud800\\udc00":7}', True,
         '{"\u20ac":9,"\U00010000":7,"\uffff":8}'),
        ('[1,\u00A0 2]', False, "INVALID_JSON"),
        ("1 2", False, "INVALID_JSON"),
        ("", False, "INVALID_JSON"),
        ("[1,]", False, "INVALID_JSON"),
        ("{'a':1}", False, "INVALID_JSON"),
        ("NaN", False, "INVALID_JSON"),
        ('["x\ty"]', False, "INVALID_JSON"),
        ('{"a":{"b":[1,2,{"c":null}]}}', True,
         '{"a":{"b":[1,2,{"c":null}]}}'),
        ('  {  "a"  :  1  }  ', True, '{"a":1}'),
        ("[" * 64 + "1" + "]" * 64, True, "[" * 64 + "1" + "]" * 64),
        ("[" * 65 + "1" + "]" * 65, False, "INVALID_JSON"),
        ('"\\u0041\\u00e9"', True, '"A\u00e9"'),
        ("-9223372036854775808", True, "-9223372036854775808"),
        ('{"":0}', True, '{"":0}'),
        ('"\\x41"', False, "INVALID_JSON"),
        ('"unterminated', False, "INVALID_JSON"),
        ("[9223372036854775808]", True, "[9223372036854775808]"),
    ]
    cases = []
    for text, ok, expected in raw:
        entry = {"input": text, "ok": ok}
        if ok:
            entry["jcs"] = expected
            got = jcs_bytes(parse_strict(text)).decode("utf-8")
            assert got == expected, (text, got, expected)
        else:
            entry["error"] = expected
            try:
                parse_strict(text)
            except RefError as exc:
                assert exc.code == expected, (text, exc.code, expected)
            else:
                raise AssertionError(f"expected failure: {text!r}")
        cases.append(entry)
    write("jcs-torture.json", {"cases": cases})


def gen_kat():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.mldsa import (
        MLDSA65PrivateKey,
    )

    seed = bytes(range(32))
    key = MLDSA65PrivateKey.from_seed_bytes(seed)
    pub_raw = key.public_key().public_bytes_raw()
    spki = key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)
    assert len(pub_raw) == 1952 and len(spki) == 1974
    msg = jcs_bytes({"deal_id": DEAL, "outcome": "COMPUTED",
                     "cert_version": "2"})
    sig = key.sign(msg, context=b"")
    assert len(sig) == 3309
    key.public_key().verify(sig, msg, context=b"")
    write("mldsa65-kat.json", {
        "seed_hex": seed.hex(),
        "pubkey_hex": pub_raw.hex(),
        "spki_der_hex": spki.hex(),
        "msg_hex": msg.hex(),
        "signature_hex": sig.hex(),
        "spki_header_hex":
            "308207b2300b0609608648016503040312038207a100",
        "spki_mutations": [
            {"name": "header_byte0_flip", "byte_index": 0, "xor": 1},
            {"name": "header_oid_flip", "byte_index": 10, "xor": 255},
            {"name": "truncated", "truncate_to": 1000},
            {"name": "appended", "append_byte": 0},
        ],
    })


def gen_fuzz():
    rng = random.Random(20261213)
    words = ["a", "b", "x_y", "vendor", "é", "＀", ""]
    cases = []

    def rand_value(depth):
        choices = ["int", "str", "bool", "null"]
        if depth < 4:
            choices += ["list", "dict"]
        kind = rng.choice(choices)
        if kind == "int":
            return rng.choice([
                0, 1, -1, rng.randint(-10**6, 10**6),
                2**62 - 1, -(2**63), 2**64 - 1,
            ])
        if kind == "str":
            return rng.choice(words + ["hello", 'q"z', "tab\t", "\\"])
        if kind == "bool":
            return rng.choice([True, False])
        if kind == "null":
            return None
        if kind == "list":
            return [rand_value(depth + 1) for _ in range(rng.randint(0, 4))]
        keys = rng.sample(["a", "b", "c", "key", "é"], rng.randint(0, 3))
        return {k: rand_value(depth + 1) for k in keys}

    for i in range(500):
        if i % 5 == 4:
            text = rng.choice([
                "01", "1.5", "{bad}", "[1,", '"\\uD800"', "+7", "1e3",
                '{"a":1,"a":2}', "", "tru", "[}", "99999999999999999999",
            ])
        else:
            text = jcs_bytes(rand_value(0)).decode("utf-8")
            if rng.random() < 0.3:
                text = "  " + text + "\n"
        entry = {"input": text}
        try:
            entry["ok"] = True
            entry["jcs"] = jcs_bytes(parse_strict(text)).decode("utf-8")
        except RefError as exc:
            entry["ok"] = False
            entry["error"] = exc.code
        cases.append(entry)
    write("fuzz500.json", {"cases": cases})


if __name__ == "__main__":
    gen_auction()
    gen_settle()
    gen_flip()
    gen_overlap()
    torture_cases()
    gen_kat()
    gen_fuzz()
