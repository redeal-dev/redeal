import json

import pytest
from conftest import VECTORS

from redeal.jcs import JcsError, commitment_of, jcs_bytes, parse_strict
from redeal.verify import compute_result


def load(name):
    return json.loads((VECTORS / name).read_text())


@pytest.mark.parametrize("name", ["jcs-torture.json", "fuzz500.json"])
def test_jcs_vectors(name):
    for case in load(name)["cases"]:
        if case["ok"]:
            assert jcs_bytes(parse_strict(case["input"])).decode() == case["jcs"]
        else:
            with pytest.raises(JcsError) as exc:
                parse_strict(case["input"])
            assert exc.value.code == case["error"]


@pytest.mark.parametrize(
    "name,mech",
    [("auction_v1.json", "auction.v1"), ("settle_v1.json", "settle.v1"), ("overlap_v1.json", "overlap.v1")],
)
def test_golden_mechanisms(name, mech):
    for case in load(name)["cases"]:
        result, props = compute_result(mech, case["deal_id"], case["params"], case["parties"], case["inputs"])
        assert result == case["result"]
        assert props == case["properties"]
        for party, inp in zip(case["parties"], case["inputs"]):
            assert commitment_of(inp, "aa" * 32) == party["commitment"]


def test_flip_goldens():
    for case in load("flip_v1.json")["cases"]:
        result, props = compute_result("flip.v1", case["deal_id"], case["params"], case["parties"], case["inputs"], case["salts"])
        assert result == case["result"]
        assert props == case["properties"]
        for party, inp, salt in zip(case["parties"], case["inputs"], case["salts"]):
            assert commitment_of(inp, salt) == party["commitment"]


def test_mldsa65_kat():
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

    kat = load("mldsa65-kat.json")
    key = MLDSA65PrivateKey.from_seed_bytes(bytes.fromhex(kat["seed_hex"]))
    assert key.public_key().public_bytes_raw().hex() == kat["pubkey_hex"]
    key.public_key().verify(bytes.fromhex(kat["signature_hex"]), bytes.fromhex(kat["msg_hex"]), context=b"")


def test_escaped_quote_before_number_tokens():
    doc = r'{"a":"\"1.0+01e2","b":"\\\"-01"}'
    assert jcs_bytes(parse_strict(doc)).decode() == doc
