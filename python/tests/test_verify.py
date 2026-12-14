import copy
import json

import pytest
from conftest import VECTORS
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from redeal.client import SealReceipt
from redeal.jcs import jcs_bytes
from redeal.verify import verify_certificate, verify_commitments

KEY = MLDSA65PrivateKey.from_seed_bytes(bytes(range(32)))
PUB = "mldsa65:" + KEY.public_key().public_bytes_raw().hex()
SALT = "aa" * 32


def load(name):
    return json.loads((VECTORS / name).read_text())


def sign(cert):
    cert = {k: v for k, v in cert.items() if k != "signature"}
    sig = KEY.sign(jcs_bytes(cert), context=b"")
    return dict(cert, signature="mldsa65:" + sig.hex())


def auction_cert():
    case = load("auction_v1.json")["cases"][0]
    cert = {
        "cert_version": "2",
        "cert_id": "c_" + "12" * 32,
        "deal_id": case["deal_id"],
        "outcome": "COMPUTED",
        "mechanism": "auction.v1",
        "terms_hash": "sha256:" + "11" * 32,
        "parties": case["parties"],
        "result": case["result"],
        "properties": case["properties"],
        "timing": {"created_at": 100, "commits_closed_at": 200, "reveals_closed_at": 300, "computed_at": 300},
    }
    return sign(cert), case


def flip_cert():
    case = load("flip_v1.json")["cases"][0]
    cert = {
        "cert_version": "2",
        "cert_id": "c_" + "34" * 32,
        "deal_id": case["deal_id"],
        "outcome": "COMPUTED",
        "mechanism": "flip.v1",
        "parties": case["parties"],
        "result": case["result"],
        "properties": case["properties"],
        "timing": {"created_at": 100, "commits_closed_at": 200, "reveals_closed_at": 300, "computed_at": 300},
    }
    return sign(cert), case


def void_cert():
    _, case = auction_cert()
    parties = [dict(p) for p in case["parties"][:2]]
    parties.append({"index": 2, "label": "vendor_c", "did_not_bid": True})
    cert = {
        "cert_version": "2",
        "cert_id": "c_" + "56" * 32,
        "deal_id": case["deal_id"],
        "outcome": "VOID",
        "mechanism": "auction.v1",
        "parties": parties,
        "result": None,
        "void_flakers": [{"index": 1, "label": "vendor_b", "commitment": parties[1]["commitment"]}],
        "properties": [],
        "timing": {"created_at": 100, "commits_closed_at": 200, "computed_at": 900},
    }
    return sign(cert), case


def test_verify_auction_and_replay():
    cert, case = auction_cert()
    assert verify_certificate(cert, pubkeys=[PUB]) is True
    assert verify_certificate(jcs_bytes(cert).decode(), pubkeys=[PUB]) is True
    reveals = [{"index": i, "input": inp, "salt": SALT} for i, inp in enumerate(case["inputs"])]
    assert verify_certificate(cert, pubkeys=[PUB], reveals=reveals) is True
    receipts = [
        SealReceipt(case["deal_id"], i, "it_x", p["commitment"], inp, SALT)
        for i, (p, inp) in enumerate(zip(case["parties"], case["inputs"]))
    ]
    assert verify_certificate(cert, pubkeys=[PUB], reveals=receipts) is True


def test_verify_tamper_and_resigned_mismatch():
    cert, case = auction_cert()
    bad = copy.deepcopy(cert)
    bad["result"]["price"] += 1
    with pytest.raises(ValueError):
        verify_certificate(bad, pubkeys=[PUB])
    reveals = [{"index": i, "input": inp, "salt": SALT} for i, inp in enumerate(case["inputs"])]
    with pytest.raises(ValueError):
        verify_certificate(sign(bad), pubkeys=[PUB], reveals=reveals)


def test_verify_bool_timing_and_float_rejected():
    cert, _ = auction_cert()
    bad = copy.deepcopy(cert)
    bad["timing"]["created_at"] = True
    with pytest.raises(ValueError):
        verify_certificate(sign(bad), pubkeys=[PUB])
    bad2 = copy.deepcopy(cert)
    bad2["timing"]["created_at"] = 1.5
    with pytest.raises(ValueError):
        verify_certificate(bad2, pubkeys=[PUB])


def test_verify_duplicate_pubkey_rejected():
    cert, _ = auction_cert()
    with pytest.raises(ValueError):
        verify_certificate(cert, pubkeys=[PUB, PUB])
    with pytest.raises(ValueError):
        verify_certificate(cert, pubkeys=[])


def test_verify_flip_auto_and_nonce_tamper():
    cert, _ = flip_cert()
    assert verify_certificate(cert, pubkeys=[PUB]) is True
    bad = copy.deepcopy(cert)
    bad["result"]["reveals"][0]["nonce"] = "ff" * 32
    with pytest.raises(ValueError):
        verify_certificate(sign(bad), pubkeys=[PUB])
    bad2 = copy.deepcopy(cert)
    bad2["result"]["selected"] = ["bob"]
    bad2["result"]["winner"] = "bob"
    with pytest.raises(ValueError):
        verify_certificate(sign(bad2), pubkeys=[PUB])


def test_verify_flip_candidate_structure_rejected():
    cert, _ = flip_cert()
    for mutate in (
        lambda r: r.__setitem__("candidates", r["candidates"] + ["x"] * 127),
        lambda r: r.__setitem__("candidates", ["a", "b\u0007"]),
        lambda r: r.__setitem__("candidates", ["a", "b" * 33]),
        lambda r: r.__setitem__("candidates", ["a", "b\u200b"]),
    ):
        bad = copy.deepcopy(cert)
        mutate(bad["result"])
        with pytest.raises(ValueError):
            verify_certificate(sign(bad), pubkeys=[PUB])


def test_verify_replay_duplicate_rejected():
    cert, case = auction_cert()
    one = {"index": 0, "input": case["inputs"][0], "salt": SALT}
    with pytest.raises(ValueError):
        verify_certificate(
            cert,
            pubkeys=[PUB],
            reveals=[
                one,
                dict(one),
                {"index": 1, "input": case["inputs"][1], "salt": SALT},
                {"index": 2, "input": case["inputs"][2], "salt": SALT},
            ],
        )


def test_void_verify_and_commitments_partial():
    cert, case = void_cert()
    assert verify_certificate(cert, pubkeys=[PUB]) is True
    reveal0 = {"index": 0, "input": case["inputs"][0], "salt": SALT}
    with pytest.raises(ValueError):
        verify_certificate(cert, pubkeys=[PUB], reveals=[reveal0])
    assert verify_commitments(cert, [reveal0]) is True
    assert verify_commitments(cert, [reveal0], pubkeys=[PUB]) is True
    with pytest.raises(ValueError):
        verify_commitments(cert, [reveal0, dict(reveal0)])
    with pytest.raises(ValueError):
        verify_commitments(cert, [{"index": 2, "input": case["inputs"][2], "salt": SALT}])


def test_settle_replay():
    case = load("settle_v1.json")["cases"][1]
    cert = {
        "cert_version": "2",
        "cert_id": "c_" + "78" * 32,
        "deal_id": case["deal_id"],
        "outcome": "COMPUTED",
        "mechanism": "settle.v1",
        "parties": case["parties"],
        "result": case["result"],
        "properties": case["properties"],
        "timing": {"created_at": 1, "commits_closed_at": 2, "reveals_closed_at": 3, "computed_at": 3},
    }
    cert = sign(cert)
    reveals = [{"party_index": i, "input": inp, "salt": SALT} for i, inp in enumerate(case["inputs"])]
    assert verify_certificate(cert, pubkeys=[PUB], reveals=reveals) is True


def test_verify_strictness_and_nbsp_flip():
    from redeal.jcs import commitment_of, is_lower_hex

    assert is_lower_hex("ab" * 31 + "a\n", 32, 32) is False
    cert, _ = auction_cert()
    for mutate in (
        lambda c: c.__setitem__("cert_id", "bad"),
        lambda c: c.__setitem__("void_flakers", []),
        lambda c: c.__setitem__("timing", {"created_at": 500, "commits_closed_at": 100, "reveals_closed_at": 600, "computed_at": 600}),
    ):
        bad = copy.deepcopy(cert)
        mutate(bad)
        with pytest.raises(ValueError):
            verify_certificate(sign(bad), pubkeys=[PUB])

    # NBSP candidate in flip.v1 is valid per spec §5.1 / Rust engine; extra field in flip result is rejected.
    case = load("flip_v1.json")["cases"][0]
    p0 = {"index": 0, "label": "alice", "commitment": commitment_of({"nonce": case["inputs"][0]["nonce"]}, case["salts"][0])}
    p1 = {"index": 1, "label": "bob", "commitment": commitment_of({"nonce": case["inputs"][1]["nonce"]}, case["salts"][1])}
    from redeal.verify import compute_result

    res, props = compute_result("flip.v1", case["deal_id"], {"candidates": ["Team\u00a0A", "Team\u00a0B"], "pick": 1}, [p0, p1], case["inputs"], case["salts"])
    fcert = sign({
        "cert_version": "2", "cert_id": "c_" + "99" * 32, "deal_id": case["deal_id"],
        "outcome": "COMPUTED", "mechanism": "flip.v1", "parties": [p0, p1],
        "result": res, "properties": props,
        "timing": {"created_at": 10, "commits_closed_at": 20, "reveals_closed_at": 30, "computed_at": 30},
    })
    assert verify_certificate(fcert, pubkeys=[PUB]) is True
    fcert_extra = copy.deepcopy(fcert)
    fcert_extra["result"]["extra"] = 1
    with pytest.raises(ValueError):
        verify_certificate(sign(fcert_extra), pubkeys=[PUB])


def test_verify_void_commitment_label_and_non_iterable_guards():
    vcert, _ = void_cert()
    bad_void = copy.deepcopy(vcert)
    bad_void["parties"][0].pop("commitment")
    with pytest.raises(ValueError):
        verify_certificate(sign(bad_void), pubkeys=[PUB])

    acert, _ = auction_cert()
    for bad_label in (" alice", "\u202ealice", "x" * 65, " "):
        bad = copy.deepcopy(acert)
        bad["parties"][0]["label"] = bad_label
        with pytest.raises(ValueError):
            verify_certificate(sign(bad), pubkeys=[PUB])

    with pytest.raises(ValueError):
        verify_certificate(acert, pubkeys=[PUB], reveals=123)
    with pytest.raises(ValueError):
        verify_commitments(acert, reveals={"index": 0})

    # VOID cert must reject unexpected reveals_closed_at.
    bad_vt = copy.deepcopy(vcert)
    bad_vt["timing"]["reveals_closed_at"] = 250
    with pytest.raises(ValueError):
        verify_certificate(sign(bad_vt), pubkeys=[PUB])

    # Partial-quorum COMPUTED auction cert with did_not_bid party replays cleanly.
    from redeal.verify import compute_result

    pq_parties = [dict(p) for p in acert["parties"]] + [
        {"index": len(acert["parties"]), "label": "vendor_did_not_bid", "did_not_bid": True}
    ]
    ac_case = load("auction_v1.json")["cases"][0]
    pq_res, pq_props = compute_result("auction.v1", ac_case["deal_id"], ac_case["params"], pq_parties[:-1], ac_case["inputs"])
    pq_cert = sign({
        "cert_version": "2", "cert_id": "c_" + "77" * 32, "deal_id": ac_case["deal_id"],
        "outcome": "COMPUTED", "mechanism": "auction.v1", "parties": pq_parties,
        "result": pq_res, "properties": pq_props,
        "timing": {"created_at": 10, "commits_closed_at": 20, "reveals_closed_at": 30, "computed_at": 30},
    })
    assert verify_certificate(pq_cert, pubkeys=[PUB], reveals=[{"index": i, "input": inp, "salt": SALT} for i, inp in enumerate(ac_case["inputs"])]) is True
