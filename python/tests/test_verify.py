import copy
import json

import pytest
from conftest import VECTORS
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from redeal import REDEAL_DEV_PUBKEY_SHA256, load_bundled_pubkey, pubkey_fingerprint
from redeal.client import SealReceipt
from redeal.jcs import MAX_BID, commitment_of, is_lower_hex, jcs_bytes
from redeal.verify import compute_result, verify_certificate, verify_commitments

KEY = MLDSA65PrivateKey.from_seed_bytes(bytes(range(32)))
PUB = "mldsa65:" + KEY.public_key().public_bytes_raw().hex()
SALT = "aa" * 32
_VEC = {
    "auction.v1": "auction_v1.json",
    "settle.v1": "settle_v1.json",
    "flip.v1": "flip_v1.json",
    "overlap.v1": "overlap_v1.json",
}


def load(name):
    return json.loads((VECTORS / name).read_text())


def sign(cert):
    cert = {k: v for k, v in cert.items() if k != "signature"}
    sig = KEY.sign(jcs_bytes(cert), context=b"")
    return dict(cert, signature="mldsa65:" + sig.hex())


def _case_cert(mech, case_idx=0, cid_byte="12", **overrides):
    case = load(_VEC[mech])["cases"][case_idx]
    cert = {
        "cert_version": "2",
        "cert_id": "c_" + cid_byte * 32,
        "deal_id": case["deal_id"],
        "outcome": "COMPUTED",
        "mechanism": mech,
        "parties": case["parties"],
        "result": case["result"],
        "properties": case["properties"],
        "timing": {"created_at": 100, "commits_closed_at": 200, "reveals_closed_at": 300, "computed_at": 300},
    }
    cert.update(overrides)
    return sign(cert), case


def void_cert(flakers=(1,)):
    _, case = _case_cert("auction.v1", 0)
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
        "void_flakers": [{"index": i, "label": parties[i]["label"], "commitment": parties[i]["commitment"]} for i in flakers],
        "properties": [],
        "timing": {"created_at": 100, "commits_closed_at": 200, "computed_at": 900},
    }
    return sign(cert), case


def test_verify_auction_and_replay():
    cert, case = _case_cert("auction.v1", 0, "12", terms_hash="sha256:" + "11" * 32)
    assert verify_certificate(cert, pubkeys=[PUB]) is True
    assert verify_certificate(jcs_bytes(cert).decode(), pubkeys=[PUB]) is True
    reveals = [{"index": i, "input": inp, "salt": SALT} for i, inp in enumerate(case["inputs"])]
    assert verify_certificate(cert, pubkeys=[PUB], reveals=reveals) is True
    receipts = [
        SealReceipt(case["deal_id"], i, "it_x", p["commitment"], inp, SALT)
        for i, (p, inp) in enumerate(zip(case["parties"], case["inputs"]))
    ]
    assert verify_certificate(cert, pubkeys=[PUB], reveals=receipts) is True
    for idx, cid in ((1, "a2"), (2, "a3"), (3, "a4")):
        c, cs = _case_cert("auction.v1", idx, cid)
        revs = [{"index": i, "input": inp, "salt": SALT} for i, inp in enumerate(cs["inputs"])]
        assert verify_certificate(c, pubkeys=[PUB], reveals=revs) is True


def test_verify_tamper_and_resigned_mismatch():
    cert, case = _case_cert("auction.v1", 0, "12", terms_hash="sha256:" + "11" * 32)
    bad = copy.deepcopy(cert)
    bad["result"]["price"] += 1
    with pytest.raises(ValueError):
        verify_certificate(bad, pubkeys=[PUB])
    reveals = [{"index": i, "input": inp, "salt": SALT} for i, inp in enumerate(case["inputs"])]
    with pytest.raises(ValueError):
        verify_certificate(sign(bad), pubkeys=[PUB], reveals=reveals)


def test_verify_bool_timing_and_float_rejected():
    cert, _ = _case_cert("auction.v1")
    bad = copy.deepcopy(cert)
    bad["timing"]["created_at"] = True
    with pytest.raises(ValueError):
        verify_certificate(sign(bad), pubkeys=[PUB])
    bad2 = copy.deepcopy(cert)
    bad2["timing"]["created_at"] = 1.5
    with pytest.raises(ValueError):
        verify_certificate(bad2, pubkeys=[PUB])


def test_verify_duplicate_pubkey_rejected():
    cert, _ = _case_cert("auction.v1")
    with pytest.raises(ValueError):
        verify_certificate(cert, pubkeys=[PUB, PUB])
    with pytest.raises(ValueError):
        verify_certificate(cert, pubkeys=[])


def test_verify_flip_auto_and_nonce_tamper():
    cert, _ = _case_cert("flip.v1", 0, "34")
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
    cert, case = _case_cert("flip.v1", 0, "34")
    for mutate in (
        lambda r: r.__setitem__("candidates", r["candidates"] + ["x"] * 127),
        lambda r: r.__setitem__("candidates", ["a", "b\u0007"]),
        lambda r: r.__setitem__("candidates", ["a", "b\u200b"]),
    ):
        bad = copy.deepcopy(cert)
        mutate(bad["result"])
        with pytest.raises(ValueError):
            verify_certificate(sign(bad), pubkeys=[PUB])

    # Build an otherwise-consistent flip cert with a 65-byte candidate to hit the >64-byte check cleanly.
    res65, props65 = compute_result(
        "flip.v1", case["deal_id"], {"candidates": ["a", "b" * 65], "pick": 1}, case["parties"], case["inputs"], case["salts"]
    )
    bad65 = copy.deepcopy(cert)
    bad65["result"], bad65["properties"] = res65, props65
    with pytest.raises(ValueError, match="bad cand"):
        verify_certificate(sign(bad65), pubkeys=[PUB])


def test_verify_replay_duplicate_rejected():
    cert, case = _case_cert("auction.v1")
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
    assert verify_certificate(void_cert((0, 1))[0], pubkeys=[PUB]) is True
    reveal0 = {"index": 0, "input": case["inputs"][0], "salt": SALT}
    with pytest.raises(ValueError):
        verify_certificate(cert, pubkeys=[PUB], reveals=[reveal0])
    assert verify_commitments(cert, [reveal0]) is True
    assert verify_commitments(cert, [reveal0], pubkeys=[PUB]) is True
    with pytest.raises(ValueError):
        verify_commitments(cert, [reveal0, dict(reveal0)])
    with pytest.raises(ValueError):
        verify_commitments(cert, [{"index": 2, "input": case["inputs"][2], "salt": SALT}])
    for bad_inp in (123, {"bid": 1.5}):
        with pytest.raises(ValueError):
            verify_commitments(cert, [{"index": 0, "input": bad_inp, "salt": SALT}])


def test_settle_replay():
    cert, case = _case_cert(
        "settle.v1",
        1,
        "78",
        timing={"created_at": 1, "commits_closed_at": 2, "reveals_closed_at": 3, "computed_at": 3},
    )
    reveals = [{"party_index": i, "input": inp, "salt": SALT} for i, inp in enumerate(case["inputs"])]
    assert verify_certificate(cert, pubkeys=[PUB], reveals=reveals) is True


def test_verify_strictness_and_nbsp_flip():
    assert is_lower_hex("ab" * 31 + "a\n", 32, 32) is False
    cert, _ = _case_cert("auction.v1")
    for mutate in (
        lambda c: c.__setitem__("cert_id", "bad"),
        lambda c: c.__setitem__("void_flakers", []),
        lambda c: c.__setitem__(
            "timing", {"created_at": 500, "commits_closed_at": 100, "reveals_closed_at": 600, "computed_at": 600}
        ),
    ):
        bad = copy.deepcopy(cert)
        mutate(bad)
        with pytest.raises(ValueError):
            verify_certificate(sign(bad), pubkeys=[PUB])

    # NBSP candidate in flip.v1 is valid per spec §5.1 / Rust engine; extra field in flip result is rejected.
    case = load("flip_v1.json")["cases"][0]
    p0 = {"index": 0, "label": "alice", "commitment": commitment_of({"nonce": case["inputs"][0]["nonce"]}, case["salts"][0])}
    p1 = {"index": 1, "label": "bob", "commitment": commitment_of({"nonce": case["inputs"][1]["nonce"]}, case["salts"][1])}
    res, props = compute_result(
        "flip.v1",
        case["deal_id"],
        {"candidates": ["Team\u00a0A", "Team\u00a0B"], "pick": 1},
        [p0, p1],
        case["inputs"],
        case["salts"],
    )
    fcert, _ = _case_cert("flip.v1", 0, "99", parties=[p0, p1], result=res, properties=props)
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

    acert, ac_case = _case_cert("auction.v1")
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

    # Partial-quorum COMPUTED auction cert with did_not_bid party (last and non-last) replays cleanly.
    pq_parties = [dict(p) for p in acert["parties"]] + [
        {"index": len(acert["parties"]), "label": "vendor_did_not_bid", "did_not_bid": True}
    ]
    pq_res, pq_props = compute_result("auction.v1", ac_case["deal_id"], ac_case["params"], pq_parties[:-1], ac_case["inputs"])
    pq_cert, _ = _case_cert("auction.v1", 0, "77", parties=pq_parties, result=pq_res, properties=pq_props)
    assert (
        verify_certificate(
            pq_cert, pubkeys=[PUB], reveals=[{"index": i, "input": inp, "salt": SALT} for i, inp in enumerate(ac_case["inputs"])]
        )
        is True
    )

    # Non-last did_not_bid: party 0 did_not_bid, parties 1 and 2 active, party 2 wins with winner_index == 2.
    p0_dnb = [{"index": 0, "label": "vendor_a", "did_not_bid": True}, dict(ac_case["parties"][1]), dict(ac_case["parties"][2])]
    p0_res, p0_props = compute_result(
        "auction.v1",
        ac_case["deal_id"],
        {"direction": "forward", "unit": "USD_CENTS", "min_commits": 2},
        p0_dnb[1:],
        ac_case["inputs"][1:],
    )
    assert p0_res["winner_index"] == 2
    p0_cert, _ = _case_cert("auction.v1", 0, "78", parties=p0_dnb, result=p0_res, properties=p0_props)
    assert (
        verify_certificate(
            p0_cert, pubkeys=[PUB], reveals=[{"index": i, "input": ac_case["inputs"][i], "salt": SALT} for i in (1, 2)]
        )
        is True
    )


def test_verify_impossible_auction_rejected_without_reveals():
    rev_cert, _ = _case_cert("auction.v1", 0, "a1")
    fwd_cert, _ = _case_cert("auction.v1", 1, "a2")
    no_aw_cert, _ = _case_cert("auction.v1", 2, "a3")

    # reverse awarded with price > bound (999999 > 500)
    bad_rev = copy.deepcopy(rev_cert)
    bad_rev["result"]["bound"] = 500
    bad_rev["result"]["price"] = 999999
    with pytest.raises(ValueError):
        verify_certificate(sign(bad_rev), pubkeys=[PUB])

    # forward awarded with price < bound
    bad_fwd = copy.deepcopy(fwd_cert)
    bad_fwd["result"]["bound"] = 500
    bad_fwd["result"]["price"] = 250
    with pytest.raises(ValueError):
        verify_certificate(sign(bad_fwd), pubkeys=[PUB])

    # awarded with qualifying_count == 0
    bad_qc0 = copy.deepcopy(rev_cert)
    bad_qc0["result"]["qualifying_count"] = 0
    with pytest.raises(ValueError):
        verify_certificate(sign(bad_qc0), pubkeys=[PUB])

    # no_award with qualifying_count == 1
    bad_no_aw_qc = copy.deepcopy(no_aw_cert)
    bad_no_aw_qc["result"]["qualifying_count"] = 1
    with pytest.raises(ValueError):
        verify_certificate(sign(bad_no_aw_qc), pubkeys=[PUB])

    # no_award with bound omitted
    bad_no_aw_bound = copy.deepcopy(no_aw_cert)
    bad_no_aw_bound["result"].pop("bound")
    with pytest.raises(ValueError):
        verify_certificate(sign(bad_no_aw_bound), pubkeys=[PUB])

    # bid_count < min_commits (3 parties, 1 did_not_bid, active = 2, min_commits = 3)
    bad_mc = copy.deepcopy(rev_cert)
    bad_mc["parties"][2] = {"index": 2, "label": "vendor_c", "did_not_bid": True}
    bad_mc["result"]["bid_count"] = 2
    bad_mc["result"]["qualifying_count"] = 2
    bad_mc["result"]["min_commits"] = 3
    with pytest.raises(ValueError):
        verify_certificate(sign(bad_mc), pubkeys=[PUB])

    # Empty result: {}
    bad_empty = copy.deepcopy(rev_cert)
    bad_empty["result"] = {}
    with pytest.raises(ValueError):
        verify_certificate(sign(bad_empty), pubkeys=[PUB])


def test_verify_closed_key_sets_rejected():
    cert, _ = _case_cert("auction.v1")
    vcert, _ = void_cert()
    fcert, _ = _case_cert("flip.v1", 0, "34")

    for mutate in (
        lambda c: c.__setitem__("extra_top", 1),
        lambda c: c["result"].__setitem__("extra_res", 1),
        lambda c: c["parties"][0].__setitem__("extra_party", 1),
        lambda c: c["timing"].__setitem__("extra_time", 1),
        lambda c: c["parties"][0].__setitem__("did_not_bid", False),
    ):
        bad = copy.deepcopy(cert)
        mutate(bad)
        with pytest.raises(ValueError):
            verify_certificate(sign(bad), pubkeys=[PUB])

    bad_vf = copy.deepcopy(vcert)
    bad_vf["void_flakers"][0]["extra_flaker"] = 1
    with pytest.raises(ValueError):
        verify_certificate(sign(bad_vf), pubkeys=[PUB])

    bad_flip_rev = copy.deepcopy(fcert)
    bad_flip_rev["result"]["reveals"][0]["extra_reveal"] = 1
    with pytest.raises(ValueError):
        verify_certificate(sign(bad_flip_rev), pubkeys=[PUB])


def test_verify_invalid_settle_rejected_without_reveals():
    settled, _ = _case_cert("settle.v1", 0, "b1")
    no_deal, _ = _case_cert("settle.v1", 3, "b2")

    for mutate in (
        lambda r: r.__setitem__("method", "other"),
        lambda r: r.__setitem__("unit", "bad unit"),
        lambda r: r.__setitem__("price", None),
        lambda r: r.__setitem__("price", -1),
        lambda r: r.__setitem__("price", MAX_BID + 1),
        lambda r: r.__setitem__("price", True),
        lambda r: r.__setitem__("outcome", "unknown"),
        lambda r: r.__setitem__("extra", 1),
    ):
        bad = copy.deepcopy(settled)
        mutate(bad["result"])
        with pytest.raises(ValueError):
            verify_certificate(sign(bad), pubkeys=[PUB])

    bad_nd = copy.deepcopy(no_deal)
    bad_nd["result"]["price"] = 500
    with pytest.raises(ValueError):
        verify_certificate(sign(bad_nd), pubkeys=[PUB])


def test_verify_valid_mechanisms_without_reveals():
    assert verify_certificate(_case_cert("auction.v1", 0, "a1")[0], pubkeys=[PUB]) is True
    assert verify_certificate(_case_cert("auction.v1", 1, "a2")[0], pubkeys=[PUB]) is True
    assert verify_certificate(_case_cert("auction.v1", 2, "a3")[0], pubkeys=[PUB]) is True
    assert verify_certificate(_case_cert("settle.v1", 0, "b1")[0], pubkeys=[PUB]) is True
    assert verify_certificate(_case_cert("settle.v1", 3, "b2")[0], pubkeys=[PUB]) is True
    assert verify_certificate(_case_cert("flip.v1", 0, "34")[0], pubkeys=[PUB]) is True
    assert verify_certificate(void_cert()[0], pubkeys=[PUB]) is True


def test_verify_unhashable_mechanism_and_commitments_gaps():
    cert, case = _case_cert("auction.v1")
    reveal0 = {"index": 0, "input": case["inputs"][0], "salt": SALT}
    for bad_mech in ([], {}):
        bad = copy.deepcopy(cert)
        bad["mechanism"] = bad_mech
        with pytest.raises(ValueError):
            verify_certificate(bad, pubkeys=[PUB])
        with pytest.raises(ValueError):
            verify_commitments(bad, [reveal0])

    # Unbounded auction with qualifying_count != bid_count rejected when reveals=None.
    fwd, _ = _case_cert("auction.v1", 1, "a2")
    bad_unbounded_qc = copy.deepcopy(fwd)
    bad_unbounded_qc["result"]["qualifying_count"] = 1
    with pytest.raises(ValueError):
        verify_certificate(sign(bad_unbounded_qc), pubkeys=[PUB])

    # verify_commitments rejects malformed signature even when pubkeys=None.
    bad_sig = copy.deepcopy(cert)
    bad_sig["signature"] = 123
    with pytest.raises(ValueError):
        verify_commitments(bad_sig, [reveal0])

    # verify_commitments validates flip.v1 result fields and consistency.
    fcert, fcase = _case_cert("flip.v1", 0, "34")
    f_rev0 = {"index": 0, "input": fcase["inputs"][0], "salt": fcase["salts"][0]}
    assert verify_commitments(fcert, [f_rev0]) is True
    for mutate in (
        lambda r: r.__setitem__("method", "other"),
        lambda r: r.__setitem__("entropy", "sha256:" + "00" * 32),
        lambda r: r["reveals"][0].__setitem__("nonce", "ff" * 32),
        lambda r: r.__setitem__("selected", ["bob"]),
    ):
        bad_f = copy.deepcopy(fcert)
        mutate(bad_f["result"])
        with pytest.raises(ValueError):
            verify_commitments(sign(bad_f), [f_rev0])


def test_verify_auction_invariants_expanded():
    rev, _ = _case_cert("auction.v1", 0, "a1")
    no_aw, _ = _case_cert("auction.v1", 2, "a3")

    for k in ("winner", "winner_index", "price"):
        bad = copy.deepcopy(no_aw)
        bad["result"][k] = 0 if k != "winner" else "a"
        with pytest.raises(ValueError):
            verify_certificate(sign(bad), pubkeys=[PUB])

    # awarded winner_index invalid: did_not_bid, -1, len(parties), mismatched winner label
    bad_dnb_win = copy.deepcopy(rev)
    bad_dnb_win["parties"][2] = {"index": 2, "label": "vendor_c", "did_not_bid": True}
    bad_dnb_win["result"]["bid_count"] = 2
    bad_dnb_win["result"]["qualifying_count"] = 2
    bad_dnb_win["result"]["winner_index"] = 2
    bad_dnb_win["result"]["winner"] = "vendor_c"
    with pytest.raises(ValueError):
        verify_certificate(sign(bad_dnb_win), pubkeys=[PUB])

    for idx in (-1, 3):
        bad_wi = copy.deepcopy(rev)
        bad_wi["result"]["winner_index"] = idx
        with pytest.raises(ValueError):
            verify_certificate(sign(bad_wi), pubkeys=[PUB])

    bad_lbl = copy.deepcopy(rev)
    bad_lbl["result"]["winner"] = "vendor_a"
    with pytest.raises(ValueError):
        verify_certificate(sign(bad_lbl), pubkeys=[PUB])

    # bool values in integer auction result fields
    for k in ("min_commits", "bid_count", "qualifying_count", "bound", "winner_index", "price"):
        bad_bool = copy.deepcopy(rev)
        bad_bool["result"][k] = True
        with pytest.raises(ValueError):
            verify_certificate(sign(bad_bool), pubkeys=[PUB])

    # counts, min_commits, out-of-range price/bound, bad method/direction/unit/outcome
    for mutate in (
        lambda r: r.__setitem__("qualifying_count", 4),
        lambda r: r.__setitem__("bid_count", 2),
        lambda r: r.__setitem__("min_commits", 1),
        lambda r: r.__setitem__("price", -1),
        lambda r: r.__setitem__("price", MAX_BID + 1),
        lambda r: r.__setitem__("bound", -1),
        lambda r: r.__setitem__("bound", MAX_BID + 1),
        lambda r: r.__setitem__("method", "other"),
        lambda r: r.__setitem__("direction", "sideways"),
        lambda r: r.__setitem__("unit", "bad unit"),
        lambda r: r.__setitem__("outcome", "other"),
    ):
        bad = copy.deepcopy(rev)
        mutate(bad["result"])
        with pytest.raises(ValueError):
            verify_certificate(sign(bad), pubkeys=[PUB])


def test_verify_settle_expanded_and_no_deal_replay():
    settled, _ = _case_cert("settle.v1", 0, "b1")
    nd_cert, nd_case = _case_cert("settle.v1", 3, "b2")

    # party constraints: len != 2, wrong/missing role, did_not_bid: True
    bad_len = copy.deepcopy(settled)
    bad_len["parties"].append({"index": 2, "label": "third", "commitment": settled["parties"][0]["commitment"], "role": "buyer"})
    with pytest.raises(ValueError):
        verify_certificate(sign(bad_len), pubkeys=[PUB])

    bad_role = copy.deepcopy(settled)
    bad_role["parties"][0]["role"] = "seller"
    with pytest.raises(ValueError):
        verify_certificate(sign(bad_role), pubkeys=[PUB])

    bad_no_role = copy.deepcopy(settled)
    bad_no_role["parties"][0].pop("role")
    with pytest.raises(ValueError):
        verify_certificate(sign(bad_no_role), pubkeys=[PUB])

    bad_dnb = copy.deepcopy(settled)
    bad_dnb["parties"][0] = {"index": 0, "label": "buyer_co", "role": "buyer", "did_not_bid": True}
    with pytest.raises(ValueError):
        verify_certificate(sign(bad_dnb), pubkeys=[PUB])

    # empty result: {}
    bad_empty = copy.deepcopy(settled)
    bad_empty["result"] = {}
    with pytest.raises(ValueError):
        verify_certificate(sign(bad_empty), pubkeys=[PUB])

    # no_deal replay
    nd_reveals = [{"index": i, "input": inp, "salt": SALT} for i, inp in enumerate(nd_case["inputs"])]
    assert verify_certificate(nd_cert, pubkeys=[PUB], reveals=nd_reveals) is True


def test_verify_flip_expanded_and_replay():
    fcert, fcase = _case_cert("flip.v1", 0, "34")
    reveals = [{"index": i, "input": inp, "salt": s} for i, (inp, s) in enumerate(zip(fcase["inputs"], fcase["salts"]))]
    assert verify_certificate(fcert, pubkeys=[PUB], reveals=reveals) is True

    for mutate in (
        lambda r: r.__setitem__("entropy", "sha256:" + "00" * 32),
        lambda r: r.__setitem__("candidates", ["bob", "alice"]),
        lambda r: r.__setitem__("candidates", ["alice", "alice"]),
        lambda r: r.__setitem__("candidates", ["alice"]),
        lambda r: r.__setitem__("pick", 0),
        lambda r: r.__setitem__("pick", True),
        lambda r: r.__setitem__("pick", 3),
        lambda r: r.__setitem__("method", "other"),
        lambda r: r.__setitem__("reveals", r["reveals"][:1]),
        lambda r: r["reveals"][0].__setitem__("index", 1),
        lambda r: r["reveals"][0].__setitem__("nonce", "bad"),
        lambda r: r["reveals"][0].__setitem__("salt", "bad"),
    ):
        bad = copy.deepcopy(fcert)
        mutate(bad["result"])
        with pytest.raises(ValueError):
            verify_certificate(sign(bad), pubkeys=[PUB])


def test_verify_void_expanded_invariants():
    vcert, _ = void_cert()

    bad_missing = copy.deepcopy(vcert)
    bad_missing.pop("void_flakers")
    with pytest.raises(ValueError):
        verify_certificate(sign(bad_missing), pubkeys=[PUB])

    for mutate in (
        lambda c: c.__setitem__("void_flakers", []),
        lambda c: c.__setitem__("result", {}),
        lambda c: c.__setitem__("properties", ["sealed_bidding"]),
        lambda c: c.__setitem__("void_flakers", [c["void_flakers"][0], dict(c["void_flakers"][0])]),
        lambda c: c["void_flakers"][0].__setitem__("index", True),
        lambda c: c["void_flakers"][0].__setitem__("index", 99),
        lambda c: c.__setitem__("void_flakers", [{"index": 2, "label": "vendor_c", "commitment": "sha256:" + "00" * 32}]),
        lambda c: c["void_flakers"][0].__setitem__("label", "wrong"),
        lambda c: c["void_flakers"][0].__setitem__("commitment", "sha256:" + "00" * 32),
        lambda c: c["timing"].__setitem__("computed_at", 150),
    ):
        bad = copy.deepcopy(vcert)
        mutate(bad)
        with pytest.raises(ValueError):
            verify_certificate(sign(bad), pubkeys=[PUB])

    # Unsorted void_flakers indices (1 then 0)
    bad_unsorted = copy.deepcopy(vcert)
    bad_unsorted["void_flakers"] = [
        {"index": 1, "label": "vendor_b", "commitment": vcert["parties"][1]["commitment"]},
        {"index": 0, "label": "vendor_a", "commitment": vcert["parties"][0]["commitment"]},
    ]
    with pytest.raises(ValueError):
        verify_certificate(sign(bad_unsorted), pubkeys=[PUB])

    # VOID with only 1 active party (active < 2) rejected
    bad_one_active = copy.deepcopy(vcert)
    bad_one_active["parties"][0] = {"index": 0, "label": "vendor_a", "did_not_bid": True}
    with pytest.raises(ValueError):
        verify_certificate(sign(bad_one_active), pubkeys=[PUB])


def test_verify_replay_and_commitments_negative():
    cert, case = _case_cert("auction.v1")
    base_reveals = [{"index": i, "input": inp, "salt": SALT} for i, inp in enumerate(case["inputs"])]

    # _v_input negative cases on auction.v1 replay
    for bad_inp in (-1, MAX_BID + 1, True):
        revs = copy.deepcopy(base_reveals)
        revs[0]["input"] = {"bid": bad_inp}
        with pytest.raises(ValueError):
            verify_certificate(cert, pubkeys=[PUB], reveals=revs)

    for bad_dict in ({"bound": 1}, {"bid": case["inputs"][0]["bid"], "x": 1}):
        revs = copy.deepcopy(base_reveals)
        revs[0]["input"] = bad_dict
        with pytest.raises(ValueError):
            verify_certificate(cert, pubkeys=[PUB], reveals=revs)

    # Partial reveals missing active party
    with pytest.raises(ValueError):
        verify_certificate(cert, pubkeys=[PUB], reveals=base_reveals[:-1])

    # Reveal for did_not_bid party in verify_certificate
    pq_parties = [dict(p) for p in case["parties"]] + [{"index": 3, "label": "vendor_dnb", "did_not_bid": True}]
    pq_res, pq_props = compute_result("auction.v1", case["deal_id"], case["params"], pq_parties[:-1], case["inputs"])
    pq_cert, _ = _case_cert("auction.v1", 0, "c1", parties=pq_parties, result=pq_res, properties=pq_props)
    with pytest.raises(ValueError):
        verify_certificate(pq_cert, pubkeys=[PUB], reveals=base_reveals + [{"index": 3, "input": {"bid": 1}, "salt": SALT}])

    # flip.v1 replay with wrong nonce / salt
    fcert, fcase = _case_cert("flip.v1", 0, "34")
    f_revs = [{"index": i, "input": inp, "salt": s} for i, (inp, s) in enumerate(zip(fcase["inputs"], fcase["salts"]))]
    bad_nonce_revs = copy.deepcopy(f_revs)
    bad_nonce_revs[0]["input"] = {"nonce": "ff" * 32}
    with pytest.raises(ValueError):
        verify_certificate(fcert, pubkeys=[PUB], reveals=bad_nonce_revs)

    bad_salt_revs = copy.deepcopy(f_revs)
    bad_salt_revs[0]["salt"] = "cc" * 32
    with pytest.raises(ValueError):
        verify_certificate(fcert, pubkeys=[PUB], reveals=bad_salt_revs)

    # verify_commitments negative cases: empty reveals, commitment mismatch, bad sig with pubkeys
    vcert, _ = void_cert()
    with pytest.raises(ValueError):
        verify_commitments(vcert, [])
    bad_cm_rev = copy.deepcopy(base_reveals[0])
    bad_cm_rev["salt"] = "ff" * 32
    with pytest.raises(ValueError):
        verify_commitments(vcert, [bad_cm_rev])
    tampered_vcert = copy.deepcopy(vcert)
    tampered_vcert["timing"]["computed_at"] += 1
    with pytest.raises(ValueError):
        verify_commitments(tampered_vcert, [base_reveals[0]], pubkeys=[PUB])


def test_verify_pubkeys_and_flip_pick2_and_salt_mismatch():
    cert, _ = _case_cert("auction.v1")
    other_key = MLDSA65PrivateKey.from_seed_bytes(bytes([99] * 32))
    other_pub = "mldsa65:" + other_key.public_key().public_bytes_raw().hex()

    assert verify_certificate(cert, pubkeys=PUB) is True
    assert verify_certificate(cert, pubkeys=[other_pub, PUB]) is True
    with pytest.raises(ValueError):
        verify_certificate(cert, pubkeys="mldsa65:bad")
    with pytest.raises(ValueError):
        verify_certificate(cert, pubkeys=[other_pub])

    # flip.v1 pick=2 Fisher-Yates replay
    fcert2, case2 = _case_cert("flip.v1", 1, "d2")
    revs2 = [{"index": i, "input": inp, "salt": s} for i, (inp, s) in enumerate(zip(case2["inputs"], case2["salts"]))]
    assert verify_certificate(fcert2, pubkeys=[PUB], reveals=revs2) is True

    # result["reveals"][0]["salt"] valid 32B hex mismatching parties[0]["commitment"]
    bad_salt = copy.deepcopy(fcert2)
    bad_salt["result"]["reveals"][0]["salt"] = "ff" * 32
    with pytest.raises(ValueError):
        verify_certificate(sign(bad_salt), pubkeys=[PUB])


def test_verify_structural_top_timing_party_edges():
    cert, _ = _case_cert("auction.v1")
    fcert, _ = _case_cert("flip.v1", 0, "34")

    # bytes cert and invalid cert container type
    assert verify_certificate(jcs_bytes(cert), pubkeys=[PUB]) is True
    with pytest.raises(ValueError):
        verify_certificate(123, pubkeys=[PUB])

    # valid external_ref passes; invalid external_ref / terms_hash / top fields fail
    good_ext = copy.deepcopy(cert)
    good_ext["external_ref"] = "PO-2026-001"
    assert verify_certificate(sign(good_ext), pubkeys=[PUB]) is True

    for mutate in (
        lambda c: c.__setitem__("cert_version", "1"),
        lambda c: c.__setitem__("outcome", "CANCELLED"),
        lambda c: c.__setitem__("mechanism", "unknown.v1"),
        lambda c: c.__setitem__("properties", []),
        lambda c: c.__setitem__("external_ref", "x" * 129),
        lambda c: c.__setitem__("external_ref", "bad\u202eref"),
        lambda c: c.__setitem__("external_ref", "bad\x07ref"),
        lambda c: c.__setitem__("terms_hash", "sha256:bad"),
        lambda c: c["timing"].pop("reveals_closed_at"),
        lambda c: c["timing"].__setitem__("computed_at", 250),
        lambda c: c["parties"][1].__setitem__("label", c["parties"][0]["label"]),
        lambda c: c["parties"][1].__setitem__("index", 2),
        lambda c: c["parties"][0].__setitem__("role", "buyer"),
        lambda c: c["parties"][0].pop("commitment"),
        lambda c: c["parties"][0].__setitem__("did_not_bid", True),
        lambda c: c.__setitem__("parties", c["parties"][:1]),
        lambda c: c.__setitem__(
            "parties", [{"index": i, "label": f"p{i}", "commitment": c["parties"][0]["commitment"]} for i in range(65)]
        ),
    ):
        bad = copy.deepcopy(cert)
        mutate(bad)
        with pytest.raises(ValueError):
            verify_certificate(sign(bad), pubkeys=[PUB])

    # flip.v1 rejects role and did_not_bid: True on parties
    bad_frole = copy.deepcopy(fcert)
    bad_frole["parties"][0]["role"] = "buyer"
    with pytest.raises(ValueError):
        verify_certificate(sign(bad_frole), pubkeys=[PUB])

    bad_fdnb = copy.deepcopy(fcert)
    bad_fdnb["parties"][0] = {"index": 0, "label": "alice", "did_not_bid": True}
    with pytest.raises(ValueError):
        verify_certificate(sign(bad_fdnb), pubkeys=[PUB])


def test_load_bundled_pubkey_and_fingerprint():
    pk = load_bundled_pubkey()
    assert pubkey_fingerprint(pk) == REDEAL_DEV_PUBKEY_SHA256
    assert verify_certificate(load("kms-smoke.json"), pubkeys=[pk]) is True
    with pytest.raises(ValueError, match="invalid ML-DSA-65 pubkey"):
        pubkey_fingerprint("mldsa65:bad")


def test_verify_overlap_modes_replay_void_and_negatives():
    for idx in (0, 3, 7):
        cert, case = _case_cert("overlap.v1", idx, f"{10 + idx:02x}")
        revs = [{"index": i, "input": inp, "salt": SALT} for i, inp in enumerate(case["inputs"])]
        assert verify_certificate(cert, pubkeys=[PUB], reveals=revs) is True

    # Negative mutations on tags mode (idx 7) and count mode (idx 3)
    t_cert, _ = _case_cert("overlap.v1", 7, "77")
    c_cert, _ = _case_cert("overlap.v1", 3, "33")
    for mutate in (
        lambda r: r.__setitem__("mode", []),  # unhashable mode -> ValueError
        lambda r: r.__setitem__("mode", "bogus"),
        lambda r: r.__setitem__("method", "other"),
        lambda r: r.__setitem__("max_items", 0),
        lambda r: r.__setitem__("max_items", True),
        lambda r: r.__setitem__("overlap", 1),
        lambda r: r.__setitem__("overlap_count", 99),
        lambda r: r.__setitem__("matched_tags", list(reversed(r["matched_tags"]))),
        lambda r: r.__setitem__("matched_tags", [r["matched_tags"][0], r["matched_tags"][0]]),
        lambda r: r.__setitem__("matched_tags", ["AA" * 32, r["matched_tags"][1]]),
        lambda r: r.__setitem__("extra", 1),
    ):
        bad = copy.deepcopy(t_cert)
        mutate(bad["result"])
        with pytest.raises(ValueError):
            verify_certificate(sign(bad), pubkeys=[PUB])

    bad_c = copy.deepcopy(c_cert)
    bad_c["result"]["matched_tags"] = []
    with pytest.raises(ValueError):
        verify_certificate(sign(bad_c), pubkeys=[PUB])

    # Negative mutations on exists result, inconsistent count/overlap, and invalid party shapes
    e_cert, _ = _case_cert("overlap.v1", 0, "11")
    for mutate in (
        lambda r: r.__setitem__("overlap_count", 1),
        lambda r: r.__setitem__("matched_tags", []),
    ):
        bad_e = copy.deepcopy(e_cert)
        mutate(bad_e["result"])
        with pytest.raises(ValueError):
            verify_certificate(sign(bad_e), pubkeys=[PUB])

    bad_mismatch = copy.deepcopy(c_cert)
    bad_mismatch["result"]["overlap"] = True
    bad_mismatch["result"]["overlap_count"] = 0
    with pytest.raises(ValueError):
        verify_certificate(sign(bad_mismatch), pubkeys=[PUB])

    bad_3p = copy.deepcopy(e_cert)
    bad_3p["parties"].append({"index": 2, "label": "c", "commitment": "sha256:" + "33" * 32})
    with pytest.raises(ValueError):
        verify_certificate(sign(bad_3p), pubkeys=[PUB])

    bad_dnb = copy.deepcopy(e_cert)
    bad_dnb["parties"][0] = {"index": 0, "label": "party_a", "did_not_bid": True}
    with pytest.raises(ValueError):
        verify_certificate(sign(bad_dnb), pubkeys=[PUB])

    bad_role = copy.deepcopy(e_cert)
    bad_role["parties"][0]["role"] = "buyer"
    with pytest.raises(ValueError):
        verify_certificate(sign(bad_role), pubkeys=[PUB])

    with pytest.raises(ValueError):
        compute_result("overlap.v1", t_cert["deal_id"], {"mode": "bogus", "max_items": 5}, t_cert["parties"], [{"tags": []}, {"tags": []}])

    # VOID and partial reveal verify_commitments work without params
    t1, t2 = f"{1:064x}", f"{2:064x}"
    v_cert = copy.deepcopy(t_cert)
    v_cert.update(
        {
            "outcome": "VOID",
            "result": None,
            "void_flakers": [{"index": 1, "label": "party_b", "commitment": v_cert["parties"][1]["commitment"]}],
            "properties": [],
        }
    )
    v_cert["timing"].pop("reveals_closed_at")
    v_signed = sign(v_cert)
    assert verify_certificate(v_signed, pubkeys=[PUB]) is True
    assert verify_commitments(v_signed, [{"index": 0, "input": {"tags": [t1, t2, f"{4:064x}"]}, "salt": SALT}], pubkeys=[PUB]) is True

    # compute_result rejects invalid direct inputs/params
    with pytest.raises(ValueError):
        compute_result("overlap.v1", t_cert["deal_id"], {"mode": "exists", "max_items": 1}, t_cert["parties"], [{"tags": [t1, t2]}, {"tags": []}])
