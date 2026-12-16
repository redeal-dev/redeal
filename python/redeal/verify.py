"""Offline ML-DSA-65 verification (spec 8.1)."""

import hashlib
import importlib.resources
import itertools
import struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

from .jcs import MAX_BID, commitment_of, is_lower_hex, jcs_bytes, parse_strict, validate_salt, validate_value

_PROPS = {
    "auction.v1": ["sealed_bidding"],
    "settle.v1": ["sealed_offers", "individual_rationality", "budget_balance"],
    "flip.v1": ["verifiability", "commit_reveal_randomness"],
    "overlap.v1": ["sealed_sets"],
}
_CERT_REQ = {
    "cert_version",
    "cert_id",
    "deal_id",
    "outcome",
    "mechanism",
    "parties",
    "result",
    "properties",
    "timing",
    "signature",
}
_CERT_OPT = {"terms_hash", "external_ref"}
_AUCTION_REQ = {
    "method",
    "direction",
    "outcome",
    "winner",
    "winner_index",
    "price",
    "unit",
    "min_commits",
    "bid_count",
    "qualifying_count",
}
_SETTLE_KEYS = {"method", "outcome", "price", "unit"}
_FLIP_KEYS = {"method", "winner", "selected", "candidates", "pick", "entropy", "reveals"}
_FLIP_REVEAL_KEYS = {"index", "nonce", "salt"}
_OVERLAP_KEYS = {
    "exists": {"method", "mode", "max_items", "overlap"},
    "count": {"method", "mode", "max_items", "overlap", "overlap_count"},
    "tags": {"method", "mode", "max_items", "overlap", "overlap_count", "matched_tags"},
}
_BIDI = {0x061C, 0xFEFF} | set(range(0x200B, 0x2010)) | set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))


def _req(cond, msg):
    if not cond:
        raise ValueError(msg)


def _is_printable(s):
    return (
        isinstance(s, str)
        and bool(s.strip())
        and all(ord(c) >= 0x20 and not 0x7F <= ord(c) <= 0x9F and ord(c) not in _BIDI for c in s)
    )


def _unit_ok(u):
    return isinstance(u, str) and 1 <= len(u) <= 32 and all(0x21 <= ord(c) <= 0x7E for c in u)


def _sha(data):
    return hashlib.sha256(data).digest()


def flip_entropy(deal_id, nonces_hex):
    pre = b"redeal/flip-entropy:" + str(deal_id).encode()
    for nonce in nonces_hex:
        raw = bytes.fromhex(nonce)
        pre += struct.pack(">H", len(raw)) + raw
    return _sha(pre)


def _auction(deal_id, params, parties, inputs):
    bound, direction = params.get("bound"), params["direction"]
    qual = [
        i for i, x in enumerate(inputs) if bound is None or (x["bid"] <= bound if direction == "reverse" else x["bid"] >= bound)
    ]
    result = {
        "method": "sealed_auction",
        "direction": direction,
        "outcome": "no_award",
        "winner": None,
        "winner_index": None,
        "price": None,
        "unit": params["unit"],
        "min_commits": params.get("min_commits", 2),
        "bid_count": len(inputs),
        "qualifying_count": len(qual),
    }
    if bound is not None:
        result["bound"] = bound
    if qual:
        best = min(inputs[i]["bid"] for i in qual) if direction == "reverse" else max(inputs[i]["bid"] for i in qual)
        tied = [i for i in qual if inputs[i]["bid"] == best]
        winner = tied[0]
        if len(tied) > 1:
            c_all = ":".join(p["commitment"] for p in parties)
            winner = min(
                tied,
                key=lambda i: _sha(
                    f"redeal/tie:{deal_id}:{c_all}:{parties[i].get('index', i)}:{parties[i]['commitment']}".encode()
                ),
            )
        result.update(
            outcome="awarded", winner=parties[winner]["label"], winner_index=parties[winner].get("index", winner), price=best
        )
    return result, list(_PROPS["auction.v1"])


def _settle(deal_id, params, parties, inputs):
    _req(len(parties) == 2 and len(inputs) == 2, "bad settle parties")
    buyer, seller = inputs[0]["bound"], inputs[1]["bound"]
    if buyer < seller:
        outcome, price = "no_deal", None
    else:
        outcome, price = "settled", (buyer + seller) // 2
        if (buyer + seller) % 2:
            pre = f"redeal/settle-round:{deal_id}:{parties[0]['commitment']}:{parties[1]['commitment']}".encode()
            price += _sha(pre)[0] & 1
    return {"method": "double_blind_midpoint", "outcome": outcome, "price": price, "unit": params["unit"]}, list(
        _PROPS["settle.v1"]
    )


def _flip(deal_id, params, parties, inputs, salts):
    candidates = sorted(params["candidates"], key=lambda s: s.encode("utf-8"))
    pick, nonces = params.get("pick", 1), [x["nonce"] for x in inputs]
    entropy, arr = flip_entropy(deal_id, nonces), list(candidates)
    for k in range(min(pick, len(arr) - 1)):
        rem = 0
        for byte in _sha(b"redeal/flip-step:" + entropy + b":" + str(k).encode()):
            rem = (rem * 256 + byte) % (len(arr) - k)
        arr[k], arr[k + rem] = arr[k + rem], arr[k]
    reveals = [{"index": parties[i].get("index", i), "nonce": nonces[i], "salt": salts[i]} for i in range(len(inputs))]
    result = {
        "method": "fisher_yates_sha256",
        "winner": arr[0],
        "selected": arr[:pick],
        "candidates": candidates,
        "pick": pick,
        "entropy": "sha256:" + entropy.hex(),
        "reveals": reveals,
    }
    return result, list(_PROPS["flip.v1"])


def _overlap(deal_id, params, parties, inputs):
    _req(len(parties) == 2 and len(inputs) == 2, "bad overlap parties")
    mode, max_items = (params or {}).get("mode"), (params or {}).get("max_items")
    _req(isinstance(mode, str) and mode in _OVERLAP_KEYS, "bad overlap mode")
    _req(type(max_items) is int and 1 <= max_items <= 1000, "bad max_items")
    for inp in inputs:
        _v_input("overlap.v1", params, inp)
    matched = sorted(set(inputs[0]["tags"]) & set(inputs[1]["tags"]))
    result = {"method": "sealed_overlap", "mode": mode, "max_items": max_items, "overlap": bool(matched)}
    if mode in ("count", "tags"):
        result["overlap_count"] = len(matched)
    if mode == "tags":
        result["matched_tags"] = matched
    return result, list(_PROPS["overlap.v1"])


def compute_result(mechanism, deal_id, params, parties, inputs, salts=None):
    if mechanism == "auction.v1":
        return _auction(deal_id, params or {}, parties, inputs)
    if mechanism == "settle.v1":
        return _settle(deal_id, params or {}, parties, inputs)
    if mechanism == "flip.v1":
        return _flip(deal_id, params or {}, parties, inputs, salts or [])
    if mechanism == "overlap.v1":
        return _overlap(deal_id, params or {}, parties, inputs)
    raise ValueError(f"unknown mechanism: {mechanism}")


def _load(cert):
    value = (
        parse_strict(cert) if isinstance(cert, (str, bytes)) else cert if isinstance(cert, dict) else _req(False, "bad cert type")
    )
    if isinstance(cert, dict):
        validate_value(cert, ValueError)
    _req(isinstance(value, dict), "bad cert")
    return value


def _hex_pref(v, pref, nbytes):
    return isinstance(v, str) and v.startswith(pref) and is_lower_hex(v[len(pref) :], nbytes, nbytes)


def _check_auction_result(parties, result):
    _req(_AUCTION_REQ <= set(result) <= (_AUCTION_REQ | {"bound"}), "bad auction result keys")
    direction, unit = result["direction"], result["unit"]
    _req(
        result["method"] == "sealed_auction" and direction in ("reverse", "forward") and _unit_ok(unit),
        "bad auction result",
    )
    active = sum(1 for p in parties if not p.get("did_not_bid"))
    mc, bc, qc = result["min_commits"], result["bid_count"], result["qualifying_count"]
    _req(type(mc) is int and 2 <= mc <= len(parties) and active >= mc, "bad min_commits")
    _req(type(bc) is int and bc == active and type(qc) is int and 0 <= qc <= active, "bad counts")
    has_bound = "bound" in result
    if has_bound:
        bound = result["bound"]
        _req(type(bound) is int and 0 <= bound <= MAX_BID, "bad bound")
    else:
        _req(qc == bc, "unbounded qualifying_count != bid_count")
    res_outcome, wi, price = result["outcome"], result["winner_index"], result["price"]
    if res_outcome == "awarded":
        _req(qc >= 1, "awarded with zero qualifying")
        _req(type(wi) is int and 0 <= wi < len(parties) and not parties[wi].get("did_not_bid"), "bad winner_index")
        _req(result["winner"] == parties[wi]["label"], "bad winner")
        _req(type(price) is int and 0 <= price <= MAX_BID, "bad price")
        if has_bound:
            _req(price <= bound if direction == "reverse" else price >= bound, "price violates bound")
    elif res_outcome == "no_award":
        _req(result["winner"] is None and wi is None and price is None, "bad no_award fields")
        _req(qc == 0 and has_bound, "bad no_award state")
    else:
        raise ValueError("bad auction outcome")


def _check_flip_result(parties, result):
    _req(set(result) == _FLIP_KEYS, "bad flip result keys")
    reveals, cand, pick = result["reveals"], result["candidates"], result["pick"]
    _req(result["method"] == "fisher_yates_sha256", "bad flip method")
    _req(isinstance(reveals, list) and len(reveals) == len(parties), "bad flip reveals")
    for i, e in enumerate(reveals):
        _req(
            isinstance(e, dict) and set(e) == _FLIP_REVEAL_KEYS and type(e["index"]) is int and e["index"] == i,
            "bad reveal",
        )
        _req(is_lower_hex(e["nonce"], 16, 64) and is_lower_hex(e["salt"], 16, 64), "bad nonce/salt")
    _req(
        isinstance(cand, list) and 2 <= len(cand) <= 128 and all(_is_printable(c) and 1 <= len(c.encode()) <= 64 for c in cand),
        "bad cand",
    )
    _req(len(set(cand)) == len(cand) and cand == sorted(cand, key=lambda s: s.encode("utf-8")), "unsorted/dup candidates")
    _req(type(pick) is int and 1 <= pick <= len(cand), "bad pick")
    _req(_hex_pref(result["entropy"], "sha256:", 32), "bad entropy")
    _req(isinstance(result["selected"], list) and len(result["selected"]) == pick, "bad selected")
    _req(isinstance(result["winner"], str), "bad winner")


def _check_overlap_result(result):
    mode = result.get("mode")
    _req(isinstance(mode, str) and mode in _OVERLAP_KEYS, "bad overlap mode")
    _req(set(result) == _OVERLAP_KEYS[mode], "bad overlap result keys")
    _req(result["method"] == "sealed_overlap", "bad overlap method")
    max_items, ov = result["max_items"], result["overlap"]
    _req(type(max_items) is int and 1 <= max_items <= 1000 and type(ov) is bool, "bad overlap fields")
    if mode in ("count", "tags"):
        oc = result["overlap_count"]
        _req(type(oc) is int and 0 <= oc <= max_items and ov == (oc > 0), "bad overlap_count")
    if mode == "tags":
        mt = result["matched_tags"]
        _req(isinstance(mt, list) and len(mt) == result["overlap_count"], "bad matched_tags")
        _req(all(is_lower_hex(t, 32, 32) for t in mt) and all(a < b for a, b in itertools.pairwise(mt)), "bad matched_tags order")


def _check_result(mech, parties, result):
    if mech == "auction.v1":
        _check_auction_result(parties, result)
    elif mech == "settle.v1":
        _req(set(result) == _SETTLE_KEYS, "bad settle result keys")
        _req(result["method"] == "double_blind_midpoint" and _unit_ok(result["unit"]), "bad settle result")
        res_outcome, price = result["outcome"], result["price"]
        if res_outcome == "settled":
            _req(type(price) is int and 0 <= price <= MAX_BID, "bad price")
        elif res_outcome == "no_deal":
            _req(price is None, "bad no_deal price")
        else:
            raise ValueError("bad settle outcome")
    elif mech == "flip.v1":
        _check_flip_result(parties, result)
    elif mech == "overlap.v1":
        _check_overlap_result(result)


def _structural(cert):
    g = cert.get
    _req(g("cert_version") == "2", "bad version")
    outcome, mech, parties = g("outcome"), g("mechanism"), g("parties")
    _req(outcome in ("COMPUTED", "VOID") and isinstance(mech, str) and mech in _PROPS, "bad outcome/mechanism")
    req_keys = _CERT_REQ | ({"void_flakers"} if outcome == "VOID" else set())
    _req(req_keys <= set(cert) <= (req_keys | _CERT_OPT), "bad cert keys")
    _req(_hex_pref(g("cert_id"), "c_", 32) and _hex_pref(g("deal_id"), "d_", 32), "bad cert/deal id")
    _req(_hex_pref(g("signature"), "mldsa65:", 3309), "bad sig")
    _req("terms_hash" not in cert or _hex_pref(g("terms_hash"), "sha256:", 32), "bad terms_hash")
    _req(
        "external_ref" not in cert or (_is_printable(g("external_ref")) and len(g("external_ref").encode()) <= 128),
        "bad external_ref",
    )
    _req(
        isinstance(parties, list) and (len(parties) == 2 if mech in ("settle.v1", "overlap.v1") else 2 <= len(parties) <= 64),
        "bad parties",
    )
    labels = set()
    for i, p in enumerate(parties):
        _req(isinstance(p, dict), "bad party")
        dnb = p.get("did_not_bid") is True
        exp_pkeys = {"index", "label"} | ({"role"} if mech == "settle.v1" else set()) | ({"did_not_bid"} if dnb else {"commitment"})
        _req(set(p) == exp_pkeys, "bad party keys")
        _req(type(p["index"]) is int and p["index"] == i, "bad party")
        lbl = p["label"]
        _req(_is_printable(lbl) and lbl.strip() == lbl and 1 <= len(lbl.encode()) <= 64, "bad label")
        _req(lbl not in labels, "dup label")
        labels.add(lbl)
        if mech == "settle.v1":
            _req(p["role"] == ("buyer" if i == 0 else "seller"), "bad role")
        if dnb:
            _req(mech == "auction.v1", "bad did_not_bid")
        else:
            _req(_hex_pref(p["commitment"], "sha256:", 32), "bad/missing commitment")
    result = g("result")
    if outcome == "VOID":
        vf = g("void_flakers")
        _req(result is None and g("properties") == [] and isinstance(vf, list) and vf, "bad VOID")
        _req(sum(1 for p in parties if not p.get("did_not_bid")) >= 2, "VOID requires >= 2 active parties")
        prev = -1
        for fl in vf:
            _req(isinstance(fl, dict) and set(fl) == {"index", "label", "commitment"}, "bad flaker")
            idx = fl["index"]
            _req(type(idx) is int and prev < idx < len(parties), "bad flaker index")
            prev, pt = idx, parties[idx]
            _req(
                not pt.get("did_not_bid") and fl["label"] == pt["label"] and fl["commitment"] == pt["commitment"],
                "bad flaker",
            )
    else:
        _req(isinstance(result, dict) and g("properties") == _PROPS[mech], "bad COMPUTED")
        _check_result(mech, parties, result)
    t = g("timing")
    exp_timing = {"created_at", "commits_closed_at", "computed_at"} | ({"reveals_closed_at"} if outcome == "COMPUTED" else set())
    _req(isinstance(t, dict) and set(t) == exp_timing and all(type(t[k]) is int for k in exp_timing), "bad timing")
    if outcome == "COMPUTED":
        _req(t["created_at"] <= t["commits_closed_at"] <= t["reveals_closed_at"] <= t["computed_at"], "bad timing order")
    else:
        _req(t["created_at"] <= t["commits_closed_at"] <= t["computed_at"], "bad timing order")
    return outcome, mech, parties, result


def _seq(val, msg):
    _req(not isinstance(val, (str, bytes, dict)), msg)
    try:
        return list(val)
    except TypeError as exc:
        raise ValueError(msg) from exc


def _pubkeys(pubkeys):
    items = [pubkeys] if isinstance(pubkeys, str) else _seq(pubkeys, "bad pubkeys")
    _req(items, "empty pubkeys")
    seen, out = set(), []
    for item in items:
        _req(_hex_pref(item, "mldsa65:", 1952) and item not in seen, "bad/duplicate pubkey")
        seen.add(item)
        out.append(bytes.fromhex(item[8:]))
    return out


def pubkey_fingerprint(pubkey):
    """Compute sha256:<hex> fingerprint of the decoded 1952-byte ML-DSA-65 public key."""
    _req(_hex_pref(pubkey, "mldsa65:", 1952), "invalid ML-DSA-65 pubkey format")
    return "sha256:" + hashlib.sha256(bytes.fromhex(pubkey[8:])).hexdigest()


REDEAL_DEV_PUBKEY_SHA256 = "sha256:558a69843481afe8db71f05fefeccd6c846a9a0bd079de5c987f74bffd6a7159"


def load_bundled_pubkey():
    """Load bundled redeal.dev.pubkey and verify its SHA-256 fingerprint."""
    text = importlib.resources.files("redeal").joinpath("redeal.dev.pubkey").read_text(encoding="utf-8").strip()
    if pubkey_fingerprint(text) != REDEAL_DEV_PUBKEY_SHA256:
        raise ValueError("bundled redeal.dev.pubkey fingerprint mismatch")
    return text


def _verify_sig(cert, pubkeys):
    s = cert["signature"]
    msg = jcs_bytes({k: v for k, v in cert.items() if k != "signature"})
    for raw in _pubkeys(pubkeys):
        try:
            MLDSA65PublicKey.from_public_bytes(raw).verify(bytes.fromhex(s[8:]), msg, context=b"")
            return "sha256:" + hashlib.sha256(raw).hexdigest()
        except (InvalidSignature, ValueError, TypeError):
            continue
    raise ValueError("bad signature")


def _flip_auto(cert, parties, result):
    reveals = result["reveals"]
    for i, e in enumerate(reveals):
        _req(commitment_of({"nonce": e["nonce"]}, e["salt"]) == parties[i]["commitment"], "bad commitment")
    nonces = [r["nonce"] for r in reveals]
    rec, _ = _flip(cert["deal_id"], result, parties, [{"nonce": n} for n in nonces], [r["salt"] for r in reveals])
    _req(jcs_bytes(rec) == jcs_bytes(result), "result mismatch")


def _v_input(mech, params, inp):
    _req(isinstance(inp, dict), "bad input")
    if mech == "overlap.v1":
        _req(set(inp) == {"tags"}, "bad input keys")
        max_items = (params or {}).get("max_items")
        _req(type(max_items) is int and 1 <= max_items <= 1000, "bad max_items")
        tags = inp["tags"]
        _req(isinstance(tags, list) and len(tags) <= max_items, "bad tags")
        _req(all(is_lower_hex(t, 32, 32) for t in tags) and all(a < b for a, b in itertools.pairwise(tags)), "bad tags order")
        return
    key = {"auction.v1": "bid", "settle.v1": "bound", "flip.v1": "nonce"}[mech]
    _req(set(inp) == {key}, "bad input keys")
    v = inp[key]
    _req(is_lower_hex(v, 16, 64) if key == "nonce" else type(v) is int and 0 <= v <= MAX_BID, "bad input value")


def _normalize(mech, params, reveals, parties):
    by_pos, out = {p["index"]: p for p in parties}, {}
    for e in _seq(reveals, "bad reveals"):
        if not isinstance(e, dict):
            e = {
                "index": getattr(e, "party_index", getattr(e, "index", None)),
                "input": getattr(e, "input", None),
                "salt": getattr(e, "salt", None),
            }
        idx, inp, salt = e.get("index", e.get("party_index")), e.get("input"), e.get("salt")
        inp = {"nonce": e["nonce"]} if inp is None and "nonce" in e else inp
        _req(type(idx) is int and idx not in out and idx in by_pos, "bad reveal index")
        party = by_pos[idx]
        _req(not party.get("did_not_bid"), "did_not_bid reveal")
        _v_input(mech, params, inp) if mech is not None else (
            _req(isinstance(inp, dict), "bad input"),
            validate_value(inp, ValueError),
        )
        validate_salt(salt)
        _req(commitment_of(inp, salt) == party.get("commitment"), "bad commitment")
        out[idx] = (inp, salt)
    return out


def _params(mech, result):
    if mech == "auction.v1":
        p = {"direction": result["direction"], "unit": result["unit"], "min_commits": result["min_commits"]}
        if "bound" in result:
            p["bound"] = result["bound"]
        return p
    if mech == "settle.v1":
        return {"unit": result["unit"]}
    if mech == "overlap.v1":
        return {"mode": result["mode"], "max_items": result["max_items"]}
    return {"candidates": result["candidates"], "pick": result["pick"]}


def _verify_certificate_fp(cert, *, pubkeys, reveals=None):
    value = _load(cert)
    outcome, mech, parties, result = _structural(value)
    fp = _verify_sig(value, pubkeys)
    if outcome == "COMPUTED" and mech == "flip.v1":
        _flip_auto(value, parties, result)
    if reveals is not None:
        _req(outcome != "VOID", "VOID reveals: use verify_commitments")
        params = _params(mech, result)
        by_idx = _normalize(mech, params, reveals, parties)
        active = [p for p in parties if not p.get("did_not_bid")]
        _req(set(by_idx) == {p["index"] for p in active}, "reveals must cover active")
        ins, salts = [by_idx[p["index"]][0] for p in active], [by_idx[p["index"]][1] for p in active]
        rec, _ = compute_result(mech, value["deal_id"], params, active, ins, salts)
        _req(jcs_bytes(rec) == jcs_bytes(result), "result mismatch")
    return fp


def verify_certificate(cert, *, pubkeys, reveals=None):
    _verify_certificate_fp(cert, pubkeys=pubkeys, reveals=reveals)
    return True


def verify_commitments(cert, reveals, *, pubkeys=None):
    value = _load(cert)
    outcome, mech, parties, result = _structural(value)
    if pubkeys is not None:
        _verify_sig(value, pubkeys)
    if outcome == "COMPUTED" and mech == "flip.v1":
        _flip_auto(value, parties, result)
    _req(_normalize(None, None, reveals, parties), "empty reveals")
    return True
