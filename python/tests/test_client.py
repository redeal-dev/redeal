import pytest

from redeal.client import DealExpiredError, ExpectMismatch, RedealClient, SealReceipt
from redeal.jcs import commitment_of, jcs_bytes, parse_strict

DEAL = "d_" + "ab" * 32
CERT = "c_" + "cd" * 32
TOKEN = "it_" + "ef" * 32
SALT = "aa" * 32


def resp(status=200, obj=None, headers=None):
    body = b"" if obj is None else obj if isinstance(obj, bytes) else jcs_bytes(obj)
    return status, headers or {}, body


def err(status, code, headers=None):
    return resp(status, {"error": code, "message": code}, headers)


def deal_payload(
    state="OPEN",
    *,
    your=0,
    revealed=False,
    committed=False,
    did_not_bid=False,
    bound=500,
    cert_id=None,
    mechanism="auction.v1",
    params=None,
):
    if params is None:
        params = {"direction": "reverse", "unit": "USD_CENTS", "min_commits": 2, "item": "widgets"}
        if bound is not None:
            params["bound"] = bound
    parties = []
    for i, label in enumerate(["a", "b"]):
        party = {
            "index": i,
            "label": label,
            "committed": committed and i == 0,
            "did_not_bid": did_not_bid and i == 0,
            "revealed": revealed and i == 0,
        }
        parties.append(party)
    return {
        "deal_id": DEAL,
        "mechanism": mechanism,
        "params": params,
        "terms_hash": "sha256:" + "11" * 32,
        "external_ref": "rfq-1",
        "state": state,
        "server_now": 1000,
        "commit_deadline": 1000,
        "reveal_deadline": 1600,
        "your_party_index": your,
        "cert_id": cert_id,
        "parties": parties,
    }


class FakeTransport:
    def __init__(self):
        self.calls = []
        self.gets = []
        self.commits = []
        self.reveals = []
        self.certs = []
        self.default_get = None

    def __call__(self, method, path, body, headers):
        self.calls.append((method, path, body, headers))
        if method == "GET" and path.startswith("/v1/deals/"):
            if self.gets:
                return self.gets.pop(0)
            return resp(200, self.default_get)
        if method == "POST" and path.endswith("/commit"):
            return self.commits.pop(0) if self.commits else resp(200, {"state": "COMMITTING"})
        if method == "POST" and path.endswith("/reveal"):
            return self.reveals.pop(0) if self.reveals else resp(200, {"state": "REVEALING"})
        if method == "GET" and path.startswith("/v1/certificates/"):
            return self.certs.pop(0)
        raise AssertionError(f"unexpected {method} {path}")

    def count(self, suffix):
        return sum(1 for _, path, _, _ in self.calls if path.endswith(suffix))


def test_wait_certificate_times_out_under_persistent_429():
    fake = FakeTransport()
    fake.gets = [err(429, "RATE_LIMITED", {"retry-after": "0"}) for _ in range(50)]
    client = make_client(fake)
    with pytest.raises(TimeoutError):
        client.wait_certificate(DEAL, TOKEN, auto_reveal=False, timeout_s=0.05)


def make_client(fake):
    client = RedealClient(base_url="https://example.test", transport=fake, timeout=5)
    client._poll_s = 0
    return client


def receipt_for(inp=None, salt=SALT):
    inp = inp or {"bid": 1}
    return SealReceipt(DEAL, 0, TOKEN, commitment_of(inp, salt), inp, salt)


def test_prepare_seal_expect_success():
    fake = FakeTransport()
    fake.gets = [resp(200, deal_payload())]
    client = make_client(fake)
    expect = {
        "mechanism": "auction.v1",
        "item": "widgets",
        "terms_hash": "sha256:" + "11" * 32,
        "external_ref": "rfq-1",
        "parties_count": 2,
        "min_commits": 2,
        "role": None,
        "unit": "USD_CENTS",
        "direction": "reverse",
        "bound": 500,
        "min_reveal_ttl_s": 600,
    }
    receipt = client.prepare_seal(DEAL, TOKEN, {"bid": 123}, expect=expect, salt=SALT)
    assert receipt.commitment == commitment_of({"bid": 123}, SALT)
    assert receipt.party_index == 0
    assert fake.count("/commit") == 0 and fake.count("/reveal") == 0


def test_prepare_seal_bound_none_and_unknown_and_ttl_mismatch():
    for expect in ({"bound": None}, {"bogus": 1}, {"min_reveal_ttl_s": 601}):
        fake = FakeTransport()
        fake.gets = [resp(200, deal_payload())]
        with pytest.raises(ExpectMismatch):
            make_client(fake).prepare_seal(DEAL, TOKEN, {"bid": 1}, expect=expect, salt=SALT)


def test_prepare_seal_bound_none_ok_when_absent():
    fake = FakeTransport()
    fake.gets = [resp(200, deal_payload(bound=None))]
    receipt = make_client(fake).prepare_seal(DEAL, TOKEN, {"bid": 1}, expect={"bound": None}, salt=SALT)
    assert receipt.party_index == 0


def test_prepare_seal_flip_auto_nonce_and_candidates():
    fake = FakeTransport()
    payload = deal_payload(mechanism="flip.v1", params={"candidates": ["bob", "alice"], "pick": 1})
    fake.gets = [resp(200, payload)]
    receipt = make_client(fake).prepare_seal(DEAL, TOKEN, None, expect={"candidates": ["alice", "bob"], "pick": 1}, salt=SALT)
    assert len(receipt.input["nonce"]) == 64


def test_prepare_seal_rejects_did_not_bid_and_bad_input():
    fake = FakeTransport()
    fake.gets = [resp(200, deal_payload("COMMITTING", did_not_bid=True))]
    with pytest.raises(ValueError):
        make_client(fake).prepare_seal(DEAL, TOKEN, {"bid": 1}, expect={}, salt=SALT)
    fake = FakeTransport()
    fake.gets = [resp(200, deal_payload())]
    with pytest.raises(ValueError):
        make_client(fake).prepare_seal(DEAL, TOKEN, {"bid": True}, expect={}, salt=SALT)


def test_seal_retries_429_same_commitment():
    fake = FakeTransport()
    fake.gets = [resp(200, deal_payload())]
    fake.commits = [err(429, "RATE_LIMITED", {"Retry-After": "0"}), resp(200, {"state": "COMMITTING"})]
    receipt = make_client(fake).seal(DEAL, TOKEN, {"bid": 7}, expect={}, salt=SALT)
    commits = [parse_strict(body) for _, path, body, _ in fake.calls if path.endswith("/commit")]
    assert len(commits) == 2
    assert commits[0]["commitment"] == commits[1]["commitment"] == receipt.commitment


def test_wait_certificate_multi_tick_reveal_once_and_503_get():
    fake = FakeTransport()
    fake.gets = [
        resp(200, deal_payload("COMMITTING")),
        resp(200, deal_payload("REVEALING")),
        resp(200, deal_payload("REVEALING", revealed=True)),
        err(503, "SIGNER_UNAVAILABLE", {"Retry-After": "0"}),
        resp(200, deal_payload("CERTIFIED", cert_id=CERT)),
    ]
    fake.reveals = [resp(200, {"state": "REVEALING"})]
    cert = {"cert_id": CERT, "outcome": "COMPUTED", "result": {"price": 1}}
    fake.certs = [resp(200, cert)]
    result = make_client(fake).wait_certificate(DEAL, TOKEN, receipt=receipt_for())
    assert result == cert
    assert fake.count("/reveal") == 1
    assert any(path == f"/v1/certificates/{CERT}" for _, path, _, _ in fake.calls)


def test_wait_certificate_crash_wipe_re_reveals():
    fake = FakeTransport()
    fake.gets = [
        resp(200, deal_payload("REVEALING")),
        resp(200, deal_payload("REVEALING", revealed=True)),
        resp(200, deal_payload("REVEALING")),
        resp(200, deal_payload("REVEALING", revealed=True)),
        resp(200, deal_payload("CERTIFIED", cert_id=CERT)),
    ]
    fake.reveals = [resp(200, {}), resp(200, {})]
    fake.certs = [resp(200, {"outcome": "COMPUTED"})]
    make_client(fake).wait_certificate(DEAL, TOKEN, receipt=receipt_for())
    assert fake.count("/reveal") == 2


def test_wait_certificate_did_not_bid_observer_no_receipt():
    fake = FakeTransport()
    fake.gets = [
        resp(200, deal_payload("REVEALING", did_not_bid=True)),
        resp(200, deal_payload("CERTIFIED", cert_id=CERT, did_not_bid=True)),
    ]
    fake.certs = [resp(200, {"outcome": "COMPUTED"})]
    make_client(fake).wait_certificate(DEAL, TOKEN)
    assert fake.count("/reveal") == 0


def test_wait_certificate_toctou_expired():
    fake = FakeTransport()
    fake.gets = [resp(200, deal_payload("REVEALING")), resp(200, deal_payload("EXPIRED"))]
    fake.reveals = [err(409, "DEAL_EXPIRED")]
    with pytest.raises(DealExpiredError):
        make_client(fake).wait_certificate(DEAL, TOKEN, receipt=receipt_for())


def test_wait_certificate_receipt_mismatch_and_timeout():
    fake = FakeTransport()
    fake.gets = [resp(200, deal_payload("COMMITTING"))]
    bad = SealReceipt(DEAL, 1, TOKEN, "sha256:" + "00" * 32, {"bid": 1}, SALT)
    with pytest.raises(ValueError):
        make_client(fake).wait_certificate(DEAL, TOKEN, receipt=bad)
    fake = FakeTransport()
    fake.default_get = deal_payload("COMMITTING")
    with pytest.raises(TimeoutError):
        make_client(fake).wait_certificate(DEAL, TOKEN, timeout_s=0.02)


def test_redirect_and_expect_reuse_and_expired_errors():
    from redeal.client import RedealError

    fake = FakeTransport()
    fake.commits = [(308, {}, b"")]
    client = make_client(fake)
    with pytest.raises(RedealError) as exc:
        client.commit_receipt(receipt_for())
    assert exc.value.status == 308

    fake = FakeTransport()
    fake.gets = [resp(200, deal_payload("REVEALING", committed=True))]
    make_client(fake).verify_reuse_expect(DEAL, TOKEN, {"mechanism": "auction.v1", "bound": 500})

    fake = FakeTransport()
    fake.gets = [resp(200, deal_payload())]
    with pytest.raises(ExpectMismatch):
        make_client(fake).prepare_seal(DEAL, TOKEN, {"bid": 1}, expect={"bound": True}, salt=SALT)

    fake = FakeTransport()
    fake.gets = [resp(200, deal_payload("EXPIRED"))]
    with pytest.raises(DealExpiredError):
        make_client(fake).prepare_seal(DEAL, TOKEN, {"bid": 1}, expect={}, salt=SALT)


def test_wait_timeout_zero_polls_once_and_validates_bounds():
    from redeal.client import DealCancelledError

    fake = FakeTransport()
    fake.gets = [resp(200, deal_payload("CERTIFIED", cert_id=CERT))]
    fake.certs = [resp(200, {"cert_id": CERT, "outcome": "COMPUTED"})]
    assert make_client(fake).wait_certificate(DEAL, TOKEN, timeout_s=0)["cert_id"] == CERT

    fake2 = FakeTransport()
    fake2.gets = [resp(200, deal_payload("OPEN"))]
    with pytest.raises(TimeoutError):
        make_client(fake2).wait_certificate(DEAL, TOKEN, timeout_s=0)
    assert fake2.count(DEAL) == 1

    for bad in (-1, float("nan"), float("inf"), True):
        with pytest.raises(ValueError):
            make_client(FakeTransport()).wait_certificate(DEAL, TOKEN, timeout_s=bad)

    fake3 = FakeTransport()
    fake3.gets = [resp(200, deal_payload("CANCELLED"))]
    with pytest.raises(DealCancelledError):
        make_client(fake3).wait_certificate(DEAL, TOKEN)

    # Persistent 503 on POST /reveal during REVEALING must respect timeout_s (no busy loop).
    fake4 = FakeTransport()
    fake4.default_get = deal_payload("REVEALING", committed=True)
    fake4.reveals = [err(503, "SIGNER_UNAVAILABLE", {"retry-after": "0"}) for _ in range(50)]
    with pytest.raises(TimeoutError):
        make_client(fake4).wait_certificate(DEAL, TOKEN, receipt=receipt_for(), timeout_s=0.04)

    # expect["candidates"] is invalid on non-flip.v1 mechanisms.
    fake5 = FakeTransport()
    fake5.gets = [resp(200, deal_payload())]
    with pytest.raises(ExpectMismatch):
        make_client(fake5).prepare_seal(DEAL, TOKEN, {"bid": 1}, expect={"candidates": ["a", "b"]}, salt=SALT)

    # server_now > server_deadline timeout, missing receipt in REVEALING, and VOID inspect -> DEAL_VOID.
    from redeal.client import RedealError

    fake6 = FakeTransport()
    p_slow1 = deal_payload("OPEN")
    p_slow2 = deal_payload("OPEN")
    p_slow2["server_now"] = 1005
    fake6.gets = [resp(200, p_slow1), resp(200, p_slow2)]
    with pytest.raises(TimeoutError):
        make_client(fake6).wait_certificate(DEAL, TOKEN, auto_reveal=False, timeout_s=2)

    fake7 = FakeTransport()
    fake7.gets = [resp(200, deal_payload("REVEALING", committed=True))]
    with pytest.raises(ValueError, match="receipt required"):
        make_client(fake7).wait_certificate(DEAL, TOKEN, receipt=None, auto_reveal=True)

    fake8 = FakeTransport()
    fake8.gets = [resp(200, deal_payload("VOID"))]
    with pytest.raises(RedealError) as exc_v:
        make_client(fake8).prepare_seal(DEAL, TOKEN, {"bid": 1}, expect={}, salt=SALT)
    assert exc_v.value.code == "DEAL_VOID"

    # wait_certificate(timeout_s=0) resolves both reveal-returning-cert_id and 409 TOCTOU cleanly.
    fake9 = FakeTransport()
    fake9.gets = [resp(200, deal_payload("REVEALING", committed=True))]
    fake9.reveals = [resp(200, {"deal_id": DEAL, "state": "CERTIFIED", "cert_id": CERT})]
    fake9.certs = [resp(200, {"cert_id": CERT, "outcome": "COMPUTED"})]
    assert make_client(fake9).wait_certificate(DEAL, TOKEN, receipt=receipt_for(), timeout_s=0)["cert_id"] == CERT

    fake10 = FakeTransport()
    fake10.gets = [resp(200, deal_payload("REVEALING", committed=True)), resp(200, deal_payload("VOID", cert_id=CERT))]
    fake10.reveals = [err(409, "DEAL_VOID")]
    fake10.certs = [resp(200, {"cert_id": CERT, "outcome": "VOID"})]
    assert make_client(fake10).wait_certificate(DEAL, TOKEN, receipt=receipt_for(), timeout_s=0)["outcome"] == "VOID"


def test_long_poll_and_retry_recovery():
    fake = FakeTransport()
    fake.gets = [resp(200, deal_payload("OPEN")), resp(200, deal_payload("CERTIFIED", cert_id=CERT))]
    fake.certs = [resp(200, {"cert_id": CERT, "outcome": "COMPUTED"})]
    cert = make_client(fake).wait_certificate(DEAL, TOKEN, auto_reveal=False, timeout_s=10)
    assert cert["cert_id"] == CERT
    get_paths = [p for m, p, _, _ in fake.calls if m == "GET" and p.startswith("/v1/deals/")]
    assert get_paths[0] == f"/v1/deals/{DEAL}"
    assert "after_state=OPEN&wait_s=" in get_paths[1]

    with pytest.raises(ValueError, match="after_state"):
        make_client(fake).get_deal(DEAL, TOKEN, after_state="BOGUS", wait_s=5)
    with pytest.raises(ValueError, match="wait_s"):
        make_client(fake).get_deal(DEAL, TOKEN, after_state="OPEN", wait_s=0)
    with pytest.raises(ValueError, match="wait_s"):
        make_client(fake).get_deal(DEAL, TOKEN, after_state="OPEN", wait_s=26)

    # Client(timeout=None) supports long-poll, and reveal retry does not stall in REVEALING long-poll.
    none_client = RedealClient(base_url="https://example.test", transport=fake, timeout=None)
    fake.gets = [resp(200, deal_payload("COMMITTING"))]
    assert none_client.get_deal(DEAL, TOKEN, after_state="OPEN", wait_s=5).state == "COMMITTING"

    retry_fake = FakeTransport()
    retry_fake.gets = [
        resp(200, deal_payload("REVEALING", committed=True)),
        resp(200, deal_payload("REVEALING", committed=True)),
    ]
    retry_fake.reveals = [
        err(503, "SIGNER_UNAVAILABLE", {"retry-after": "0"}),
        resp(200, {"deal_id": DEAL, "state": "CERTIFIED", "cert_id": CERT}),
    ]
    retry_fake.certs = [resp(200, {"cert_id": CERT, "outcome": "COMPUTED"})]
    assert make_client(retry_fake).wait_certificate(DEAL, TOKEN, receipt=receipt_for(), timeout_s=10)["cert_id"] == CERT
    second_get = [p for m, p, _, _ in retry_fake.calls if m == "GET" and p.startswith("/v1/deals/")][1]
    assert "?" not in second_get


def test_overlap_client_seal_and_validation():
    t1, t2, t3 = f"{1:064x}", f"{2:064x}", f"{3:064x}"
    fake = FakeTransport()
    overlap_deal = {
        "deal_id": DEAL,
        "mechanism": "overlap.v1",
        "params": {"mode": "count", "max_items": 2},
        "state": "OPEN",
        "server_now": 100,
        "commit_deadline": 200,
        "reveal_deadline": 300,
        "your_party_index": 0,
        "parties": [
            {"index": 0, "label": "a", "committed": False, "did_not_bid": False, "revealed": False},
            {"index": 1, "label": "b", "committed": False, "did_not_bid": False, "revealed": False},
        ],
    }
    fake.gets = [resp(200, overlap_deal)] * 8
    client = make_client(fake)
    r = client.seal(
        DEAL,
        TOKEN,
        {"tags": [t1, t2]},
        expect={"mechanism": "overlap.v1", "mode": "count", "max_items": 2},
        salt=SALT,
    )
    assert r.input == {"tags": [t1, t2]}

    with pytest.raises(ExpectMismatch):
        client.prepare_seal(DEAL, TOKEN, {"tags": [t1]}, expect={"mode": "tags"}, salt=SALT)
    with pytest.raises(ExpectMismatch):
        client.prepare_seal(DEAL, TOKEN, {"tags": [t1]}, expect={"max_items": 10}, salt=SALT)
    for bad in (
        {"tags": [t2, t1]},
        {"tags": [t1, t1]},
        {"tags": [t1, t2, t3]},
        {"tags": ["AA" * 32]},
        {"tags": [t1], "extra": 1},
    ):
        with pytest.raises(ValueError):
            client.prepare_seal(DEAL, TOKEN, bad, expect={"mechanism": "overlap.v1"}, salt=SALT)

    from redeal.client import _validate_input

    with pytest.raises(ValueError, match="at most 1000"):
        _validate_input("overlap.v1", {"tags": [f"{i:064x}" for i in range(1, 1002)]})
    with pytest.raises(ValueError, match="max_items"):
        _validate_input("overlap.v1", {"tags": [t1]}, {"max_items": True})
