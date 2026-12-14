import hashlib
import io
import json
import stat
from pathlib import Path

from redeal.cli import main
from redeal.client import Deal, DealParty, ExpectMismatch, SealReceipt
from redeal.jcs import commitment_of

DEAL = "d_" + "ab" * 32
CT = "ct_" + "cd" * 32
IT = "it_" + "ef" * 32


class StubClient:
    def __init__(self):
        self.prepare_calls = 0
        self.commit_calls = []
        self.wait_outcome = "COMPUTED"
        self.committed = False
        self.last_prepare_input = None
        self.last_create = None
        self.reveal_calls = []

    def create_deal(self, mechanism, parties, params, commit_ttl_s, reveal_ttl_s, terms_hash=None, external_ref=None):
        self.last_create = (mechanism, parties, params)
        plist = [DealParty(index=i, label=p["label"], role=p.get("role"), invite_token=IT) for i, p in enumerate(parties)]
        return Deal(
            deal_id=DEAL,
            mechanism=mechanism,
            params=params,
            terms_hash=terms_hash,
            external_ref=external_ref,
            state="OPEN",
            server_now=1000,
            commit_deadline=1300,
            reveal_deadline=1600,
            creator_token=CT,
            your_party_index=0,
            parties=plist,
        )

    def get_deal(self, deal_id, token):
        return Deal(
            deal_id=deal_id,
            mechanism="auction.v1",
            params={"direction": "reverse", "unit": "USD_CENTS"},
            state="OPEN",
            server_now=1000,
            commit_deadline=1300,
            reveal_deadline=1600,
            creator_token=CT,
            your_party_index=0,
            parties=[DealParty(index=0, label="a", committed=self.committed), DealParty(index=1, label="b")],
        )

    def cancel_deal(self, deal_id, creator_token):
        return {"deal_id": deal_id, "state": "CANCELLED"}

    def verify_reuse_expect(self, deal_id, invite_token, expect):
        if expect and expect.get("mechanism") not in (None, "auction.v1"):
            raise ExpectMismatch("expect mechanism mismatch")

    def prepare_seal(self, deal_id, invite_token, input, *, expect, salt=None):
        self.prepare_calls += 1
        if expect and expect.get("mechanism") not in (None, "auction.v1"):
            raise ExpectMismatch("expect mechanism mismatch")
        self.last_prepare_input = input
        value = input if input is not None else {"nonce": "aa" * 32}
        use_salt = salt or "aa" * 32
        return SealReceipt(deal_id, 0, invite_token, commitment_of(value, use_salt), value, use_salt)

    def commit_receipt(self, receipt):
        self.commit_calls.append(receipt)
        return {"deal_id": receipt.deal_id, "state": "COMMITTING"}

    def reveal(self, deal_id, invite_token, input, salt):
        self.reveal_calls.append((deal_id, input, salt))
        return {"state": "REVEALING"}

    def wait_certificate(self, deal_id, token, *, receipt=None, auto_reveal=True, timeout_s=None):
        return {"cert_id": "c_" + "12" * 32, "outcome": self.wait_outcome, "result": None if self.wait_outcome == "VOID" else {}}

    def _retry(self, fn, **_):
        return fn()

    def _sleep(self, *_):
        pass

    def get_certificate(self, cert_id):
        return {"cert_id": cert_id, "outcome": "COMPUTED"}

    def status(self):
        return {"version": "2.0.0", "now_utc": 1000}


def factory_for(stub, _unused=None):
    return lambda _url: stub


def pending_file(state_dir, token=IT):
    files = list(Path(state_dir).glob(f"{DEAL}.*.json"))
    return files[0] if files else None


def test_create_json(capsys):
    made = []
    stub = StubClient()
    rc = main(
        [
            "create",
            "--mechanism",
            "auction.v1",
            "--party",
            "a",
            "--party",
            "b",
            "--params",
            '{"direction":"reverse","unit":"USD"}',
            "--json",
        ],
        client_factory=factory_for(stub, made),
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["deal_id"] == DEAL and out["creator_token"] == CT
    assert out["parties"][0]["invite_token"] == IT


def test_seal_pending_0600_and_reuse(tmp_path, capsys):
    made = []
    stub = StubClient()
    factory = factory_for(stub, made)
    state = str(tmp_path / "state")
    rc = main(["seal", DEAL, "--token", IT, "--input", '{"bid":5}', "--no-expect", "--state-dir", state], client_factory=factory)
    assert rc == 0
    path = pending_file(state)
    assert path is not None
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stub.prepare_calls == 1
    before = path.read_text()
    capsys.readouterr()
    rc = main(["seal", DEAL, "--token", IT, "--input", '{"bid":5}', "--no-expect", "--state-dir", state], client_factory=factory)
    assert rc == 0
    assert stub.prepare_calls == 1
    assert path.read_text() == before


def test_seal_overwrite_keeps_0600(tmp_path):
    stub = StubClient()
    state = str(tmp_path / "state")
    rc = main(
        ["seal", DEAL, "--token", IT, "--input", '{"bid":5}', "--no-expect", "--state-dir", state],
        client_factory=factory_for(stub, []),
    )
    assert rc == 0
    path = pending_file(state)
    path.chmod(0o644)
    rc = main(
        ["seal", DEAL, "--token", IT, "--input", '{"bid":5}', "--no-expect", "--state-dir", state],
        client_factory=factory_for(stub, []),
    )
    assert rc == 0
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_seal_reuse_rechecks_expect_exit5(tmp_path):
    stub = StubClient()
    state = str(tmp_path / "state")
    rc = main(
        ["seal", DEAL, "--token", IT, "--input", '{"bid":5}', "--no-expect", "--state-dir", state],
        client_factory=factory_for(stub, []),
    )
    assert rc == 0
    rc = main(
        ["seal", DEAL, "--token", IT, "--input", '{"bid":5}', "--expect-mechanism", "settle.v1", "--state-dir", state],
        client_factory=factory_for(stub, []),
    )
    assert rc == 5


def test_seal_expect_mismatch_exit5(tmp_path):
    stub = StubClient()
    rc = main(
        ["seal", DEAL, "--token", IT, "--input", '{"bid":5}', "--expect-mechanism", "settle.v1", "--state-dir", str(tmp_path)],
        client_factory=factory_for(stub, []),
    )
    assert rc == 5


def test_seal_input_stdin(tmp_path, monkeypatch):
    stub = StubClient()
    monkeypatch.setattr("sys.stdin", io.StringIO('{"bid":9}'))
    rc = main(
        ["seal", DEAL, "--token", IT, "--input-stdin", "--no-expect", "--state-dir", str(tmp_path)],
        client_factory=factory_for(stub, []),
    )
    assert rc == 0
    assert stub.last_prepare_input == {"bid": 9}


def test_seal_differing_input_committed_refused(tmp_path):
    stub = StubClient()
    stub.committed = True
    state = tmp_path / "state"
    state.mkdir()
    digest = hashlib.sha256(IT.encode()).hexdigest()[:12]
    receipt = SealReceipt(DEAL, 0, IT, commitment_of({"bid": 1}, "aa" * 32), {"bid": 1}, "aa" * 32)
    (state / f"{DEAL}.{digest}.json").write_text(receipt.to_json())
    rc = main(
        ["seal", DEAL, "--token", IT, "--input", '{"bid":2}', "--no-expect", "--force", "--state-dir", str(state)],
        client_factory=factory_for(stub, []),
    )
    assert rc == 1
    assert stub.commit_calls == []


def test_verify_bad_cert_exit6(tmp_path, capsys):
    cert = tmp_path / "cert.json"
    cert.write_text("{}")
    pub = "mldsa65:" + "00" * 1952
    rc = main(["verify", str(cert), "--pubkey", pub], client_factory=factory_for(StubClient(), []))
    assert rc == 6


def test_wait_void_exit2_and_computed_exit0(tmp_path, capsys):
    stub = StubClient()
    factory = factory_for(stub, [])
    stub.wait_outcome = "VOID"
    assert main(["wait", DEAL, "--token", IT, "--state-dir", str(tmp_path)], client_factory=factory) == 2
    stub.wait_outcome = "COMPUTED"
    assert main(["wait", DEAL, "--token", IT, "--state-dir", str(tmp_path)], client_factory=factory) == 0


def test_cli_security_and_usage_exit_codes(tmp_path):
    stub = StubClient()
    factory = factory_for(stub, [])
    assert main(["seal", "../evil", "--token", IT, "--input", '{"bid":1}', "--no-expect", "--state-dir", str(tmp_path)], client_factory=factory) == 1
    assert main(["seal", DEAL, "--token", IT, "--input", '{"bid":1}', "--state-dir", str(tmp_path)], client_factory=factory) == 1
    assert main(["wait", DEAL, "--bad-flag"], client_factory=factory) == 1
    assert main(["seal", DEAL, "--token", IT, "--input", '{"bid":1}', "--no-expect", "--state-dir", str(tmp_path)], client_factory=factory) == 0
    assert main(["seal", DEAL, "--token", IT, "--input", '{"bid":2}', "--no-expect", "--state-dir", str(tmp_path)], client_factory=factory) == 1
    assert main(["seal", DEAL, "--token", IT, "--input", '{"bid":2}', "--no-expect", "--force", "--state-dir", str(tmp_path)], client_factory=factory) == 0
    bad_link = tmp_path / "sym.json"
    bad_link.symlink_to(tmp_path / "missing")
    assert main(["reveal", DEAL, "--token", IT, "--receipt-file", str(bad_link)], client_factory=factory) == 1
    other_r = tmp_path / "other.json"
    other_r.write_text(SealReceipt(DEAL, 0, "it_" + "00" * 32, "sha256:" + "11" * 32, {"bid": 1}, "aa" * 32).to_json())
    assert main(["reveal", DEAL, "--token", IT, "--receipt-file", str(other_r)], client_factory=factory) == 1


def test_cli_replay_null_params_conflict_and_basic_commands(tmp_path):
    stub = StubClient()
    factory = factory_for(stub, [])
    cert = tmp_path / "c.json"
    cert.write_text("{}")
    replay = tmp_path / "r.json"
    replay.write_text("null")
    assert main(["verify", str(cert), "--pubkey", "mldsa65:" + "00" * 1952, "--replay", str(replay)], client_factory=factory) == 6

    pf = tmp_path / "p.json"
    pf.write_text('{"direction":"reverse","unit":"USD"}')
    assert main(["create", "--mechanism", "auction.v1", "--party", "a", "--party", "b", "--params", "{}", "--params-file", str(pf)], client_factory=factory) == 1
    assert main(["cancel", DEAL, "--token", CT], client_factory=factory) == 0
    assert main(["status"], client_factory=factory) == 0
    assert main(["cert", "c_" + "12" * 32], client_factory=factory) == 0
    assert main(["wait", DEAL, "--token", IT, "--until", "REVEALING", "--timeout", "0"], client_factory=factory) == 1
    assert main(["seal", DEAL, "--token", IT, "--input-file", "", "--no-expect", "--state-dir", str(tmp_path)], client_factory=factory) == 1
    assert main(["verify", str(cert), "--pubkey", "mldsa65:" + "00" * 1952, "--replay", ""], client_factory=factory) == 6

    from redeal.client import DealExpiredError, RedealError

    class ErrStub(StubClient):
        def reveal(self, deal_id, invite_token, input, salt):
            raise RedealError(409, "DEAL_VOID", "void")

        def get_deal(self, deal_id, token):
            raise DealExpiredError(409, "DEAL_EXPIRED", "expired")

    rfile = tmp_path / "r.json"
    rfile.write_text(SealReceipt(DEAL, 0, IT, "sha256:" + "11" * 32, {"bid": 1}, "aa" * 32).to_json())
    assert main(["reveal", DEAL, "--token", IT, "--receipt-file", str(rfile)], client_factory=factory_for(ErrStub(), [])) == 2
    assert main(["cert", DEAL, "--token", IT], client_factory=factory_for(ErrStub(), [])) == 3
    assert main(["seal", DEAL, "--token", IT, "--input", '{"bid":1}', "--no-expect", "--state-dir", ""], client_factory=factory) == 1

    # Extra CLI coverage: --buyer/--seller, --params-stdin, --reveal --input-stdin, --cert --wait, --wait --until REVEALING.
    monkeypatch_in = io.StringIO('{"unit":"USD"}')
    orig_stdin = __import__("sys").stdin
    try:
        __import__("sys").stdin = monkeypatch_in
        assert main(["create", "--mechanism", "settle.v1", "--buyer", "b", "--seller", "s", "--params-stdin"], client_factory=factory) == 0
        assert stub.last_create[2] == {"unit": "USD"}
        __import__("sys").stdin = io.StringIO('{"bid":77}')
        assert main(["reveal", DEAL, "--token", IT, "--input-stdin", "--salt", "aa" * 32], client_factory=factory) == 0
        assert stub.reveal_calls[-1][1] == {"bid": 77}
    finally:
        __import__("sys").stdin = orig_stdin
    assert main(["cert", DEAL, "--token", IT, "--wait", "--state-dir", str(tmp_path)], client_factory=factory) == 0

    class VoidSeal(StubClient):
        def prepare_seal(self, deal_id, invite_token, input, *, expect, salt=None):
            raise RedealError(409, "DEAL_VOID", "void")

        def get_deal(self, deal_id, token):
            return Deal(deal_id=deal_id, state="VOID")

    assert main(["seal", DEAL, "--token", IT, "--input", '{"bid":1}', "--no-expect", "--state-dir", str(tmp_path)], client_factory=factory_for(VoidSeal(), [])) == 2
    assert main(["wait", DEAL, "--token", IT, "--until", "REVEALING"], client_factory=factory_for(VoidSeal(), [])) == 2
