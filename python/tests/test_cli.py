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

    def get_deal(self, deal_id, token, *, after_state=None, wait_s=None):
        self.last_wait = (after_state, wait_s)
        state = getattr(self, "wait_state", "OPEN")
        return Deal(
            deal_id=deal_id,
            mechanism="auction.v1",
            params={"direction": "reverse", "unit": "USD_CENTS"},
            state=state,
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


def factory_for(stub):
    return lambda _url: stub


def pending_file(state_dir, token=IT):
    files = list(Path(state_dir).glob(f"{DEAL}.*.json"))
    return files[0] if files else None


def test_create_json(capsys):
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
        client_factory=factory_for(stub),
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["deal_id"] == DEAL and out["creator_token"] == CT
    assert out["parties"][0]["invite_token"] == IT


def test_seal_pending_0600_and_reuse(tmp_path, capsys):
    stub = StubClient()
    factory = factory_for(stub)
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
        client_factory=factory_for(stub),
    )
    assert rc == 0
    path = pending_file(state)
    path.chmod(0o644)
    rc = main(
        ["seal", DEAL, "--token", IT, "--input", '{"bid":5}', "--no-expect", "--state-dir", state],
        client_factory=factory_for(stub),
    )
    assert rc == 0
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_seal_reuse_rechecks_expect_exit5(tmp_path):
    stub = StubClient()
    state = str(tmp_path / "state")
    rc = main(
        ["seal", DEAL, "--token", IT, "--input", '{"bid":5}', "--no-expect", "--state-dir", state],
        client_factory=factory_for(stub),
    )
    assert rc == 0
    rc = main(
        ["seal", DEAL, "--token", IT, "--input", '{"bid":5}', "--expect-mechanism", "settle.v1", "--state-dir", state],
        client_factory=factory_for(stub),
    )
    assert rc == 5


def test_seal_expect_mismatch_exit5(tmp_path):
    stub = StubClient()
    rc = main(
        ["seal", DEAL, "--token", IT, "--input", '{"bid":5}', "--expect-mechanism", "settle.v1", "--state-dir", str(tmp_path)],
        client_factory=factory_for(stub),
    )
    assert rc == 5


def test_seal_input_stdin(tmp_path, monkeypatch):
    stub = StubClient()
    monkeypatch.setattr("sys.stdin", io.StringIO('{"bid":9}'))
    rc = main(
        ["seal", DEAL, "--token", IT, "--input-stdin", "--no-expect", "--state-dir", str(tmp_path)],
        client_factory=factory_for(stub),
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
        client_factory=factory_for(stub),
    )
    assert rc == 1
    assert stub.commit_calls == []


def test_verify_bad_cert_exit6(tmp_path, capsys):
    cert = tmp_path / "cert.json"
    cert.write_text("{}")
    pub = "mldsa65:" + "00" * 1952
    rc = main(["verify", str(cert), "--pubkey", pub], client_factory=factory_for(StubClient()))
    assert rc == 6


def test_wait_void_exit2_and_computed_exit0(tmp_path, capsys):
    stub = StubClient()
    factory = factory_for(stub)
    stub.wait_outcome = "VOID"
    assert main(["wait", DEAL, "--token", IT, "--state-dir", str(tmp_path)], client_factory=factory) == 2
    stub.wait_outcome = "COMPUTED"
    assert main(["wait", DEAL, "--token", IT, "--state-dir", str(tmp_path)], client_factory=factory) == 0


def test_cli_security_and_usage_exit_codes(tmp_path):
    stub = StubClient()
    factory = factory_for(stub)
    assert (
        main(
            ["seal", "../evil", "--token", IT, "--input", '{"bid":1}', "--no-expect", "--state-dir", str(tmp_path)],
            client_factory=factory,
        )
        == 1
    )
    assert main(["seal", DEAL, "--token", IT, "--input", '{"bid":1}', "--state-dir", str(tmp_path)], client_factory=factory) == 1
    assert main(["wait", DEAL, "--bad-flag"], client_factory=factory) == 1
    assert (
        main(
            ["seal", DEAL, "--token", IT, "--input", '{"bid":1}', "--no-expect", "--state-dir", str(tmp_path)],
            client_factory=factory,
        )
        == 0
    )
    assert (
        main(
            ["seal", DEAL, "--token", IT, "--input", '{"bid":2}', "--no-expect", "--state-dir", str(tmp_path)],
            client_factory=factory,
        )
        == 1
    )
    assert (
        main(
            ["seal", DEAL, "--token", IT, "--input", '{"bid":2}', "--no-expect", "--force", "--state-dir", str(tmp_path)],
            client_factory=factory,
        )
        == 0
    )
    bad_link = tmp_path / "sym.json"
    bad_link.symlink_to(tmp_path / "missing")
    assert main(["reveal", DEAL, "--token", IT, "--receipt-file", str(bad_link)], client_factory=factory) == 1
    other_r = tmp_path / "other.json"
    other_r.write_text(SealReceipt(DEAL, 0, "it_" + "00" * 32, "sha256:" + "11" * 32, {"bid": 1}, "aa" * 32).to_json())
    assert main(["reveal", DEAL, "--token", IT, "--receipt-file", str(other_r)], client_factory=factory) == 1


def test_cli_replay_null_params_conflict_and_basic_commands(tmp_path):
    stub = StubClient()
    factory = factory_for(stub)
    cert = tmp_path / "c.json"
    cert.write_text("{}")
    replay = tmp_path / "r.json"
    replay.write_text("null")
    assert main(["verify", str(cert), "--pubkey", "mldsa65:" + "00" * 1952, "--replay", str(replay)], client_factory=factory) == 6

    pf = tmp_path / "p.json"
    pf.write_text('{"direction":"reverse","unit":"USD"}')
    assert (
        main(
            ["create", "--mechanism", "auction.v1", "--party", "a", "--party", "b", "--params", "{}", "--params-file", str(pf)],
            client_factory=factory,
        )
        == 1
    )
    assert main(["cancel", DEAL, "--token", CT], client_factory=factory) == 0
    assert main(["status"], client_factory=factory) == 0
    assert main(["cert", "c_" + "12" * 32], client_factory=factory) == 0
    assert main(["wait", DEAL, "--token", IT, "--until", "REVEALING", "--timeout", "0"], client_factory=factory) == 1
    assert (
        main(["seal", DEAL, "--token", IT, "--input-file", "", "--no-expect", "--state-dir", str(tmp_path)], client_factory=factory)
        == 1
    )
    assert main(["verify", str(cert), "--pubkey", "mldsa65:" + "00" * 1952, "--replay", ""], client_factory=factory) == 6

    from redeal.client import DealExpiredError, RedealError

    class ErrStub(StubClient):
        def reveal(self, deal_id, invite_token, input, salt):
            raise RedealError(409, "DEAL_VOID", "void")

        def get_deal(self, deal_id, token):
            raise DealExpiredError(409, "DEAL_EXPIRED", "expired")

    rfile = tmp_path / "r.json"
    rfile.write_text(SealReceipt(DEAL, 0, IT, "sha256:" + "11" * 32, {"bid": 1}, "aa" * 32).to_json())
    assert main(["reveal", DEAL, "--token", IT, "--receipt-file", str(rfile)], client_factory=factory_for(ErrStub())) == 2
    assert main(["cert", DEAL, "--token", IT], client_factory=factory_for(ErrStub())) == 3
    assert (
        main(["seal", DEAL, "--token", IT, "--input", '{"bid":1}', "--no-expect", "--state-dir", ""], client_factory=factory) == 1
    )

    # Extra CLI coverage: --buyer/--seller, --params-stdin, --reveal --input-stdin, --cert --wait, --wait --until REVEALING.
    monkeypatch_in = io.StringIO('{"unit":"USD"}')
    orig_stdin = __import__("sys").stdin
    try:
        __import__("sys").stdin = monkeypatch_in
        assert (
            main(["create", "--mechanism", "settle.v1", "--buyer", "b", "--seller", "s", "--params-stdin"], client_factory=factory)
            == 0
        )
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

    assert (
        main(
            ["seal", DEAL, "--token", IT, "--input", '{"bid":1}', "--no-expect", "--state-dir", str(tmp_path)],
            client_factory=factory_for(VoidSeal()),
        )
        == 2
    )
    assert main(["wait", DEAL, "--token", IT, "--until", "REVEALING"], client_factory=factory_for(VoidSeal())) == 2


def test_redeal_token_env_var_across_commands(tmp_path, monkeypatch):
    tokens = []

    class TokenStub(StubClient):
        def get_deal(self, deal_id, token):
            tokens.append(("get_deal", token))
            return super().get_deal(deal_id, token)

        def cancel_deal(self, deal_id, creator_token):
            tokens.append(("cancel_deal", creator_token))
            return super().cancel_deal(deal_id, creator_token)

        def prepare_seal(self, deal_id, invite_token, input, *, expect, salt=None):
            tokens.append(("prepare_seal", invite_token))
            return super().prepare_seal(deal_id, invite_token, input, expect=expect, salt=salt)

        def wait_certificate(self, deal_id, token, *, receipt=None, auto_reveal=True, timeout_s=None):
            tokens.append(("wait_certificate", token))
            return super().wait_certificate(deal_id, token, receipt=receipt, auto_reveal=auto_reveal, timeout_s=timeout_s)

        def reveal(self, deal_id, invite_token, input, salt):
            tokens.append(("reveal", invite_token))
            return super().reveal(deal_id, invite_token, input, salt)

    stub = TokenStub()
    factory = factory_for(stub)
    state = str(tmp_path / "state")
    monkeypatch.setenv("REDEAL_TOKEN", f"  {IT}\n")

    assert main(["inspect", DEAL], client_factory=factory) == 0
    assert main(["seal", DEAL, "--input", '{"bid":10}', "--no-expect", "--state-dir", state], client_factory=factory) == 0
    assert main(["reveal", DEAL, "--state-dir", state], client_factory=factory) == 0
    assert main(["wait", DEAL, "--state-dir", state], client_factory=factory) == 0

    class CertReadyStub(TokenStub):
        def get_deal(self, deal_id, token):
            tokens.append(("cert_get_deal", token))
            return {"deal_id": deal_id, "state": "CERTIFIED", "cert_id": "c_" + "12" * 32}

    assert main(["cert", DEAL], client_factory=factory_for(CertReadyStub())) == 0

    monkeypatch.setenv("REDEAL_TOKEN", CT)
    assert main(["cancel", DEAL], client_factory=factory) == 0

    assert tokens == [
        ("get_deal", IT),
        ("prepare_seal", IT),
        ("reveal", IT),
        ("wait_certificate", IT),
        ("cert_get_deal", IT),
        ("cancel_deal", CT),
    ]


def test_token_file_and_salt_file_and_env(tmp_path, monkeypatch):
    monkeypatch.delenv("REDEAL_TOKEN", raising=False)
    monkeypatch.delenv("REDEAL_SALT", raising=False)
    stub = StubClient()
    factory = factory_for(stub)
    state = str(tmp_path / "state")

    tok_file = tmp_path / "token.txt"
    tok_file.write_text(f"{IT}\n")
    assert main(["inspect", DEAL, "--token-file", str(tok_file)], client_factory=factory) == 0
    assert (
        main(
            ["seal", DEAL, "--token-file", str(tok_file), "--input", '{"bid":11}', "--no-expect", "--state-dir", state],
            client_factory=factory,
        )
        == 0
    )
    assert stub.commit_calls[-1].invite_token == IT

    salt_file = tmp_path / "salt.txt"
    salt_file.write_text("bb" * 32 + "\n")
    monkeypatch.setattr("sys.stdin", io.StringIO('{"bid":11}'))
    assert (
        main(
            ["reveal", DEAL, "--token-file", str(tok_file), "--input-stdin", "--salt-file", str(salt_file)], client_factory=factory
        )
        == 0
    )
    assert stub.reveal_calls[-1] == (DEAL, {"bid": 11}, "bb" * 32)

    monkeypatch.setenv("REDEAL_SALT", "cc" * 32 + "\n")
    monkeypatch.setattr("sys.stdin", io.StringIO('{"bid":12}'))
    assert main(["reveal", DEAL, "--token-file", str(tok_file), "--input-stdin"], client_factory=factory) == 0
    assert stub.reveal_calls[-1] == (DEAL, {"bid": 12}, "cc" * 32)


def test_secret_file_symlink_and_conflict_and_missing_errors(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("REDEAL_TOKEN", raising=False)
    monkeypatch.delenv("REDEAL_SALT", raising=False)
    stub = StubClient()
    factory = factory_for(stub)

    real_tok = tmp_path / "real_tok.txt"
    real_tok.write_text(IT)
    sym_tok = tmp_path / "sym_tok.txt"
    sym_tok.symlink_to(real_tok)
    assert main(["inspect", DEAL, "--token-file", str(sym_tok)], client_factory=factory) == 1
    assert "symlink" in capsys.readouterr().err

    real_salt = tmp_path / "real_salt.txt"
    real_salt.write_text("aa" * 32)
    sym_salt = tmp_path / "sym_salt.txt"
    sym_salt.symlink_to(real_salt)
    monkeypatch.setattr("sys.stdin", io.StringIO('{"bid":1}'))
    assert main(["reveal", DEAL, "--token", IT, "--input-stdin", "--salt-file", str(sym_salt)], client_factory=factory) == 1
    assert "symlink" in capsys.readouterr().err

    assert main(["inspect", DEAL, "--token", IT, "--token-file", str(real_tok)], client_factory=factory) == 1
    assert "conflicting" in capsys.readouterr().err
    assert main(["cert", "c_" + "12" * 32, "--token", IT, "--token-file", str(real_tok)], client_factory=factory) == 1
    assert "conflicting" in capsys.readouterr().err
    monkeypatch.setattr("sys.stdin", io.StringIO('{"bid":1}'))
    assert (
        main(
            ["reveal", DEAL, "--token", IT, "--input-stdin", "--salt", "aa" * 32, "--salt-file", str(real_salt)],
            client_factory=factory,
        )
        == 1
    )
    assert "conflicting" in capsys.readouterr().err

    assert main(["inspect", DEAL], client_factory=factory) == 1
    err = capsys.readouterr().err
    assert "REDEAL_TOKEN" in err and "--token-file" in err

    assert main(["cert", DEAL], client_factory=factory) == 1
    err = capsys.readouterr().err
    assert "REDEAL_TOKEN" in err and "--token-file" in err

    bad_file = tmp_path / "bad.txt"
    bad_file.write_text("   \n")
    assert main(["inspect", DEAL, "--token-file", str(bad_file)], client_factory=factory) == 1
    bad_file.write_text("it_abc it_def\n")
    assert main(["inspect", DEAL, "--token-file", str(bad_file)], client_factory=factory) == 1
    assert main(["inspect", DEAL, "--token-file", ""], client_factory=factory) == 1


def test_secret_validation_and_env_edge_cases(tmp_path, monkeypatch, capsys):
    stub = StubClient()
    factory = factory_for(stub)
    monkeypatch.delenv("REDEAL_TOKEN", raising=False)
    monkeypatch.delenv("REDEAL_SALT", raising=False)

    for bad_tok in ("", "   ", "a b"):
        assert main(["inspect", DEAL, "--token", bad_tok], client_factory=factory) == 1
        assert "invalid token" in capsys.readouterr().err

    monkeypatch.setattr("sys.stdin", io.StringIO('{"bid":1}'))
    assert main(["reveal", DEAL, "--token", IT, "--input-stdin", "--salt", ""], client_factory=factory) == 1
    assert "invalid salt" in capsys.readouterr().err

    tok_file = tmp_path / "tok.txt"
    tok_file.write_text("it_\x00abc", encoding="utf-8")
    assert main(["inspect", DEAL, "--token-file", str(tok_file)], client_factory=factory) == 1
    assert "invalid token file" in capsys.readouterr().err

    for bad_text in ("it_café", "it_\x07abc", "\ufeff" + IT):
        tok_file.write_text(bad_text, encoding="utf-8")
        assert main(["inspect", DEAL, "--token-file", str(tok_file)], client_factory=factory) == 1
        assert "invalid token file" in capsys.readouterr().err
        monkeypatch.setenv("REDEAL_TOKEN", bad_text)
        assert main(["inspect", DEAL], client_factory=factory) == 1
        assert "invalid REDEAL_TOKEN" in capsys.readouterr().err

    for empty_env in ("", "   "):
        monkeypatch.setenv("REDEAL_TOKEN", empty_env)
        assert main(["inspect", DEAL], client_factory=factory) == 1
        assert "token required" in capsys.readouterr().err
        assert main(["cert", "c_" + "12" * 32], client_factory=factory) == 0

    monkeypatch.setenv("REDEAL_TOKEN", "a b")
    assert main(["inspect", DEAL], client_factory=factory) == 1
    assert "invalid REDEAL_TOKEN" in capsys.readouterr().err
    assert main(["cert", "c_" + "12" * 32], client_factory=factory) == 0


def test_flag_overrides_env_precedence(tmp_path, monkeypatch):
    seen_tokens = []

    class TrackStub(StubClient):
        def get_deal(self, deal_id, token):
            seen_tokens.append(token)
            return super().get_deal(deal_id, token)

    stub = TrackStub()
    factory = factory_for(stub)
    tok_file = tmp_path / "tok.txt"
    tok_file.write_text("it_" + "22" * 32 + "\n")
    monkeypatch.setenv("REDEAL_TOKEN", "it_" + "99" * 32)

    assert main(["inspect", DEAL, "--token", IT], client_factory=factory) == 0
    assert main(["inspect", DEAL, "--token-file", str(tok_file)], client_factory=factory) == 0
    assert seen_tokens == [IT, "it_" + "22" * 32]

    salt_file = tmp_path / "salt.txt"
    salt_file.write_text("22" * 32 + "\n")
    monkeypatch.setenv("REDEAL_SALT", "99" * 32)

    monkeypatch.setattr("sys.stdin", io.StringIO('{"bid":1}'))
    assert main(["reveal", DEAL, "--token", IT, "--input-stdin", "--salt", "11" * 32], client_factory=factory) == 0
    monkeypatch.setattr("sys.stdin", io.StringIO('{"bid":2}'))
    assert main(["reveal", DEAL, "--token", IT, "--input-stdin", "--salt-file", str(salt_file)], client_factory=factory) == 0
    assert stub.reveal_calls == [(DEAL, {"bid": 1}, "11" * 32), (DEAL, {"bid": 2}, "22" * 32)]


def test_salt_file_and_reveal_mode_edge_cases(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("REDEAL_TOKEN", raising=False)
    monkeypatch.delenv("REDEAL_SALT", raising=False)
    stub = StubClient()
    factory = factory_for(stub)

    rfile = tmp_path / "receipt.json"
    rfile.write_text(SealReceipt(DEAL, 0, IT, "sha256:" + "11" * 32, {"bid": 1}, "aa" * 32).to_json())

    assert main(["reveal", DEAL, "--token", IT, "--receipt-file", str(rfile), "--salt", "aa" * 32], client_factory=factory) == 1
    assert "--salt/--salt-file require --input-stdin" in capsys.readouterr().err

    salt_file = tmp_path / "salt.txt"
    salt_file.write_text("aa" * 32)
    assert (
        main(["reveal", DEAL, "--token", IT, "--receipt-file", str(rfile), "--salt-file", str(salt_file)], client_factory=factory)
        == 1
    )
    assert "--salt/--salt-file require --input-stdin" in capsys.readouterr().err

    monkeypatch.setenv("REDEAL_SALT", "bad salt")
    assert main(["reveal", DEAL, "--token", IT, "--receipt-file", str(rfile)], client_factory=factory) == 0
    monkeypatch.delenv("REDEAL_SALT", raising=False)

    monkeypatch.setattr("sys.stdin", io.StringIO('{"bid":1}'))
    assert main(["reveal", DEAL, "--token", IT, "--input-stdin"], client_factory=factory) == 1
    assert "salt required" in capsys.readouterr().err

    monkeypatch.setattr("sys.stdin", io.StringIO('{"bid":1}'))
    assert (
        main(
            ["reveal", DEAL, "--token", IT, "--input-stdin", "--receipt-file", str(rfile), "--salt", "aa" * 32],
            client_factory=factory,
        )
        == 1
    )
    assert "conflicting" in capsys.readouterr().err

    bad_bytes = tmp_path / "bad_bytes.bin"
    bad_bytes.write_bytes(b"\xff\xfe")
    assert main(["inspect", DEAL, "--token-file", str(bad_bytes)], client_factory=factory) == 1
    assert "utf-8" in capsys.readouterr().err.lower()

    subdir = tmp_path / "dir"
    subdir.mkdir()
    big_file = tmp_path / "big.txt"
    big_file.write_text("a" * 4097)
    ws_file = tmp_path / "ws.txt"
    ws_file.write_text("   \n")
    inner_ws_file = tmp_path / "inner_ws.txt"
    inner_ws_file.write_text("aa bb\n")

    for bad_salt_path, expected_err in (
        ("", "empty file path"),
        (str(tmp_path / "missing.txt"), "No such file"),
        (str(big_file), "too large"),
        (str(subdir), "regular file"),
        (str(ws_file), "invalid salt file"),
        (str(inner_ws_file), "invalid salt file"),
        (str(bad_bytes), "utf-8"),
    ):
        monkeypatch.setattr("sys.stdin", io.StringIO('{"bid":1}'))
        assert main(["reveal", DEAL, "--token", IT, "--input-stdin", "--salt-file", bad_salt_path], client_factory=factory) == 1
        assert expected_err.lower() in capsys.readouterr().err.lower()

    monkeypatch.setenv("REDEAL_SALT", "a b")
    monkeypatch.setattr("sys.stdin", io.StringIO('{"bid":1}'))
    assert main(["reveal", DEAL, "--token", IT, "--input-stdin"], client_factory=factory) == 1
    assert "invalid REDEAL_SALT" in capsys.readouterr().err


def test_create_text_no_invite_link_and_verify_bundled_vs_explicit(tmp_path, capsys):
    stub = StubClient()
    factory = factory_for(stub)
    rc = main(
        ["create", "--mechanism", "auction.v1", "--party", "a", "--party", "b", "--params", '{"direction":"reverse","unit":"USD"}'],
        client_factory=factory,
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "invite_token:" in out
    assert "invite_link:" not in out
    assert "/d/" not in out

    kms_cert = Path(__file__).resolve().parents[2] / "vectors" / "kms-smoke.json"
    docs_pk = Path(__file__).resolve().parents[2] / "docs" / "redeal.dev.pubkey"
    fp = "sha256:558a69843481afe8db71f05fefeccd6c846a9a0bd079de5c987f74bffd6a7159"

    # Default (no --pubkey/--pubkey-file) uses bundled redeal.dev.pubkey
    assert main(["verify", str(kms_cert)], client_factory=factory) == 0
    assert capsys.readouterr().out.strip() == f"OK (redeal.dev {fp})"

    assert main(["verify", str(kms_cert), "--json"], client_factory=factory) == 0
    assert json.loads(capsys.readouterr().out) == {
        "ok": True,
        "pubkey_fingerprint": fp,
        "pubkey_source": "bundled:redeal.dev.pubkey",
    }

    # Explicit --pubkey-file prints explicit format
    assert main(["verify", str(kms_cert), "--pubkey-file", str(docs_pk)], client_factory=factory) == 0
    assert capsys.readouterr().out.strip() == f"OK ({fp})"

    assert main(["verify", str(kms_cert), "--pubkey-file", str(docs_pk), "--json"], client_factory=factory) == 0
    assert json.loads(capsys.readouterr().out) == {
        "ok": True,
        "pubkey_fingerprint": fp,
        "pubkey_source": "explicit",
    }

    # Fail-closed when explicit --pubkey-file is empty or --pubkey is invalid (never falls back to bundled)
    empty_pk = tmp_path / "empty.pubkey"
    empty_pk.write_text("# no keys\n")
    assert main(["verify", str(kms_cert), "--pubkey-file", str(empty_pk)], client_factory=factory) == 6
    assert "VERIFY_FAIL:" in capsys.readouterr().err
    assert main(["verify", str(kms_cert), "--pubkey", ""], client_factory=factory) == 6
    assert "VERIFY_FAIL:" in capsys.readouterr().err

    # Explicit --pubkey (single + repeatable rotation), --replay (valid & tampered), duplicate-key file dedup, and non-redeal.dev cert rejection under default bundled mode
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

    from redeal.jcs import jcs_bytes

    sk0 = MLDSA65PrivateKey.from_seed_bytes(bytes(range(32)))
    sk1 = MLDSA65PrivateKey.from_seed_bytes(bytes(range(1, 33)))
    pk0 = "mldsa65:" + sk0.public_key().public_bytes_raw().hex()
    pk1 = "mldsa65:" + sk1.public_key().public_bytes_raw().hex()
    fp1 = "sha256:" + hashlib.sha256(bytes.fromhex(pk1[8:])).hexdigest()

    vec_case = json.loads((Path(__file__).resolve().parents[2] / "vectors" / "auction_v1.json").read_text())["cases"][0]
    unsigned = {
        "cert_version": "2",
        "cert_id": "c_" + "12" * 32,
        "deal_id": vec_case["deal_id"],
        "outcome": "COMPUTED",
        "mechanism": "auction.v1",
        "parties": vec_case["parties"],
        "result": vec_case["result"],
        "properties": vec_case["properties"],
        "timing": {"created_at": 100, "commits_closed_at": 200, "reveals_closed_at": 300, "computed_at": 300},
    }
    signed_cert = dict(unsigned, signature="mldsa65:" + sk1.sign(jcs_bytes(unsigned), context=b"").hex())
    local_cert = tmp_path / "local.cert.json"
    local_cert.write_text(json.dumps(signed_cert))
    salt = vec_case.get("salt", "aa" * 32)
    reveals_ok = [{"index": i, "input": inp, "salt": salt} for i, inp in enumerate(vec_case["inputs"])]
    replay_ok = tmp_path / "replay_ok.json"
    replay_ok.write_text(json.dumps(reveals_ok))
    replay_bad = tmp_path / "replay_bad.json"
    replay_bad.write_text(json.dumps([dict(reveals_ok[0], input={"bid": reveals_ok[0]["input"]["bid"] + 1}), *reveals_ok[1:]]))

    # Default bundled key rejects non-redeal.dev signer
    assert main(["verify", str(local_cert)], client_factory=factory) == 6
    assert "VERIFY_FAIL:" in capsys.readouterr().err

    # Single + repeatable --pubkey (key rotation) + --replay + --json
    assert main(["verify", str(local_cert), "--pubkey", pk1], client_factory=factory) == 0
    assert capsys.readouterr().out.strip() == f"OK ({fp1})"
    assert (
        main(
            ["verify", str(local_cert), "--pubkey", pk0, "--pubkey", pk1, "--replay", str(replay_ok), "--json"],
            client_factory=factory,
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out) == {"ok": True, "pubkey_fingerprint": fp1, "pubkey_source": "explicit"}

    # Tampered --replay rejected with exit 6
    assert main(["verify", str(local_cert), "--pubkey", pk1, "--replay", str(replay_bad)], client_factory=factory) == 6
    assert "VERIFY_FAIL:" in capsys.readouterr().err

    # Duplicate keys in --pubkey-file deduplicate cleanly
    dup_pk = tmp_path / "dup.pubkey"
    dup_pk.write_text(f"{pk1}\n{pk1}\n")
    assert main(["verify", str(local_cert), "--pubkey-file", str(dup_pk)], client_factory=factory) == 0
    assert capsys.readouterr().out.strip() == f"OK ({fp1})"


def test_cli_long_poll_and_version(capsys):
    stub = StubClient()
    factory = factory_for(stub)

    assert main(["--version"], client_factory=factory) == 0
    assert capsys.readouterr().out.strip() == "redeal 2.3.0"

    states = ["OPEN", "REVEALING"]

    def seq_get(deal_id, token, *, after_state=None, wait_s=None):
        stub.wait_calls = getattr(stub, "wait_calls", []) + [(after_state, wait_s)]
        stub.wait_state = states.pop(0)
        return StubClient.get_deal(stub, deal_id, token, after_state=after_state, wait_s=wait_s)

    stub.get_deal = seq_get
    assert main(["wait", DEAL, "--token", IT, "--until", "REVEALING", "--timeout", "10"], client_factory=factory) == 0
    assert stub.wait_calls[0] == (None, None)
    assert stub.wait_calls[1][0] == "OPEN"
    assert stub.wait_calls[1][1] in (9, 10)
    assert main(["webhook", DEAL, "--token", CT], client_factory=factory) == 1


def test_cli_overlap_expect_and_strict_reuse(tmp_path):
    stub = StubClient()
    seen_expect = {}

    def ov_prepare(deal_id, invite_token, input, *, expect, salt=None):
        seen_expect.update(expect)
        use_salt = salt or "aa" * 32
        return SealReceipt(deal_id, 0, invite_token, commitment_of(input, use_salt), input, use_salt)

    stub.prepare_seal = ov_prepare
    factory = factory_for(stub)
    state_dir = tmp_path / "state"
    t1, t2 = f"{1:064x}", f"{2:064x}"

    # --expect-mode and --expect-max-items flow cleanly to expect dict
    assert (
        main(
            [
                "seal",
                DEAL,
                "--token",
                IT,
                "--state-dir",
                str(state_dir),
                "--input",
                json.dumps({"tags": [t1, t2]}),
                "--expect-mechanism",
                "overlap.v1",
                "--expect-mode",
                "tags",
                "--expect-max-items",
                "10",
            ],
            client_factory=factory,
        )
        == 0
    )
    assert seen_expect == {"mechanism": "overlap.v1", "mode": "tags", "max_items": 10}

    # Pending {"bid": 1} receipt is NOT treated as reuse for {"bid": True}
    stub2 = StubClient()
    state2 = tmp_path / "state2"
    assert (
        main(
            ["seal", DEAL, "--token", IT, "--state-dir", str(state2), "--input", '{"bid":1}', "--no-expect"],
            client_factory=factory_for(stub2),
        )
        == 0
    )
    assert (
        main(
            ["seal", DEAL, "--token", IT, "--state-dir", str(state2), "--input", '{"bid":true}', "--no-expect"],
            client_factory=factory_for(stub2),
        )
        == 1
    )
