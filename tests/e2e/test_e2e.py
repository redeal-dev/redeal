"""Live full-stack E2E: compiled server binary + Python SDK/CLI + static HTTP.

Runs the real `server --dev-insecure-signer` binary (exact spawned PID is
terminated in fixture teardown; never pkill by name).
"""

import ast
import errno
import hashlib
import http.client
import http.server
import importlib.util
import json
import os
import pathlib
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.robotparser
import xml.etree.ElementTree as ET

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "python"))

from harness import Harness
from redeal import (
    DealCancelledError,
    DealExpiredError,
    RedealClient,
    verify_certificate,
    verify_commitments,
)

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SERVER_BIN = os.path.join(ROOT, "target", "debug", "server")
SEED_HEX = "00" * 32


def free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class LiveServer:
    def __init__(self, db_path, port=None):
        self.db_path = str(db_path)
        self.port = port or free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.proc = None

    def start(self):
        env = dict(os.environ, REDEAL_DEV_SEED_HEX=SEED_HEX)
        self.proc = subprocess.Popen(
            [
                SERVER_BIN,
                "--dev-insecure-signer",
                "--db",
                self.db_path,
                "--bind",
                f"127.0.0.1:{self.port}",
            ],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        client = RedealClient(self.base)
        deadline = time.time() + 15
        while time.time() < deadline:
            try:
                client.status()
                return self
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("server did not become ready")

    def stop(self):
        if self.proc is not None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
            self.proc = None


@pytest.fixture()
def live(tmp_path):
    srv = LiveServer(tmp_path / "e2e.db").start()
    yield srv, RedealClient(srv.base)
    srv.stop()


def pubkeys(client):
    st = client.status()
    keys = [st["current_pubkey"]]
    keys += [k["pubkey"] for k in st.get("legacy_pubkeys", [])]
    return keys


def run_auction(client, params, labels, bids, expect):
    parties = [{"label": x} for x in labels]
    deal = client.create_deal("auction.v1", parties, params, 300, 300)
    receipts = []
    inputs = [{"bid": b} for b in bids]
    for i, party in enumerate(deal.parties):
        receipts.append(
            client.seal(deal.deal_id, party.invite_token, inputs[i], expect=expect)
        )
    for party in deal.parties[:-1]:
        r = receipts[party.index]
        client.reveal(deal.deal_id, party.invite_token, r.input, r.salt)
    last = deal.parties[-1]
    cert = client.wait_certificate(
        deal.deal_id, last.invite_token, receipt=receipts[last.index], timeout_s=30
    )
    return deal, receipts, cert


def test_auction_full_flow(live):
    _srv, client = live
    expect = {
        "mechanism": "auction.v1",
        "direction": "reverse",
        "unit": "USD_CENTS",
        "bound": 500000,
    }
    _deal, receipts, cert = run_auction(
        client,
        {"direction": "reverse", "unit": "USD_CENTS", "bound": 500000},
        ["vendor_a", "vendor_b", "vendor_c"],
        [420000, 380000, 450000],
        expect,
    )
    assert cert["outcome"] == "COMPUTED"
    assert cert["result"]["winner"] == "vendor_b"
    assert cert["result"]["price"] == 380000
    assert (
        verify_certificate(
            cert, pubkeys=pubkeys(client), reveals=[r.to_reveal() for r in receipts]
        )
        is True
    )


def test_auction_tie_no_award_max(live):
    _srv, client = live
    _d, receipts, cert = run_auction(
        client,
        {"direction": "reverse", "unit": "USD"},
        ["a", "b", "c"],
        [100, 100, 150],
        {
            "mechanism": "auction.v1",
            "direction": "reverse",
            "unit": "USD",
            "bound": None,
        },
    )
    assert cert["result"]["winner"] in ("a", "b")
    assert (
        verify_certificate(
            cert, pubkeys=pubkeys(client), reveals=[r.to_reveal() for r in receipts]
        )
        is True
    )

    _d, receipts, cert = run_auction(
        client,
        {"direction": "reverse", "unit": "USD_CENTS", "bound": 100},
        ["a", "b"],
        [200, 300],
        {
            "mechanism": "auction.v1",
            "direction": "reverse",
            "unit": "USD_CENTS",
            "bound": 100,
        },
    )
    assert cert["result"]["outcome"] == "no_award"
    assert cert["result"]["winner"] is None
    assert (
        verify_certificate(
            cert, pubkeys=pubkeys(client), reveals=[r.to_reveal() for r in receipts]
        )
        is True
    )

    _d, receipts, cert = run_auction(
        client,
        {"direction": "forward", "unit": "USD_CENTS"},
        ["a", "b"],
        [2**62 - 1, 5],
        {
            "mechanism": "auction.v1",
            "direction": "forward",
            "unit": "USD_CENTS",
            "bound": None,
        },
    )
    assert cert["result"]["winner"] == "a"
    assert cert["result"]["price"] == 2**62 - 1
    assert (
        verify_certificate(
            cert, pubkeys=pubkeys(client), reveals=[r.to_reveal() for r in receipts]
        )
        is True
    )


def run_settle(client, buyer, seller):
    deal = client.create_deal(
        "settle.v1",
        [
            {"label": "buyer_co", "role": "buyer"},
            {"label": "seller_co", "role": "seller"},
        ],
        {"unit": "USD_CENTS"},
        300,
        300,
    )
    receipts = []
    for i, party in enumerate(deal.parties):
        bound = buyer if i == 0 else seller
        receipts.append(
            client.seal(
                deal.deal_id,
                party.invite_token,
                {"bound": bound},
                expect={"mechanism": "settle.v1", "unit": "USD_CENTS"},
            )
        )
    r0 = receipts[0]
    client.reveal(deal.deal_id, deal.parties[0].invite_token, r0.input, r0.salt)
    cert = client.wait_certificate(
        deal.deal_id, deal.parties[1].invite_token, receipt=receipts[1], timeout_s=30
    )
    return receipts, cert


def test_settle_odd_and_no_deal(live):
    _srv, client = live
    receipts, cert = run_settle(client, 1001, 600)
    assert cert["result"]["outcome"] == "settled"
    # (1001+600)//2 = 800, plus odd-round bit in {0,1}
    assert cert["result"]["price"] in (800, 801)
    assert (
        verify_certificate(
            cert, pubkeys=pubkeys(client), reveals=[r.to_reveal() for r in receipts]
        )
        is True
    )
    receipts, cert = run_settle(client, 400, 600)
    assert cert["result"]["outcome"] == "no_deal"
    assert cert["result"]["price"] is None
    assert (
        verify_certificate(
            cert, pubkeys=pubkeys(client), reveals=[r.to_reveal() for r in receipts]
        )
        is True
    )


def test_flip_auto_nonce_replay(live):
    _srv, client = live
    deal = client.create_deal(
        "flip.v1", [{"label": "alice"}, {"label": "bob"}], {}, 300, 300
    )
    receipts = []
    for party in deal.parties:
        receipts.append(
            client.seal(
                deal.deal_id, party.invite_token, None, expect={"mechanism": "flip.v1"}
            )
        )
    r0 = receipts[0]
    client.reveal(deal.deal_id, deal.parties[0].invite_token, r0.input, r0.salt)
    cert = client.wait_certificate(
        deal.deal_id, deal.parties[1].invite_token, receipt=receipts[1], timeout_s=30
    )
    assert cert["result"]["winner"] in ("alice", "bob")
    assert (
        verify_certificate(
            cert, pubkeys=pubkeys(client), reveals=[r.to_reveal() for r in receipts]
        )
        is True
    )


def test_restart_mid_revealing_recovers(live, tmp_path):
    srv, client = live
    deal = client.create_deal(
        "auction.v1",
        [{"label": "a"}, {"label": "b"}],
        {"direction": "reverse", "unit": "USD"},
        300,
        300,
    )
    expect = {
        "mechanism": "auction.v1",
        "direction": "reverse",
        "unit": "USD",
        "bound": None,
    }
    r0 = client.seal(
        deal.deal_id, deal.parties[0].invite_token, {"bid": 10}, expect=expect
    )
    r1 = client.seal(
        deal.deal_id, deal.parties[1].invite_token, {"bid": 20}, expect=expect
    )
    client.reveal(deal.deal_id, deal.parties[0].invite_token, r0.input, r0.salt)
    mid = client.get_deal(deal.deal_id, deal.creator_token)
    assert mid.state == "REVEALING"
    port = srv.port
    srv.stop()  # exact PID only; RAM wiped, DB persists
    srv2 = LiveServer(tmp_path / "e2e.db", port=port).start()
    try:
        client2 = RedealClient(srv2.base)
        after = client2.get_deal(deal.deal_id, deal.creator_token)
        assert after.state == "REVEALING"
        assert after.parties[0].revealed is False  # RAM wiped
        # Party 0 re-reveals from its retained receipt, then party 1 waits.
        client2.reveal(deal.deal_id, deal.parties[0].invite_token, r0.input, r0.salt)
        cert = client2.wait_certificate(
            deal.deal_id, deal.parties[1].invite_token, receipt=r1, timeout_s=30
        )
        assert cert["outcome"] == "COMPUTED"
        assert cert["result"]["winner"] == "a"
        assert verify_certificate(cert, pubkeys=pubkeys(client2)) is True
    finally:
        srv2.stop()


def wait_state(client, deal_id, token, states, timeout_s=90):
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        deal = client.get_deal(deal_id, token)
        if deal.state in states:
            return deal
        time.sleep(1)
    raise AssertionError(f"states {states} not reached")


def test_expired_without_commits(live):
    _srv, client = live
    deal = client.create_deal(
        "auction.v1",
        [{"label": "a"}, {"label": "b"}],
        {"direction": "reverse", "unit": "USD"},
        10,
        30,
    )
    final = wait_state(
        client, deal.deal_id, deal.creator_token, {"EXPIRED"}, timeout_s=40
    )
    assert final.state == "EXPIRED"
    with pytest.raises(DealExpiredError):
        client.wait_certificate(
            deal.deal_id, deal.creator_token, auto_reveal=False, timeout_s=20
        )


def test_void_on_flaker_after_reveal_deadline(live):
    _srv, client = live
    deal = client.create_deal(
        "auction.v1",
        [{"label": "a"}, {"label": "b"}],
        {"direction": "reverse", "unit": "USD"},
        10,
        30,
    )
    expect = {
        "mechanism": "auction.v1",
        "direction": "reverse",
        "unit": "USD",
        "bound": None,
    }
    r0 = client.seal(
        deal.deal_id, deal.parties[0].invite_token, {"bid": 10}, expect=expect
    )
    client.seal(deal.deal_id, deal.parties[1].invite_token, {"bid": 20}, expect=expect)
    client.reveal(deal.deal_id, deal.parties[0].invite_token, r0.input, r0.salt)
    final = wait_state(
        client, deal.deal_id, deal.creator_token, {"VOID"}, timeout_s=120
    )
    assert final.state == "VOID"
    cert = client.wait_certificate(
        deal.deal_id, deal.creator_token, auto_reveal=False, timeout_s=30
    )
    assert cert["outcome"] == "VOID"
    assert cert["result"] is None
    flakers = [f["index"] for f in cert["void_flakers"]]
    assert flakers == [1]
    assert verify_certificate(cert, pubkeys=pubkeys(client)) is True
    assert verify_commitments(cert, [r0.to_reveal()], pubkeys=pubkeys(client)) is True

    # Cancel flow triggers DealCancelledError.
    cd = client.create_deal(
        "auction.v1",
        [{"label": "a"}, {"label": "b"}],
        {"direction": "reverse", "unit": "USD"},
        300,
        300,
    )
    assert client.cancel_deal(cd.deal_id, cd.creator_token)["state"] == "CANCELLED"
    with pytest.raises(DealCancelledError):
        client.wait_certificate(
            cd.deal_id, cd.creator_token, auto_reveal=False, timeout_s=5
        )


def cli_run(args, base, state_dir, stdin=None):
    env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "python"))
    cmd = [
        sys.executable,
        "-m",
        "redeal",
        "--base-url",
        base,
        "--state-dir",
        str(state_dir),
    ] + args
    out = subprocess.run(
        cmd,
        check=False,
        capture_output=True,
        text=True,
        input=stdin,
        env=env,
        timeout=60,
        cwd=ROOT,
    )
    return out


def test_cli_live_flow(live, tmp_path):
    srv, client = live
    state = tmp_path / "state"
    created = cli_run(
        [
            "create",
            "--json",
            "--mechanism",
            "auction.v1",
            "--party",
            "a",
            "--party",
            "b",
            "--params",
            '{"direction":"reverse","unit":"USD"}',
            "--commit-ttl",
            "300",
            "--reveal-ttl",
            "300",
        ],
        srv.base,
        state,
    )
    assert created.returncode == 0, created.stderr
    data = json.loads(created.stdout)
    deal_id = data["deal_id"]
    tokens = [p["invite_token"] for p in data["parties"]]
    receipts = []
    for i, token in enumerate(tokens):
        receipt_path = tmp_path / f"receipt{i}.json"
        sealed = cli_run(
            [
                "seal",
                deal_id,
                "--token",
                token,
                "--input-stdin",
                "--no-expect",
                "--receipt-out",
                str(receipt_path),
            ],
            srv.base,
            state,
            stdin=json.dumps({"bid": 30 - i * 10}),
        )
        assert sealed.returncode == 0, sealed.stderr
        receipts.append(receipt_path)
    revealed0 = cli_run(
        ["reveal", deal_id, "--token", tokens[0], "--receipt-file", str(receipts[0])],
        srv.base,
        state,
    )
    assert revealed0.returncode == 0, revealed0.stderr
    waited = cli_run(
        [
            "wait",
            deal_id,
            "--token",
            tokens[1],
            "--receipt-file",
            str(receipts[1]),
            "--timeout",
            "30",
        ],
        srv.base,
        state,
    )
    assert waited.returncode == 0, waited.stderr + waited.stdout
    cert_out = cli_run(
        ["cert", deal_id, "--token", tokens[0], "--json"], srv.base, state
    )
    assert cert_out.returncode == 0, cert_out.stderr
    cert_path = tmp_path / "cli-cert.json"
    cert_path.write_text(cert_out.stdout)
    replay_path = tmp_path / "replay.json"
    replay_path.write_text(json.dumps([json.loads(p.read_text()) for p in receipts]))
    status = client.status()
    verified = cli_run(
        [
            "verify",
            str(cert_path),
            "--pubkey",
            status["current_pubkey"],
            "--replay",
            str(replay_path),
        ],
        srv.base,
        state,
    )
    assert verified.returncode == 0, verified.stderr + verified.stdout

    # Promoted CLI pipeline: `redeal cert <cert_id> --json` + `--pubkey-file` (pinned & status.json).
    cert_id = json.loads(cert_path.read_text())["cert_id"]
    cert_by_id = cli_run(["cert", cert_id, "--json"], srv.base, state)
    assert cert_by_id.returncode == 0, cert_by_id.stderr
    cert_by_id_path = tmp_path / "cert-by-id.json"
    cert_by_id_path.write_text(cert_by_id.stdout)

    pinned_path = tmp_path / "redeal.dev.pubkey"
    pinned_path.write_text(status["current_pubkey"] + "\n")
    verified_pinned = cli_run(
        ["verify", str(cert_by_id_path), "--pubkey-file", str(pinned_path)],
        srv.base,
        state,
    )
    assert verified_pinned.returncode == 0, (
        verified_pinned.stderr + verified_pinned.stdout
    )
    assert "OK" in verified_pinned.stdout

    status_out = cli_run(["status", "--json"], srv.base, state)
    assert status_out.returncode == 0, status_out.stderr
    status_path = tmp_path / "status.json"
    status_path.write_text(status_out.stdout)
    verified_status = cli_run(
        ["verify", str(cert_by_id_path), "--pubkey-file", str(status_path)],
        srv.base,
        state,
    )
    assert verified_status.returncode == 0, (
        verified_status.stderr + verified_status.stdout
    )
    assert "OK" in verified_status.stdout

    # Non-JSON create output prints invite_token without invite_link / /d/.
    text_create = cli_run(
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
        ],
        srv.base,
        state,
    )
    assert text_create.returncode == 0, text_create.stderr
    assert "invite_token:" in text_create.stdout
    assert "invite_link:" not in text_create.stdout and "/d/" not in text_create.stdout

    # Default verify (no --pubkey/--pubkey-file) uses bundled redeal.dev.pubkey.
    kms_smoke = os.path.join(ROOT, "vectors", "kms-smoke.json")
    default_verify = cli_run(["verify", kms_smoke], srv.base, state)
    assert default_verify.returncode == 0, default_verify.stderr
    assert (
        default_verify.stdout.strip()
        == "OK (redeal.dev sha256:558a69843481afe8db71f05fefeccd6c846a9a0bd079de5c987f74bffd6a7159)"
    )


def _run_example(script, args, extra_env=None):
    env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "python"))
    for var in (
        "REDEAL_URL",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "LLM_API_KEY",
        "NO_COLOR",
    ):
        env.pop(var, None)
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [sys.executable, os.path.join(ROOT, "examples", script), *args],
        check=False,
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
        cwd=ROOT,
    )


def _assert_no_example_leaks(proc, forbidden):
    combined = proc.stdout + "\n" + proc.stderr
    assert not re.search(r"(?:ct|it)_[0-9a-f]{16,}", combined)
    assert not re.search(r"(?<![:_0-9a-f])[0-9a-f]{64}(?![0-9a-f])", combined)
    for item in forbidden:
        assert item not in combined, f"leaked {item!r} in output"


def test_examples_live_flow(live, tmp_path):
    srv, client = live
    status = client.status()
    dev_pk = status["current_pubkey"]
    dev_fp = "sha256:" + hashlib.sha256(bytes.fromhex(dev_pk[8:])).hexdigest()
    raw_pk_path = tmp_path / "dev.pubkey"
    raw_pk_path.write_text(dev_pk + "\n")
    status_path = tmp_path / "status.json"
    status_path.write_text(json.dumps(status))
    prod_pk_path = os.path.join(ROOT, "docs", "redeal.dev.pubkey")

    # 1. Flagship auction.v1 with pinned raw pubkey file.
    p1 = _run_example(
        "rfq_auction.py",
        ["--base-url", srv.base, "--pubkey-file", str(raw_pk_path)],
    )
    assert p1.returncode == 0, p1.stderr + p1.stdout
    for needle in (
        "vendor_b",
        "$3,890.00",
        "389000",
        "3 committed",
        "2 qualifying",
        "OK",
        dev_fp,
        "/v1/certificates/c_",
    ):
        assert needle in p1.stdout
    _assert_no_example_leaks(p1, ["425000", "4,250", "515000", "5,150"])

    # 2. auction.v1 using --dev-fetch-pubkey and REDEAL_URL fallback.
    p2 = _run_example(
        "rfq_auction.py",
        ["--dev-fetch-pubkey"],
        extra_env={"REDEAL_URL": srv.base},
    )
    assert p2.returncode == 0, p2.stderr + p2.stdout
    assert "vendor_b" in p2.stdout and "OK" in p2.stdout
    _assert_no_example_leaks(p2, ["425000", "4,250", "515000", "5,150"])

    # 3. settle.v1 overlap (settled) with pinned raw pubkey file.
    p3 = _run_example(
        "blind_settle.py",
        ["--base-url", srv.base, "--pubkey-file", str(raw_pk_path)],
    )
    assert p3.returncode == 0, p3.stderr + p3.stdout
    for needle in (
        "settled",
        "$11,750.00",
        "1175000",
        "OK",
        dev_fp,
        "/v1/certificates/c_",
    ):
        assert needle in p3.stdout
    _assert_no_example_leaks(p3, ["1250000", "12,500", "1100000", "11,000"])

    # 4. settle.v1 non-overlapping (no_deal) with `status --json` pubkey file.
    p4 = _run_example(
        "blind_settle.py",
        [
            "--base-url",
            srv.base,
            "--pubkey-file",
            str(status_path),
            "--buyer-max",
            "1000000",
            "--seller-min",
            "1100000",
        ],
    )
    assert p4.returncode == 0, p4.stderr + p4.stdout
    assert "no_deal" in p4.stdout and "OK" in p4.stdout
    _assert_no_example_leaks(p4, ["1000000", "10,000", "1100000", "11,000"])

    # 5. Wrong pinned pubkey fails closed on offline ML-DSA-65 verification.
    p5 = _run_example(
        "rfq_auction.py",
        ["--base-url", srv.base, "--pubkey-file", prod_pk_path],
    )
    assert p5.returncode != 0
    assert "bad signature" in p5.stderr
    _assert_no_example_leaks(
        p5,
        ["425000", "4,250", "389000", "3,890", "515000", "5,150"],
    )

    # 6-12. Fast offline fail-closed validation checks (zero remote calls).
    p6 = _run_example(
        "rfq_auction.py",
        ["--base-url", "https://redeal.dev", "--dev-fetch-pubkey"],
    )
    assert p6.returncode != 0 and "--dev-fetch-pubkey" in p6.stderr

    p7 = _run_example(
        "rfq_auction.py",
        ["--base-url", "http://redeal.dev", "--pubkey-file", prod_pk_path],
    )
    assert p7.returncode != 0 and "plaintext http://" in p7.stderr

    p8 = _run_example(
        "rfq_auction.py",
        ["--base-url", "https://redeal.dev/v1/"],
    )
    assert p8.returncode != 0 and "/v1" in p8.stderr

    p9 = _run_example("rfq_auction.py", ["--base-url", "http://127.0.0.1:1"])
    assert p9.returncode != 0 and "--pubkey-file" in p9.stderr

    p10 = _run_example(
        "rfq_auction.py",
        [
            "--base-url",
            "http://127.0.0.1:1",
            "--pubkey-file",
            str(raw_pk_path),
            "--dev-fetch-pubkey",
        ],
    )
    assert p10.returncode != 0 and "cannot combine" in p10.stderr

    p11_bound = _run_example(
        "blind_settle.py",
        ["--base-url", "http://127.0.0.1:1", "--dev-fetch-pubkey", "--buyer-max", "-1"],
    )
    assert p11_bound.returncode != 0 and "0..2^62-1" in p11_bound.stderr

    p11_timeout = _run_example(
        "blind_settle.py",
        ["--base-url", "http://127.0.0.1:1", "--dev-fetch-pubkey", "--timeout", "0"],
    )
    assert p11_timeout.returncode != 0 and "--timeout" in p11_timeout.stderr

    link_path = tmp_path / "link.pubkey"
    link_path.symlink_to(raw_pk_path)
    p12 = _run_example(
        "rfq_auction.py",
        ["--base-url", "http://127.0.0.1:1", "--pubkey-file", str(link_path)],
    )
    assert p12.returncode != 0 and os.strerror(errno.ELOOP) in p12.stderr

    # AST import check: examples use stdlib + top-level public `redeal` only.
    for name in ("rfq_auction.py", "blind_settle.py", "agent_market.py"):
        with open(os.path.join(ROOT, "examples", name), encoding="utf-8") as fh:
            src = fh.read()
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] in sys.stdlib_module_names
            elif isinstance(node, ast.ImportFrom):
                assert node.level == 0 and node.module
                if node.module == "redeal":
                    assert all(not a.name.startswith("_") for a in node.names)
                else:
                    assert node.module.split(".")[0] in sys.stdlib_module_names


def _load_agent_market():
    spec = importlib.util.spec_from_file_location(
        "agent_market_mod", os.path.join(ROOT, "examples", "agent_market.py")
    )
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_agent_market_mock_flow(live, tmp_path):
    srv, client = live
    dev_pk = client.status()["current_pubkey"]
    dev_fp = "sha256:" + hashlib.sha256(bytes.fromhex(dev_pk[8:])).hexdigest()
    raw_pk_path = tmp_path / "dev.pubkey"
    raw_pk_path.write_text(dev_pk + "\n")

    am = _load_agent_market()
    in_rate, out_rate = am.MODEL_RATES["gpt-4o-mini"]
    losing_bids = []
    for task in am.TASKS:
        winner = "builder_extract" if task.domain == "extract" else "builder_audit"
        for b in am.BUILDERS:
            if b != winner:
                losing_bids.append(am.compute_local_bid(b, task, in_rate, out_rate))

    proc = _run_example(
        "agent_market.py",
        ["--base-url", srv.base, "--pubkey-file", str(raw_pk_path), "--compare-stock"],
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    for needle in (
        "[MOCK LLM]",
        "[MOCK BENCHMARK]",
        "builder_extract",
        "builder_audit",
        "2/3 qualifying",
        "ML-DSA-65 OK (offline)",
        dev_fp,
        "/v1/certificates/c_",
        "% saved vs stock",
    ):
        assert needle in proc.stdout
    assert proc.stdout.count("ML-DSA-65 OK (offline)") == 3

    for line in proc.stdout.splitlines():
        if not line.startswith("cert: "):
            assert len(line) <= 92, f"line > 92 chars ({len(line)}): {line!r}"

    formatted_forbidden = []
    for bid in losing_bids:
        formatted_forbidden.extend(
            [
                f"${bid / 1_000_000:.6f}",
                f"{bid:,} MICRO_USD",
                f"{bid} MICRO_USD",
            ]
        )
    _assert_no_example_leaks(proc, formatted_forbidden)
    combined = proc.stdout + "\n" + proc.stderr
    scrubbed = re.sub(r"(?:d_|c_|sha256:)[0-9a-f]{64}", "<ID>", combined)
    for bid in losing_bids:
        assert re.search(rf"\b{bid}\b", scrubbed) is None, f"leaked bid {bid}"


def test_agent_market_openai_compat_flow(live, tmp_path, monkeypatch, capsys):
    srv, client = live
    dev_pk = client.status()["current_pubkey"]
    raw_pk_path = tmp_path / "dev.pubkey"
    raw_pk_path.write_text(dev_pk + "\n")
    am = _load_agent_market()

    in_rate, out_rate = am.MODEL_RATES["gpt-4o-mini"]
    losing_bids = []
    for task in am.TASKS:
        winner = "builder_extract" if task.domain == "extract" else "builder_audit"
        for b in am.BUILDERS:
            if b != winner:
                losing_bids.append(am.compute_local_bid(b, task, in_rate, out_rate))

    seen_auth = []
    seen_effort = []

    class MockOpenAIHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            seen_auth.append(self.headers.get("Authorization"))
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            seen_effort.append(body.get("reasoning_effort"))
            user_text = body["messages"][-1]["content"]
            if "Task: Incident log triage" in user_text:
                ans = json.dumps(am.TASKS[0].expected)
            elif "Task: Config security audit" in user_text:
                ans = json.dumps(am.TASKS[1].expected)
            else:
                ans = json.dumps(
                    {
                        "approved_total_cents": 999999,
                        "disputed_deduction_cents": 0,
                        "approved_exception_items": [],
                        "rejected_items": [],
                    }
                )
            in_tok = 350 if len(user_text) < 4000 else 3500
            content = f"```json\n{ans}\n```\n\n**Reasoning:** concise check."
            payload = json.dumps(
                {
                    "choices": [{"message": {"content": content}}],
                    "usage": {"prompt_tokens": in_tok, "completion_tokens": 55},
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockOpenAIHandler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        llm_url = f"http://127.0.0.1:{httpd.server_address[1]}/v1"
        proc = _run_example(
            "agent_market.py",
            [
                "--provider",
                "openai-compat",
                "--llm-base-url",
                llm_url,
                "--reasoning-effort",
                "none",
                "--llm-timeout",
                "90",
                "--base-url",
                srv.base,
                "--pubkey-file",
                str(raw_pk_path),
                "--compare-stock",
            ],
            extra_env={"OPENAI_API_KEY": "sk-should-not-leak"},
        )
    finally:
        httpd.shutdown()
        httpd.server_close()

    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert len(seen_auth) == 6 and all(h is None for h in seen_auth)
    assert seen_effort == ["none"] * 6
    assert "sk-should-not-leak" not in proc.stdout + proc.stderr
    assert "[MOCK LLM]" not in proc.stdout
    assert "[stock benchmark]" in proc.stdout
    assert "executed  PASS" in proc.stdout and "executed  FAIL" in proc.stdout
    p1 = am.compute_local_bid("builder_extract", am.TASKS[0], in_rate, out_rate)
    p2 = am.compute_local_bid("builder_audit", am.TASKS[1], in_rate, out_rate)
    p3 = am.compute_local_bid("builder_extract", am.TASKS[2], in_rate, out_rate)
    exec_cost = am.compute_cost_micro_usd(350, 55, in_rate, out_rate)
    stock_cost = am.compute_cost_micro_usd(3500, 55, in_rate, out_rate) * 3
    paid = p1 + p2
    awarded = p1 + p2 + p3
    pct = ((stock_cost - paid) * 100) // stock_cost
    assert (
        f"Buyer paid {am.fmt_cost_pair(paid)} (awarded {am.fmt_micro_usd(awarded)})"
        in proc.stdout
    )
    assert (
        f"stock baseline: {am.fmt_micro_usd(stock_cost)} ({pct}% saved vs stock; "
        "passed 2/3 vs 2/3)"
    ) in proc.stdout
    assert am.fmt_micro_usd(p1 - 2 * exec_cost, signed=True) in proc.stdout
    assert am.fmt_micro_usd(p2 - exec_cost, signed=True) in proc.stdout
    for line in proc.stdout.splitlines():
        if not line.startswith("cert: "):
            assert len(line) <= 92, f"line > 92 chars ({len(line)}): {line!r}"
    formatted_forbidden = []
    for bid in losing_bids:
        formatted_forbidden.extend(
            [
                f"${bid / 1_000_000:.6f}",
                f"{bid:,} MICRO_USD",
                f"{bid} MICRO_USD",
            ]
        )
    _assert_no_example_leaks(proc, formatted_forbidden)
    scrubbed = re.sub(r"(?:d_|c_|sha256:)[0-9a-f]{64}", "<ID>", proc.stdout)
    for bid in losing_bids:
        assert re.search(rf"\b{bid}\b", scrubbed) is None, f"leaked bid {bid}"

    task1_bids = [
        am.compute_local_bid(b, am.TASKS[0], in_rate, out_rate) for b in am.BUILDERS
    ]
    monkeypatch.setattr(am, "TASKS", (am.TASKS[0],))
    monkeypatch.setattr(am, "compute_task_bound", lambda *a, **k: 1)
    capsys.readouterr()
    rc = am.main(["--base-url", srv.base, "--pubkey-file", str(raw_pk_path)])
    out_no_award = capsys.readouterr().out
    assert rc == 0
    assert "no_award" in out_no_award
    assert "Buyer paid $0.000000 (0 MICRO_USD) (awarded $0.000000)" in out_no_award
    scrubbed_no_award = re.sub(r"(?:d_|c_|sha256:)[0-9a-f]{64}", "<ID>", out_no_award)
    for bid in task1_bids:
        assert re.search(rf"\b{bid}\b", scrubbed_no_award) is None, (
            f"leaked bid {bid} in no_award"
        )


def test_agent_market_anthropic_flow(live, tmp_path):
    srv, client = live
    dev_pk = client.status()["current_pubkey"]
    raw_pk_path = tmp_path / "dev.pubkey"
    raw_pk_path.write_text(dev_pk + "\n")
    am = _load_agent_market()

    in_rate, out_rate = am.MODEL_RATES["claude-haiku-4-5"]
    losing_bids = []
    for task in am.TASKS:
        winner = "builder_extract" if task.domain == "extract" else "builder_audit"
        for b in am.BUILDERS:
            if b != winner:
                losing_bids.append(am.compute_local_bid(b, task, in_rate, out_rate))

    seen_reqs = []

    class MockAnthropicHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            seen_reqs.append(
                (
                    self.path,
                    self.headers.get("x-api-key"),
                    self.headers.get("anthropic-version"),
                    body.get("system"),
                    body.get("model"),
                )
            )
            user_text = body["messages"][0]["content"]
            for task in am.TASKS:
                if f"Task: {task.title}" in user_text:
                    ans = json.dumps(task.expected)
                    break
            else:
                ans = "{}"
            payload = json.dumps(
                {
                    "content": [{"type": "text", "text": ans}],
                    "usage": {"input_tokens": 350, "output_tokens": 55},
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockAnthropicHandler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        llm_url = f"http://127.0.0.1:{httpd.server_address[1]}"
        proc = _run_example(
            "agent_market.py",
            [
                "--provider",
                "anthropic",
                "--llm-base-url",
                llm_url,
                "--base-url",
                srv.base,
                "--pubkey-file",
                str(raw_pk_path),
                "--compare-stock",
            ],
            extra_env={"ANTHROPIC_API_KEY": "sk-ant-should-not-leak"},
        )
    finally:
        httpd.shutdown()
        httpd.server_close()

    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert len(seen_reqs) == 6
    assert all(p == "/v1/messages" for p, _, _, _, _ in seen_reqs)
    assert all(k is None for _, k, _, _, _ in seen_reqs)
    assert all(v == "2023-06-01" for _, _, v, _, _ in seen_reqs)
    assert all(isinstance(s, str) and s for _, _, _, s, _ in seen_reqs)
    assert all(m == "claude-haiku-4-5" for _, _, _, _, m in seen_reqs)
    assert "sk-ant-should-not-leak" not in proc.stdout + proc.stderr
    assert proc.stdout.count("executed  PASS") == 3
    assert proc.stdout.count("stock     PASS") == 3
    assert "[stock benchmark]" in proc.stdout
    formatted_forbidden = []
    for bid in losing_bids:
        formatted_forbidden.extend(
            [
                f"${bid / 1_000_000:.6f}",
                f"{bid:,} MICRO_USD",
                f"{bid} MICRO_USD",
            ]
        )
    _assert_no_example_leaks(proc, formatted_forbidden)
    scrubbed = re.sub(r"(?:d_|c_|sha256:)[0-9a-f]{64}", "<ID>", proc.stdout)
    for bid in losing_bids:
        assert re.search(rf"\b{bid}\b", scrubbed) is None, f"leaked bid {bid}"


def test_agent_market_offline_and_http_hardening(tmp_path, monkeypatch, capsys):
    prod_pk_path = os.path.join(ROOT, "docs", "redeal.dev.pubkey")
    dummy_pk = tmp_path / "dummy.pubkey"
    with open(prod_pk_path, encoding="utf-8") as fh:
        dummy_pk.write_text(fh.read(), encoding="utf-8")
    link_pk = tmp_path / "link.pubkey"
    link_pk.symlink_to(dummy_pk)

    bad_cases = [
        (["--base-url", "https://redeal.dev/v1/"], None, "/v1"),
        (
            ["--base-url", "http://redeal.dev", "--pubkey-file", prod_pk_path],
            None,
            "plaintext http://",
        ),
        (["--base-url", "http://127.0.0.1:1"], None, "--pubkey-file"),
        (
            [
                "--base-url",
                "http://127.0.0.1:1",
                "--pubkey-file",
                str(dummy_pk),
                "--dev-fetch-pubkey",
            ],
            None,
            "cannot combine",
        ),
        (
            ["--base-url", "http://127.0.0.1:1", "--pubkey-file", str(link_pk)],
            None,
            os.strerror(errno.ELOOP),
        ),
        (
            [
                "--base-url",
                "http://127.0.0.1:1",
                "--dev-fetch-pubkey",
                "--timeout",
                "0",
            ],
            None,
            "--timeout",
        ),
        (
            [
                "--base-url",
                "http://127.0.0.1:1",
                "--dev-fetch-pubkey",
                "--llm-timeout",
                "0",
            ],
            None,
            "--llm-timeout",
        ),
        (
            [
                "--base-url",
                "http://127.0.0.1:1",
                "--dev-fetch-pubkey",
                "--llm-timeout",
                "NaN",
            ],
            None,
            "--llm-timeout",
        ),
        (
            [
                "--base-url",
                "http://127.0.0.1:1",
                "--dev-fetch-pubkey",
                "--provider",
                "mock",
                "--reasoning-effort",
                "none",
            ],
            None,
            "--reasoning-effort",
        ),
        (
            [
                "--base-url",
                "http://127.0.0.1:1",
                "--dev-fetch-pubkey",
                "--provider",
                "anthropic",
                "--reasoning-effort",
                "none",
            ],
            {"LLM_API_KEY": "sk-test"},
            "--reasoning-effort",
        ),
        (
            [
                "--base-url",
                "http://127.0.0.1:1",
                "--dev-fetch-pubkey",
                "--provider",
                "mock",
                "--llm-base-url",
                "http://127.0.0.1:1/v1",
            ],
            None,
            "--llm-base-url",
        ),
        (
            [
                "--base-url",
                "http://127.0.0.1:1",
                "--dev-fetch-pubkey",
                "--provider",
                "openai-compat",
                "--model",
                "custom-x",
            ],
            {"LLM_API_KEY": "sk-test"},
            "unknown model",
        ),
        (
            [
                "--base-url",
                "http://127.0.0.1:1",
                "--dev-fetch-pubkey",
                "--provider",
                "openai-compat",
                "--model",
                "custom-x",
                "--input-usd-per-1m",
                "1.0",
            ],
            {"LLM_API_KEY": "sk-test"},
            "unknown model",
        ),
        (
            [
                "--base-url",
                "http://127.0.0.1:1",
                "--dev-fetch-pubkey",
                "--input-usd-per-1m",
                "1e-10000000",
            ],
            None,
            "between 0.01 and 1000000",
        ),
        (
            [
                "--base-url",
                "http://127.0.0.1:1",
                "--dev-fetch-pubkey",
                "--input-usd-per-1m",
                "0",
            ],
            None,
            "between 0.01 and 1000000",
        ),
        (
            [
                "--base-url",
                "http://127.0.0.1:1",
                "--dev-fetch-pubkey",
                "--input-usd-per-1m",
                "0.009",
            ],
            None,
            "between 0.01 and 1000000",
        ),
        (
            [
                "--base-url",
                "http://127.0.0.1:1",
                "--dev-fetch-pubkey",
                "--input-usd-per-1m",
                "-1",
            ],
            None,
            "between 0.01 and 1000000",
        ),
        (
            [
                "--base-url",
                "http://127.0.0.1:1",
                "--dev-fetch-pubkey",
                "--input-usd-per-1m",
                "NaN",
            ],
            None,
            "between 0.01 and 1000000",
        ),
        (
            [
                "--base-url",
                "http://127.0.0.1:1",
                "--dev-fetch-pubkey",
                "--output-usd-per-1m",
                "Infinity",
            ],
            None,
            "between 0.01 and 1000000",
        ),
        (
            [
                "--base-url",
                "http://127.0.0.1:1",
                "--dev-fetch-pubkey",
                "--input-usd-per-1m",
                "1000001",
            ],
            None,
            "between 0.01 and 1000000",
        ),
        (
            [
                "--base-url",
                "http://127.0.0.1:1",
                "--dev-fetch-pubkey",
                "--provider",
                "openai-compat",
                "--llm-base-url",
                "https://api.openai.com/v1\r\nX-Test: 1",
            ],
            {"LLM_API_KEY": "sk-test"},
            "invalid --llm-base-url",
        ),
        (
            ["--base-url", "https://redeal.dev", "--provider", "openai-compat"],
            None,
            "missing API key",
        ),
        (
            [
                "--base-url",
                "http://127.0.0.1:1",
                "--dev-fetch-pubkey",
                "--provider",
                "openai-compat",
            ],
            {"LLM_API_KEY": "sk-bad\nsecret-part"},
            "invalid LLM_API_KEY",
        ),
    ]
    for args, env, needle in bad_cases:
        proc = _run_example("agent_market.py", args, extra_env=env)
        assert proc.returncode != 0, f"expected error for {args}"
        assert needle in proc.stderr, f"missing {needle!r} in {proc.stderr!r}"
        assert "secret-part" not in proc.stderr

    am = _load_agent_market()
    redirect_followed = []

    seen_ant_key = []

    class HardeningHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            if self.path == "/redirect/v1/chat/completions":
                self.send_response(302)
                self.send_header("Location", "/secret")
                self.end_headers()
            elif self.path == "/secret":
                redirect_followed.append(self.headers.get("Authorization"))
                self.send_response(200)
                self.end_headers()
            elif self.path == "/ok/v1/messages":
                seen_ant_key.append(self.headers.get("x-api-key"))
                ok = json.dumps(
                    {
                        "content": [{"type": "text", "text": '{"ok":1}'}],
                        "usage": {"input_tokens": 10, "output_tokens": 5},
                    }
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(ok)))
                self.end_headers()
                self.wfile.write(ok)
            elif self.path == "/badkey/v1/messages":
                err = b'{"error":"invalid x-api-key sk-super-secret-token"}'
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(err)))
                self.end_headers()
                self.wfile.write(err)
            elif self.path == "/nousage/v1/chat/completions":
                ok = json.dumps({"choices": [{"message": {"content": "{}"}}]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(ok)))
                self.end_headers()
                self.wfile.write(ok)
            else:
                huge = b"{" + b" " * 270_000 + b"}"
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(huge)))
                self.end_headers()
                self.wfile.write(huge)

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), HardeningHandler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{httpd.server_address[1]}"
        with pytest.raises(RuntimeError, match="HTTP 302"):
            am.call_llm(
                "openai-compat",
                "gpt-4o-mini",
                f"{base}/redirect/v1/chat/completions",
                "sk-secret",
                "s",
                "u",
            )
        assert not redirect_followed

        with pytest.raises(RuntimeError) as exc_401:
            am.call_llm(
                "anthropic",
                "claude-haiku-4-5",
                f"{base}/badkey/v1/messages",
                "sk-super-secret-token",
                "s",
                "u",
            )
        assert "HTTP 401" in str(exc_401.value)
        assert "sk-super-secret-token" not in str(exc_401.value)

        with pytest.raises(TypeError, match="usage"):
            am.call_llm(
                "openai-compat",
                "gpt-4o-mini",
                f"{base}/nousage/v1/chat/completions",
                None,
                "s",
                "u",
            )

        with pytest.raises(ValueError, match="byte cap"):
            am.call_llm(
                "openai-compat",
                "gpt-4o-mini",
                f"{base}/huge/v1/chat/completions",
                None,
                "s",
                "u",
            )

        text, in_t, out_t = am.call_llm(
            "anthropic",
            "claude-haiku-4-5",
            f"{base}/ok/v1/messages",
            "sk-ant-explicit",
            "s",
            "u",
        )
        assert text == '{"ok":1}' and (in_t, out_t) == (10, 5)
        assert seen_ant_key == ["sk-ant-explicit"]
    finally:
        httpd.shutdown()
        httpd.server_close()

    assert (
        am.verify_task_answer(am.TASKS[0], '{"a":' * 1500 + "1" + "}" * 1500) is False
    )

    void_expect = {
        "mechanism": "auction.v1",
        "direction": "reverse",
        "unit": am.UNIT,
        "bound": 100,
        "min_commits": 2,
        "terms_hash": "sha256:" + "0" * 64,
        "external_ref": am.TASKS[0].external_ref,
    }
    void_cert = {
        "deal_id": "d_" + "0" * 64,
        "mechanism": "auction.v1",
        "outcome": "VOID",
        "terms_hash": void_expect["terms_hash"],
        "external_ref": am.TASKS[0].external_ref,
        "parties": [{"index": i, "label": b} for i, b in enumerate(am.BUILDERS)],
        "void_flakers": [{"index": 1, "label": "builder_extract"}],
        "result": None,
    }
    am.check_cert_binding(
        void_cert, void_cert["deal_id"], void_expect, list(am.BUILDERS)
    )
    bad_void = dict(void_cert, result={"outcome": "no_award"})
    with pytest.raises(ValueError, match="null result"):
        am.check_cert_binding(
            bad_void, bad_void["deal_id"], void_expect, list(am.BUILDERS)
        )

    monkeypatch.setattr(
        am,
        "run_task_auction",
        lambda *a, **k: (void_cert, void_expect["terms_hash"], 100),
    )
    capsys.readouterr()
    rc_void = am.main(
        ["--base-url", "https://redeal.dev", "--pubkey-file", str(dummy_pk)]
    )
    out_void = capsys.readouterr().out
    assert rc_void == 1
    assert "VOID (flakers: builder_extract)" in out_void


def _parse_caddy_blocks(text):
    blocks, block, depth = {}, None, 0
    for raw_line in text.splitlines():
        s = raw_line.strip()
        if not s or s.startswith("#"):
            continue
        if block is None:
            if s.endswith("{") and not s.startswith("{"):
                block = s[:-1].strip()
                blocks[block] = []
                depth = 1
            elif "{" in s:
                depth += s.count("{") - s.count("}")
                block = "__global__" if depth > 0 else None
        else:
            blocks.setdefault(block, []).append(raw_line)
            depth += s.count("{") - s.count("}")
            if depth <= 0:
                block, depth = None, 0
    return blocks


def _extract_caddy_subblock(lines, start_header):
    idx = next(i for i, ln in enumerate(lines) if ln.strip() == start_header)
    out, depth = [], 0
    for ln in lines[idx:]:
        out.append(ln.strip())
        depth += ln.count("{") - ln.count("}")
        if depth <= 0:
            return out
    raise AssertionError(f"unclosed Caddy subblock: {start_header}")


def test_discovery_surfaces_and_caddyfile():
    root_dir = pathlib.Path(ROOT)
    site_dir = root_dir / "site"
    site_skill_raw = (site_dir / "skill.md").read_bytes()
    repo_skill_raw = (root_dir / "skills" / "redeal" / "SKILL.md").read_bytes()
    assert b"\r\n" not in site_skill_raw
    assert b"\r\n" not in repo_skill_raw
    assert repo_skill_raw.startswith(b"---\n")
    fm_part, body = repo_skill_raw[4:].split(b"\n---\n\n", 1)
    fm_lines = fm_part.decode("utf-8").splitlines()
    assert len(fm_lines) == 2
    assert fm_lines[0] == "name: redeal"
    assert fm_lines[1].startswith('description: "') and fm_lines[1].endswith('"')
    desc = json.loads(fm_lines[1].split(": ", 1)[1])
    assert 0 < len(desc) <= 1024
    assert body == site_skill_raw

    site_skill_txt = site_skill_raw.decode("utf-8")
    assert "https://redeal.dev" in site_skill_txt
    assert "https://redeal.dev/openapi.json" in site_skill_txt
    assert "`/openapi.json`" not in site_skill_txt

    robots_raw = (site_dir / "robots.txt").read_bytes()
    assert b"\r\n" not in robots_raw and robots_raw.endswith(b"\n")
    robots_txt = robots_raw.decode("utf-8")
    robots_lines = robots_txt.splitlines()
    want_robots = [
        "User-agent: *",
        "Disallow: /v1/",
        "Allow: /",
        "",
        "Sitemap: https://redeal.dev/sitemap.xml",
    ]
    assert robots_lines == want_robots
    disallows = [
        ln.split(":", 1)[1].strip() for ln in robots_lines if ln.startswith("Disallow:")
    ]

    def _is_disallowed(path):
        for d in disallows:
            if d.endswith("$") and path == d[:-1]:
                return True
            if not d.endswith("$") and path.startswith(d):
                return True
        return False

    rp = urllib.robotparser.RobotFileParser()
    rp.parse(robots_lines)
    for blocked in ("/v1/status",):
        assert _is_disallowed(blocked), blocked
        assert not rp.can_fetch("GPTBot", blocked), blocked
    for allowed in ("/", "/llms.txt", "/skill.md", "/openapi.json", "/sitemap.xml"):
        assert not _is_disallowed(allowed), allowed
        assert rp.can_fetch("GPTBot", allowed), allowed
    assert "stage.redeal.dev" not in robots_txt and "http://" not in robots_txt

    sitemap_raw = (site_dir / "sitemap.xml").read_bytes()
    assert b"\r\n" not in sitemap_raw and sitemap_raw.endswith(b"\n")
    sitemap_txt = sitemap_raw.decode("utf-8")
    assert "stage.redeal.dev" not in sitemap_txt
    root = ET.fromstring(sitemap_txt)
    ns = "{http://www.sitemaps.org/schemas/sitemap/0.9}"
    assert root.tag == f"{ns}urlset"
    locs = [el.text for el in root.findall(f"{ns}url/{ns}loc")]
    want_locs = [
        "https://redeal.dev/",
        "https://redeal.dev/llms.txt",
        "https://redeal.dev/skill.md",
        "https://redeal.dev/openapi.json",
    ]
    assert locs == want_locs and len(set(locs)) == len(locs)
    for loc in locs:
        assert not loc.startswith("http://") and "stage.redeal.dev" not in loc
        rel = loc.removeprefix("https://redeal.dev")
        target = "index.html" if rel == "/" else rel.lstrip("/")
        assert (site_dir / target).is_file(), loc
        assert not _is_disallowed(rel) and rp.can_fetch("GPTBot", rel), loc

    llms_raw = (site_dir / "llms.txt").read_bytes()
    assert b"\r\n" not in llms_raw and llms_raw.endswith(b"\n")
    llms_txt = llms_raw.decode("utf-8")
    assert llms_txt.startswith("# Redeal\n\n> ")
    assert "## Docs" in llms_txt and "## Optional" in llms_txt
    links = re.findall(r"\]\(([^)]+)\)", llms_txt)
    assert links
    for href in links:
        assert href.startswith("https://"), href
        assert not any(
            bad in href for bad in ("/d/", "/c/", "/c/c_", "/v1/", "stage.redeal.dev")
        ), href
        if href.startswith("https://redeal.dev/"):
            rel = href.removeprefix("https://redeal.dev")
            target = "index.html" if rel == "/" else rel.lstrip("/")
            assert (site_dir / target).is_file(), href
    for needle in (
        "https://redeal.dev/skill.md",
        "https://redeal.dev/openapi.json",
        "auction.v1",
        "settle.v1",
        "flip.v1",
        "VOID",
        "docs/redeal.dev.pubkey",
        "1,952",
    ):
        assert needle in llms_txt, needle

    raw_pk = (
        (root_dir / "docs" / "redeal.dev.pubkey").read_text(encoding="utf-8").strip()
    )
    want_fp = "sha256:" + hashlib.sha256(bytes.fromhex(raw_pk[8:])).hexdigest()
    for text in (llms_txt, site_skill_txt):
        fps = re.findall(r"sha256:[0-9a-f]{64}", text)
        assert fps and all(fp == want_fp for fp in fps)
    assert not re.search(r"mldsa65:[0-9a-f]{3904}", llms_txt)
    for leak in (
        r"/Users/",
        r"/home/",
        r"127\.0\.0\.1",
        r"localhost",
        r"::1",
        r"(?:ct|it|d)_[0-9a-f]{64}",
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
    ):
        assert not re.search(leak, llms_txt), leak

    caddy_txt = (root_dir / "Caddyfile").read_text(encoding="utf-8")
    blocks = _parse_caddy_blocks(caddy_txt)
    assert {
        "redeal.dev",
        "api.redeal.dev",
        "www.redeal.dev",
        "stage.redeal.dev",
    } <= set(blocks)

    for host in ("redeal.dev", "stage.redeal.dev"):
        stripped = [ln.strip() for ln in blocks[host]]
        assert "redir /index.html / permanent" in stripped, host
        assert "redir /d /d/ permanent" not in stripped, host
        assert "redir /c /c/ permanent" not in stripped, host
        assert (
            "handle @dpage {" not in stripped and "handle @cpage {" not in stripped
        ), host
        assert "try_files {path} {path}/index.html" in stripped, host
        assert "try_files {path} {path}/index.html /index.html" not in stripped, host

    prod_stripped = [ln.strip() for ln in blocks["redeal.dev"]]
    assert 'X-Robots-Tag "noindex, nofollow"' not in prod_stripped
    assert "handle /robots.txt {" not in prod_stripped

    prod_assets = set(
        next(
            ln.strip()
            for ln in blocks["redeal.dev"]
            if ln.strip().startswith("@asset ")
        ).split()
    )
    for p in (
        "/style.css",
        "/robots.txt",
        "/sitemap.xml",
        "/llms.txt",
        "/skill.md",
        "/openapi.json",
    ):
        assert p in prod_assets, p

    stage_assets = set(
        next(
            ln.strip()
            for ln in blocks["stage.redeal.dev"]
            if ln.strip().startswith("@asset ")
        ).split()
    )
    assert "/llms.txt" in stage_assets and "/style.css" in stage_assets
    assert "/robots.txt" not in stage_assets and "/sitemap.xml" not in stage_assets

    stage_stripped = [ln.strip() for ln in blocks["stage.redeal.dev"]]
    assert 'X-Robots-Tag "noindex, nofollow"' in stage_stripped
    sub = _extract_caddy_subblock(blocks["stage.redeal.dev"], "handle /robots.txt {")
    assert 'header Content-Type "text/plain; charset=utf-8"' in sub
    assert "respond <<TXT" in sub and "User-agent: *" in sub
    assert "Disallow: /" in sub and "TXT 200" in sub
    assert not any("\\n" in ln for ln in sub)

    s_sub = _extract_caddy_subblock(blocks["stage.redeal.dev"], "handle /sitemap.xml {")
    assert 'respond "not found" 404' in s_sub

    api_stripped = [ln.strip() for ln in blocks["api.redeal.dev"]]
    assert 'X-Robots-Tag "noindex, nofollow"' in api_stripped
    assert "redir https://redeal.dev{uri} 308" in api_stripped
    assert not any(
        ln.startswith(("handle ", "@v1", "@small", "log ")) for ln in api_stripped
    )


def test_homepage_http_and_portal_404s(live):
    srv, _client = live
    h = Harness(srv.port).start()
    try:

        def fetch(path):
            conn = http.client.HTTPConnection("127.0.0.1", h.port, timeout=10)
            conn.request("GET", path)
            resp = conn.getresponse()
            body = resp.read().decode("utf-8", "replace")
            headers = {k.lower(): v for k, v in resp.getheaders()}
            conn.close()
            return resp.status, headers, body

        st, hdrs, html = fetch("/")
        assert st == 200
        assert "default-src 'self'" in hdrs.get("content-security-policy", "")
        assert "<script" not in html.lower()
        assert "<header>" in html and "<main>" in html and "<footer" in html
        assert 'href="/d/' not in html and 'href="/c/' not in html
        cert_links = re.findall(r'href="(/v1/certificates/c_[0-9a-f]{64})"', html)
        assert len(cert_links) == 7  # 1 hero secondary CTA + 6 terminal links
        assert "uvx redeal verify cert.json" in html

        for p, want_mime in (
            ("/style.css", "text/css"),
            ("/skill.md", "text/markdown"),
            ("/openapi.json", "application/json"),
            ("/llms.txt", "text/plain"),
            ("/robots.txt", "text/plain"),
            ("/sitemap.xml", "application/xml"),
        ):
            st_a, hdr_a, _ = fetch(p)
            assert st_a == 200, (p, st_a)
            assert want_mime in hdr_a.get("content-type", ""), (p, hdr_a)
            assert "default-src 'self'" in hdr_a.get("content-security-policy", ""), p

        st_api, hdr_api, body_api = fetch("/v1/status")
        assert st_api == 200
        assert "application/json" in hdr_api.get("content-type", "")
        assert json.loads(body_api)["current_pubkey"].startswith("mldsa65:")

        for p, want_st in (
            ("/index.html", 301),
            ("/d/", 404),
            ("/c/", 404),
            ("/nonexistent", 404),
        ):
            st_p, hdr_p, _ = fetch(p)
            assert st_p == want_st, (p, st_p)
            if want_st == 301:
                assert hdr_p.get("location") == "/"
    finally:
        h.stop()
