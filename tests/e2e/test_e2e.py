"""Live full-stack E2E: compiled server binary + Python SDK/CLI + static HTTP.

Runs the real `server --dev-insecure-signer` binary (exact spawned PID is
terminated in fixture teardown; never pkill by name).
"""

import ast
import errno
import hashlib
import http.client
import json
import os
import pathlib
import re
import socket
import subprocess
import sys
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
    env.pop("REDEAL_URL", None)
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
    assert not (pathlib.Path(ROOT) / "examples" / "agent_market.py").exists()
    for name in ("rfq_auction.py", "blind_settle.py"):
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
    assert "agent_market" not in llms_txt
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
        "overlap.v1",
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
        assert "request_body {" not in stripped, host
        assert "@small path /v1/deals/*/commit /v1/deals/*/cancel" in stripped, host
        assert "@reveal path /v1/deals/*/reveal" in stripped, host
        assert (
            "@default_body not path /v1/deals/*/commit /v1/deals/*/cancel /v1/deals/*/reveal"
            in stripped
        ), host
        assert "max_size 4KiB" in _extract_caddy_subblock(
            blocks[host], "request_body @small {"
        ), host
        assert "max_size 128KiB" in _extract_caddy_subblock(
            blocks[host], "request_body @reveal {"
        ), host
        assert "max_size 64KiB" in _extract_caddy_subblock(
            blocks[host], "request_body @default_body {"
        ), host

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
        ln.startswith(
            (
                "handle ",
                "@v1",
                "@small",
                "@reveal",
                "@default_body",
                "request_body",
                "log ",
            )
        )
        for ln in api_stripped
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
        assert not re.search(r"/v1/certificates/c_[0-9a-f]{64}", html)
        assert "agent_market" not in html and "terminal" not in html
        assert 'class="cta' not in html and "How it works" not in html
        assert "Honest trust boundary" not in html
        for link in ('href="/skill.md"', 'href="/openapi.json"', 'href="/llms.txt"'):
            assert link in html, link
        raw_pk = (
            pathlib.Path(ROOT, "docs", "redeal.dev.pubkey")
            .read_text(encoding="utf-8")
            .strip()
        )
        want_fp = "sha256:" + hashlib.sha256(bytes.fromhex(raw_pk[8:])).hexdigest()
        assert want_fp in html
        assert "uvx redeal verify cert.json" in html

        for p, want_mime in (
            ("/style.css", "text/css"),
            ("/skill.md", "text/markdown"),
            ("/openapi.json", "application/json"),
            ("/llms.txt", "text/plain"),
            ("/robots.txt", "text/plain"),
            ("/sitemap.xml", "application/xml"),
        ):
            st_a, hdr_a, body_a = fetch(p)
            assert st_a == 200, (p, st_a)
            assert want_mime in hdr_a.get("content-type", ""), (p, hdr_a)
            assert "default-src 'self'" in hdr_a.get("content-security-policy", ""), p
            if p == "/style.css":
                assert ".cta" not in body_a and ".terminal" not in body_a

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


def test_overlap_v1_live_e2e(live):
    _srv, client = live
    t1, t2, t3 = f"{1:064x}", f"{2:064x}", f"{3:064x}"
    salt = "aa" * 32

    # Start a short-TTL VOID deal first so its 30s reveal window runs alongside the cases below.
    v_deal = client.create_deal(
        "overlap.v1",
        [{"label": "alpha"}, {"label": "beta"}],
        {"mode": "tags", "max_items": 10},
        commit_ttl_s=10,
        reveal_ttl_s=30,
    )
    vr0 = client.seal(
        v_deal.deal_id,
        v_deal.parties[0].invite_token,
        {"tags": [t1, t2]},
        expect={"mechanism": "overlap.v1", "mode": "tags", "max_items": 10},
        salt=salt,
    )
    client.seal(
        v_deal.deal_id,
        v_deal.parties[1].invite_token,
        {"tags": [t2, t3]},
        expect={"mechanism": "overlap.v1", "mode": "tags", "max_items": 10},
        salt=salt,
    )
    client.reveal(v_deal.deal_id, v_deal.parties[0].invite_token, vr0.input, vr0.salt)

    # 1. exists / count / tags end-to-end with offline verification & replay
    for mode, tags_a, tags_b, want in (
        ("exists", [t1, t2], [t2, t3], {"overlap": True}),
        ("count", [t1, t2, t3], [t2, t3], {"overlap": True, "overlap_count": 2}),
        (
            "tags",
            [t1, t2],
            [t2, t3],
            {"overlap": True, "overlap_count": 1, "matched_tags": [t2]},
        ),
    ):
        deal = client.create_deal(
            "overlap.v1",
            [{"label": "alpha"}, {"label": "beta"}],
            {"mode": mode, "max_items": 100},
            commit_ttl_s=60,
            reveal_ttl_s=60,
        )
        r0 = client.seal(
            deal.deal_id,
            deal.parties[0].invite_token,
            {"tags": tags_a},
            expect={"mechanism": "overlap.v1", "mode": mode, "max_items": 100},
            salt=salt,
        )
        r1 = client.seal(
            deal.deal_id,
            deal.parties[1].invite_token,
            {"tags": tags_b},
            expect={"mechanism": "overlap.v1", "mode": mode, "max_items": 100},
            salt=salt,
        )
        client.reveal(deal.deal_id, deal.parties[1].invite_token, r1.input, r1.salt)
        cert = client.wait_certificate(
            deal.deal_id, deal.parties[0].invite_token, receipt=r0, timeout_s=15
        )
        assert (
            verify_certificate(cert, pubkeys=pubkeys(client), reveals=[r0, r1]) is True
        )
        for k, v in want.items():
            assert cert["result"][k] == v

    # 2. >4 KiB reveal succeeds on overlap.v1 while >4 KiB reveal on auction.v1 hits 413
    big_tags = [f"{i:064x}" for i in range(1, 101)]
    ov_big = client.create_deal(
        "overlap.v1",
        [{"label": "a"}, {"label": "b"}],
        {"mode": "count", "max_items": 200},
        commit_ttl_s=60,
        reveal_ttl_s=60,
    )
    rb0 = client.seal(
        ov_big.deal_id,
        ov_big.parties[0].invite_token,
        {"tags": big_tags},
        expect={"mechanism": "overlap.v1"},
        salt=salt,
    )
    rb1 = client.seal(
        ov_big.deal_id,
        ov_big.parties[1].invite_token,
        {"tags": big_tags[:10]},
        expect={"mechanism": "overlap.v1"},
        salt=salt,
    )
    assert len(json.dumps({"input": rb0.input, "salt": rb0.salt})) > 4096
    client.reveal(ov_big.deal_id, ov_big.parties[1].invite_token, rb1.input, rb1.salt)
    big_cert = client.wait_certificate(
        ov_big.deal_id, ov_big.parties[0].invite_token, receipt=rb0, timeout_s=15
    )
    assert big_cert["result"]["overlap_count"] == 10

    auc = client.create_deal(
        "auction.v1",
        [{"label": "a"}, {"label": "b"}],
        {"direction": "reverse", "unit": "USD"},
        commit_ttl_s=60,
        reveal_ttl_s=60,
    )
    ar0 = client.seal(
        auc.deal_id,
        auc.parties[0].invite_token,
        {"bid": 100},
        expect={"mechanism": "auction.v1"},
        salt=salt,
    )
    client.seal(
        auc.deal_id,
        auc.parties[1].invite_token,
        {"bid": 200},
        expect={"mechanism": "auction.v1"},
        salt=salt,
    )
    port = int(client.base_url.rsplit(":", 1)[1])
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request(
        "POST",
        f"/v1/deals/{auc.deal_id}/reveal",
        body=json.dumps(
            {"input": ar0.input, "salt": ar0.salt, "pad": "x" * 4200}
        ).encode(),
        headers={
            "Authorization": f"Bearer {auc.parties[0].invite_token}",
            "Content-Type": "application/json",
        },
    )
    assert conn.getresponse().status == 413
    conn.close()

    # 3. Verify overlap.v1 VOID certificate & partial commitment
    v_final = wait_state(
        client, v_deal.deal_id, v_deal.creator_token, {"VOID"}, timeout_s=120
    )
    assert v_final.state == "VOID"
    v_cert = client.wait_certificate(
        v_deal.deal_id, v_deal.creator_token, auto_reveal=False, timeout_s=30
    )
    assert v_cert["outcome"] == "VOID"
    assert v_cert["result"] is None
    assert [f["index"] for f in v_cert["void_flakers"]] == [1]
    assert verify_certificate(v_cert, pubkeys=pubkeys(client)) is True
    assert (
        verify_commitments(v_cert, [vr0.to_reveal()], pubkeys=pubkeys(client)) is True
    )
