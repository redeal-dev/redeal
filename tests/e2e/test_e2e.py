"""Live full-stack E2E: compiled server binary + Python SDK/CLI + JS matrix.

Runs the real `server --dev-insecure-signer` binary (exact spawned PID is
terminated in fixture teardown; never pkill by name).
"""

import glob
import json
import os
import shutil
import socket
import subprocess
import sys
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "python"))

from redeal import (
    DealCancelledError,
    DealExpiredError,
    RedealClient,
    verify_certificate,
    verify_commitments,
)

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SERVER_BIN = os.path.join(ROOT, "target", "debug", "server")
NODE_CANDIDATES = [
    os.environ.get("REDEAL_NODE_BIN"),
    shutil.which("node"),
] + sorted(glob.glob(os.path.join(
    ROOT, ".venv/lib/python*/site-packages/playwright/driver/node")))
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
            [SERVER_BIN, "--dev-insecure-signer", "--db", self.db_path,
             "--bind", f"127.0.0.1:{self.port}"],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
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


def node_bin():
    for cand in NODE_CANDIDATES:
        if cand and os.path.exists(cand):
            return cand
    return None


def js_verify(cert_path, pubkey):
    node = node_bin()
    if not node:
        pytest.fail("BLOCKED: node binary unavailable for JS PQC matrix leg")
    out = subprocess.run(
        [node, os.path.join(ROOT, "tests", "e2e", "verify_matrix.mjs"),
         str(cert_path), pubkey],
        check=False, capture_output=True, text=True, timeout=60,
    )
    assert out.returncode == 0, out.stdout + out.stderr
    assert "MATRIX_JS_VERIFY_OK" in out.stdout


def run_auction(client, params, labels, bids, expect):
    parties = [{"label": x} for x in labels]
    deal = client.create_deal(
        "auction.v1", parties, params, 300, 300)
    receipts = []
    inputs = [{"bid": b} for b in bids]
    for i, party in enumerate(deal.parties):
        receipts.append(client.seal(
            deal.deal_id, party.invite_token, inputs[i], expect=expect))
    for party in deal.parties[:-1]:
        r = receipts[party.index]
        client.reveal(deal.deal_id, party.invite_token, r.input, r.salt)
    last = deal.parties[-1]
    cert = client.wait_certificate(
        deal.deal_id, last.invite_token, receipt=receipts[last.index],
        timeout_s=30)
    return deal, receipts, cert


def test_auction_full_py_js_matrix(live, tmp_path):
    _srv, client = live
    expect = {"mechanism": "auction.v1", "direction": "reverse",
              "unit": "USD_CENTS", "bound": 500000}
    _deal, receipts, cert = run_auction(
        client,
        {"direction": "reverse", "unit": "USD_CENTS", "bound": 500000},
        ["vendor_a", "vendor_b", "vendor_c"],
        [420000, 380000, 450000], expect)
    assert cert["outcome"] == "COMPUTED"
    assert cert["result"]["winner"] == "vendor_b"
    assert cert["result"]["price"] == 380000
    assert verify_certificate(cert, pubkeys=pubkeys(client), reveals=[r.to_reveal() for r in receipts]) is True
    cert_path = tmp_path / "cert.json"
    cert_path.write_text(json.dumps(cert))
    js_verify(cert_path, client.status()["current_pubkey"])


def test_auction_tie_no_award_max(live):
    _srv, client = live
    _d, receipts, cert = run_auction(
        client, {"direction": "reverse", "unit": "USD"},
        ["a", "b", "c"], [100, 100, 150],
        {"mechanism": "auction.v1", "direction": "reverse",
         "unit": "USD", "bound": None})
    assert cert["result"]["winner"] in ("a", "b")
    assert verify_certificate(cert, pubkeys=pubkeys(client), reveals=[r.to_reveal() for r in receipts]) is True

    _d, receipts, cert = run_auction(
        client,
        {"direction": "reverse", "unit": "USD_CENTS", "bound": 100},
        ["a", "b"], [200, 300],
        {"mechanism": "auction.v1", "direction": "reverse",
         "unit": "USD_CENTS", "bound": 100})
    assert cert["result"]["outcome"] == "no_award"
    assert cert["result"]["winner"] is None
    assert verify_certificate(cert, pubkeys=pubkeys(client), reveals=[r.to_reveal() for r in receipts]) is True

    _d, receipts, cert = run_auction(
        client, {"direction": "forward", "unit": "USD_CENTS"},
        ["a", "b"], [2**62 - 1, 5],
        {"mechanism": "auction.v1", "direction": "forward",
         "unit": "USD_CENTS", "bound": None})
    assert cert["result"]["winner"] == "a"
    assert cert["result"]["price"] == 2**62 - 1
    assert verify_certificate(cert, pubkeys=pubkeys(client), reveals=[r.to_reveal() for r in receipts]) is True


def run_settle(client, buyer, seller):
    deal = client.create_deal(
        "settle.v1",
        [{"label": "buyer_co", "role": "buyer"},
         {"label": "seller_co", "role": "seller"}],
        {"unit": "USD_CENTS"}, 300, 300)
    receipts = []
    for i, party in enumerate(deal.parties):
        bound = buyer if i == 0 else seller
        receipts.append(client.seal(
            deal.deal_id, party.invite_token, {"bound": bound},
            expect={"mechanism": "settle.v1", "unit": "USD_CENTS"}))
    r0 = receipts[0]
    client.reveal(deal.deal_id, deal.parties[0].invite_token,
                  r0.input, r0.salt)
    cert = client.wait_certificate(
        deal.deal_id, deal.parties[1].invite_token,
        receipt=receipts[1], timeout_s=30)
    return receipts, cert


def test_settle_odd_and_no_deal(live):
    _srv, client = live
    receipts, cert = run_settle(client, 1001, 600)
    assert cert["result"]["outcome"] == "settled"
    # (1001+600)//2 = 800, plus odd-round bit in {0,1}
    assert cert["result"]["price"] in (800, 801)
    assert verify_certificate(cert, pubkeys=pubkeys(client), reveals=[r.to_reveal() for r in receipts]) is True
    receipts, cert = run_settle(client, 400, 600)
    assert cert["result"]["outcome"] == "no_deal"
    assert cert["result"]["price"] is None
    assert verify_certificate(cert, pubkeys=pubkeys(client), reveals=[r.to_reveal() for r in receipts]) is True


def test_flip_auto_nonce_replay(live):
    _srv, client = live
    deal = client.create_deal(
        "flip.v1", [{"label": "alice"}, {"label": "bob"}], {}, 300, 300)
    receipts = []
    for party in deal.parties:
        receipts.append(client.seal(
            deal.deal_id, party.invite_token, None,
            expect={"mechanism": "flip.v1"}))
    r0 = receipts[0]
    client.reveal(deal.deal_id, deal.parties[0].invite_token,
                  r0.input, r0.salt)
    cert = client.wait_certificate(
        deal.deal_id, deal.parties[1].invite_token,
        receipt=receipts[1], timeout_s=30)
    assert cert["result"]["winner"] in ("alice", "bob")
    assert verify_certificate(cert, pubkeys=pubkeys(client), reveals=[r.to_reveal() for r in receipts]) is True


def test_restart_mid_revealing_recovers(live, tmp_path):
    srv, client = live
    deal = client.create_deal(
        "auction.v1", [{"label": "a"}, {"label": "b"}],
        {"direction": "reverse", "unit": "USD"}, 300, 300)
    expect = {"mechanism": "auction.v1", "direction": "reverse",
              "unit": "USD", "bound": None}
    r0 = client.seal(deal.deal_id, deal.parties[0].invite_token,
                     {"bid": 10}, expect=expect)
    r1 = client.seal(deal.deal_id, deal.parties[1].invite_token,
                     {"bid": 20}, expect=expect)
    client.reveal(deal.deal_id, deal.parties[0].invite_token,
                  r0.input, r0.salt)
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
        client2.reveal(deal.deal_id, deal.parties[0].invite_token,
                       r0.input, r0.salt)
        cert = client2.wait_certificate(
            deal.deal_id, deal.parties[1].invite_token, receipt=r1,
            timeout_s=30)
        assert cert["outcome"] == "COMPUTED"
        assert cert["result"]["winner"] == "a"
        assert verify_certificate(
            cert, pubkeys=pubkeys(client2)) is True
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
        "auction.v1", [{"label": "a"}, {"label": "b"}],
        {"direction": "reverse", "unit": "USD"}, 10, 30)
    final = wait_state(client, deal.deal_id, deal.creator_token,
                       {"EXPIRED"}, timeout_s=40)
    assert final.state == "EXPIRED"
    with pytest.raises(DealExpiredError):
        client.wait_certificate(
            deal.deal_id, deal.creator_token, auto_reveal=False,
            timeout_s=20)


def test_void_on_flaker_after_reveal_deadline(live):
    _srv, client = live
    deal = client.create_deal(
        "auction.v1", [{"label": "a"}, {"label": "b"}],
        {"direction": "reverse", "unit": "USD"}, 10, 30)
    expect = {"mechanism": "auction.v1", "direction": "reverse",
              "unit": "USD", "bound": None}
    r0 = client.seal(deal.deal_id, deal.parties[0].invite_token,
                     {"bid": 10}, expect=expect)
    client.seal(deal.deal_id, deal.parties[1].invite_token,
                {"bid": 20}, expect=expect)
    client.reveal(deal.deal_id, deal.parties[0].invite_token,
                  r0.input, r0.salt)
    final = wait_state(client, deal.deal_id, deal.creator_token,
                       {"VOID"}, timeout_s=120)
    assert final.state == "VOID"
    cert = client.wait_certificate(
        deal.deal_id, deal.creator_token, auto_reveal=False,
        timeout_s=30)
    assert cert["outcome"] == "VOID"
    assert cert["result"] is None
    flakers = [f["index"] for f in cert["void_flakers"]]
    assert flakers == [1]
    assert verify_certificate(cert, pubkeys=pubkeys(client)) is True
    assert verify_commitments(cert, [r0.to_reveal()], pubkeys=pubkeys(client)) is True

    # Cancel flow triggers DealCancelledError.
    cd = client.create_deal("auction.v1", [{"label": "a"}, {"label": "b"}], {"direction": "reverse", "unit": "USD"}, 300, 300)
    assert client.cancel_deal(cd.deal_id, cd.creator_token)["state"] == "CANCELLED"
    with pytest.raises(DealCancelledError):
        client.wait_certificate(cd.deal_id, cd.creator_token, auto_reveal=False, timeout_s=5)


def cli_run(args, base, state_dir, stdin=None):
    env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "python"))
    cmd = [sys.executable, "-m", "redeal", "--base-url", base,
           "--state-dir", str(state_dir)] + args
    out = subprocess.run(cmd, check=False, capture_output=True, text=True,
                         input=stdin, env=env, timeout=60, cwd=ROOT)
    return out


def test_cli_live_flow(live, tmp_path):
    srv, client = live
    state = tmp_path / "state"
    created = cli_run(
        ["create", "--json", "--mechanism", "auction.v1",
         "--party", "a", "--party", "b",
         "--params", '{"direction":"reverse","unit":"USD"}',
         "--commit-ttl", "300", "--reveal-ttl", "300"],
        srv.base, state)
    assert created.returncode == 0, created.stderr
    data = json.loads(created.stdout)
    deal_id = data["deal_id"]
    tokens = [p["invite_token"] for p in data["parties"]]
    receipts = []
    for i, token in enumerate(tokens):
        receipt_path = tmp_path / f"receipt{i}.json"
        sealed = cli_run(
            ["seal", deal_id, "--token", token, "--input-stdin",
             "--no-expect", "--receipt-out", str(receipt_path)],
            srv.base, state, stdin=json.dumps({"bid": 30 - i * 10}))
        assert sealed.returncode == 0, sealed.stderr
        receipts.append(receipt_path)
    revealed0 = cli_run(
        ["reveal", deal_id, "--token", tokens[0],
         "--receipt-file", str(receipts[0])], srv.base, state)
    assert revealed0.returncode == 0, revealed0.stderr
    waited = cli_run(
        ["wait", deal_id, "--token", tokens[1],
         "--receipt-file", str(receipts[1]), "--timeout", "30"],
        srv.base, state)
    assert waited.returncode == 0, waited.stderr + waited.stdout
    cert_out = cli_run(["cert", deal_id, "--token", tokens[0], "--json"],
                       srv.base, state)
    assert cert_out.returncode == 0, cert_out.stderr
    cert_path = tmp_path / "cli-cert.json"
    cert_path.write_text(cert_out.stdout)
    replay_path = tmp_path / "replay.json"
    replay_path.write_text(json.dumps([json.loads(p.read_text()) for p in receipts]))
    status = client.status()
    verified = cli_run(
        ["verify", str(cert_path), "--pubkey",
         status["current_pubkey"], "--replay", str(replay_path)], srv.base, state)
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
        srv.base, state)
    assert verified_pinned.returncode == 0, verified_pinned.stderr + verified_pinned.stdout
    assert "OK" in verified_pinned.stdout

    status_out = cli_run(["status", "--json"], srv.base, state)
    assert status_out.returncode == 0, status_out.stderr
    status_path = tmp_path / "status.json"
    status_path.write_text(status_out.stdout)
    verified_status = cli_run(
        ["verify", str(cert_by_id_path), "--pubkey-file", str(status_path)],
        srv.base, state)
    assert verified_status.returncode == 0, verified_status.stderr + verified_status.stdout
    assert "OK" in verified_status.stdout
