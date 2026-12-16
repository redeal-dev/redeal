"""End-to-end stdio subprocess test for redeal-mcp over a local HTTP mock server."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from redeal.jcs import commitment_of, jcs_bytes, parse_strict
from redeal.verify import compute_result

KEY = MLDSA65PrivateKey.from_seed_bytes(bytes(range(1, 33)))
PUBKEY = "mldsa65:" + KEY.public_key().public_bytes_raw().hex()
NOW = 1_700_000_000


class _MockState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.deals: dict[str, dict] = {}
        self.certs: dict[str, dict] = {}
        self.tokens: dict[str, tuple[str, int | None]] = {}


def _make_handler(state: _MockState):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format, *args):
            return

        def _send_json(self, code: int, obj: dict) -> None:
            raw = jcs_bytes(obj)
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> dict:
            n = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(n) if n > 0 else b"{}"
            return parse_strict(raw)

        def _auth(self) -> tuple[str, int | None] | None:
            auth = self.headers.get("Authorization", "")
            if not auth.startswith("Bearer "):
                return None
            return state.tokens.get(auth[7:])

        def do_GET(self) -> None:
            if self.path == "/v1/status":
                self._send_json(
                    200,
                    {"version": "2.0.1", "now_utc": NOW, "current_pubkey": PUBKEY, "legacy_pubkeys": []},
                )
                return
            if self.path.startswith("/v1/certificates/"):
                cid = self.path.split("/")[-1]
                with state.lock:
                    cert = state.certs.get(cid)
                if cert is None:
                    self._send_json(404, {"error": "CERT_NOT_FOUND", "message": "not found"})
                else:
                    self._send_json(200, cert)
                return
            if self.path.startswith("/v1/deals/"):
                did = self.path.split("/")[-1]
                with state.lock:
                    auth = self._auth()
                    deal = state.deals.get(did)
                    if auth is None or deal is None or auth[0] != did:
                        self._send_json(401, {"error": "UNAUTHORIZED", "message": "unauthorized"})
                        return
                    view = {
                        "deal_id": did,
                        "mechanism": deal["mechanism"],
                        "params": deal["params"],
                        "external_ref": deal.get("external_ref"),
                        "state": deal["state"],
                        "server_now": NOW,
                        "commit_deadline": deal["commit_deadline"],
                        "reveal_deadline": deal["reveal_deadline"],
                        "cert_id": deal.get("cert_id"),
                        "parties": [
                            {
                                "index": p["index"],
                                "label": p["label"],
                                "committed": p["committed"],
                                "did_not_bid": False,
                                "revealed": p["revealed"],
                                **({"commitment": p["commitment"]} if p["commitment"] else {}),
                            }
                            for p in deal["parties"]
                        ],
                    }
                    if auth[1] is not None:
                        view["your_party_index"] = auth[1]
                self._send_json(200, view)
                return
            self._send_json(404, {"error": "NOT_FOUND", "message": "not found"})

        def do_POST(self) -> None:
            body = self._read_json()
            if self.path == "/v1/deals":
                did = "d_" + secrets.token_hex(32)
                ct = "ct_" + secrets.token_hex(32)
                parties = []
                with state.lock:
                    state.tokens[ct] = (did, None)
                    for idx, p in enumerate(body["parties"]):
                        it = "it_" + secrets.token_hex(32)
                        state.tokens[it] = (did, idx)
                        parties.append(
                            {
                                "index": idx,
                                "label": p["label"],
                                "invite_token": it,
                                "committed": False,
                                "revealed": False,
                                "commitment": None,
                                "input": None,
                                "salt": None,
                            }
                        )
                    deal = {
                        "deal_id": did,
                        "mechanism": body["mechanism"],
                        "params": body.get("params") or {},
                        "external_ref": body.get("external_ref"),
                        "state": "OPEN",
                        "commit_deadline": NOW + body["commit_ttl_s"],
                        "reveal_deadline": NOW + body["commit_ttl_s"] + body["reveal_ttl_s"],
                        "parties": parties,
                        "cert_id": None,
                    }
                    state.deals[did] = deal
                self._send_json(
                    201,
                    {
                        "deal_id": did,
                        "state": "OPEN",
                        "server_now": NOW,
                        "creator_token": ct,
                        "commit_deadline": deal["commit_deadline"],
                        "reveal_deadline": deal["reveal_deadline"],
                        "parties": [{"index": p["index"], "label": p["label"], "invite_token": p["invite_token"]} for p in parties],
                    },
                )
                return

            parts = self.path.strip("/").split("/")
            if len(parts) == 4 and parts[0] == "v1" and parts[1] == "deals":
                did, action = parts[2], parts[3]
                with state.lock:
                    auth = self._auth()
                    deal = state.deals.get(did)
                    if auth is None or deal is None or auth[0] != did:
                        self._send_json(401, {"error": "UNAUTHORIZED", "message": "unauthorized"})
                        return
                    if action == "cancel":
                        if auth[1] is not None:
                            self._send_json(403, {"error": "FORBIDDEN", "message": "creator only"})
                            return
                        deal["state"] = "CANCELLED"
                        self._send_json(200, {"deal_id": did, "state": "CANCELLED"})
                        return
                    if auth[1] is None:
                        self._send_json(403, {"error": "FORBIDDEN", "message": "party only"})
                        return
                    party = deal["parties"][auth[1]]
                    if action == "commit":
                        party["committed"] = True
                        party["commitment"] = body["commitment"]
                        deal["state"] = "REVEALING" if all(p["committed"] for p in deal["parties"]) else "COMMITTING"
                        self._send_json(200, {"deal_id": did, "state": deal["state"]})
                        return
                    if action == "reveal":
                        assert commitment_of(body["input"], body["salt"]) == party["commitment"]
                        party["revealed"] = True
                        party["input"] = body["input"]
                        party["salt"] = body["salt"]
                        if all(p["revealed"] for p in deal["parties"]):
                            cert_parties = [
                                {"index": p["index"], "label": p["label"], "commitment": p["commitment"]} for p in deal["parties"]
                            ]
                            res, props = compute_result(
                                deal["mechanism"],
                                did,
                                deal["params"],
                                cert_parties,
                                [p["input"] for p in deal["parties"]],
                                [p["salt"] for p in deal["parties"]],
                            )
                            cid = "c_" + hashlib.sha256(did.encode()).hexdigest()
                            cert_body = {
                                "cert_version": "2",
                                "cert_id": cid,
                                "deal_id": did,
                                "outcome": "COMPUTED",
                                "mechanism": deal["mechanism"],
                                "parties": cert_parties,
                                "result": res,
                                "properties": props,
                                "timing": {
                                    "created_at": NOW,
                                    "commits_closed_at": NOW + 1,
                                    "reveals_closed_at": NOW + 2,
                                    "computed_at": NOW + 2,
                                },
                            }
                            sig = KEY.sign(jcs_bytes(cert_body), context=b"")
                            state.certs[cid] = dict(cert_body, signature="mldsa65:" + sig.hex())
                            deal["cert_id"] = cid
                            deal["state"] = "CERTIFIED"
                            self._send_json(200, {"deal_id": did, "state": "CERTIFIED", "cert_id": cid})
                            return
                        self._send_json(200, {"deal_id": did, "state": "REVEALING"})
                        return
            self._send_json(404, {"error": "NOT_FOUND", "message": "not found"})

    return Handler


def _rpc(proc: subprocess.Popen, req_id: int, method: str, params: dict | None = None) -> dict:
    msg: dict = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        msg["params"] = params
    assert proc.stdin is not None and proc.stdout is not None
    proc.stdin.write((json.dumps(msg) + "\n").encode("utf-8"))
    proc.stdin.flush()
    line = proc.stdout.readline()
    assert line, "unexpected EOF from server"
    resp = json.loads(line.decode("utf-8"))
    assert resp["id"] == req_id
    return resp


def _call_tool(proc: subprocess.Popen, req_id: int, name: str, arguments: dict | None = None) -> dict:
    resp = _rpc(proc, req_id, "tools/call", {"name": name, "arguments": arguments or {}})
    result = resp["result"]
    assert result["isError"] is False, f"{name} failed: {result}"
    return json.loads(result["content"][0]["text"])


def test_mcp_stdio_e2e_lifecycle(tmp_path):
    state = _MockState()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(state))
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()

    pk_file = tmp_path / "srv.pubkey"
    pk_file.write_text(PUBKEY + "\n", encoding="utf-8")
    vault_file = tmp_path / "vault_dir" / "mcp-vault.json"

    repo_root = Path(__file__).resolve().parents[2]
    env = dict(os.environ)
    env["PYTHONPATH"] = f"{repo_root / 'mcp'}:{repo_root / 'python'}"

    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "redeal_mcp.server",
            "--base-url",
            f"http://127.0.0.1:{port}",
            "--pubkey-file",
            str(pk_file),
            "--vault",
            str(vault_file),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    try:
        init = _rpc(proc, 1, "initialize", {"protocolVersion": "2024-11-05"})
        assert init["result"]["serverInfo"]["name"] == "redeal-mcp"
        assert proc.stdin is not None
        proc.stdin.write((json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n").encode("utf-8"))
        proc.stdin.flush()

        tools = _rpc(proc, 2, "tools/list")["result"]["tools"]
        assert len(tools) == 10

        status = _call_tool(proc, 3, "redeal_status")
        assert status["pinning"]["matches_pinned"] is True

        created = _call_tool(
            proc,
            4,
            "redeal_create_deal",
            {
                "mechanism": "auction.v1",
                "parties": [{"label": "alice"}, {"label": "bob"}],
                "params": {"direction": "reverse", "unit": "USD_CENTS", "item": "servers"},
                "commit_ttl_s": 300,
                "reveal_ttl_s": 600,
                "external_ref": "rfq-42",
                "creator_alias": "deal_creator",
            },
        )
        did = created["deal_id"]
        tok_a = created["parties"][0]["invite_token"]
        tok_b = created["parties"][1]["invite_token"]

        assert _call_tool(proc, 5, "redeal_save_token", {"alias": "alice", "token": tok_a, "deal_id": did})["saved"] is True
        assert _call_tool(proc, 6, "redeal_save_token", {"alias": "bob", "token": tok_b, "deal_id": did})["saved"] is True

        insp = _call_tool(proc, 7, "redeal_inspect_deal", {"deal_id": did, "alias": "alice"})
        assert insp["untrusted_metadata"]["item"] == "servers"
        assert insp["untrusted_metadata"]["external_ref"] == "rfq-42"

        seal_a = _call_tool(
            proc,
            8,
            "redeal_seal",
            {"deal_id": did, "alias": "alice", "input": {"bid": 350}, "expect": {"mechanism": "auction.v1"}},
        )
        seal_b = _call_tool(
            proc,
            9,
            "redeal_seal",
            {"deal_id": did, "alias": "bob", "input": {"bid": 420}, "expect": {"mechanism": "auction.v1"}},
        )
        assert seal_a["receipt_saved"] is True and seal_b["state"] == "REVEALING"

        vault_list = _call_tool(proc, 10, "redeal_list_vault")
        assert len(vault_list["records"]) == 3
        assert (os.stat(vault_file).st_mode & 0o777) == 0o600
        assert tok_a not in json.dumps(vault_list)
        assert '"input"' not in json.dumps(vault_list["records"])
        assert '"salt"' not in json.dumps(vault_list["records"])

        rev_b = _call_tool(proc, 11, "redeal_reveal", {"deal_id": did, "alias": "bob"})
        assert rev_b["state"] == "REVEALING"

        # wait_certificate auto-reveals alice and verifies ML-DSA-65 cert + alice's commitment offline
        waited = _call_tool(proc, 12, "redeal_wait_certificate", {"deal_id": did, "alias": "alice", "timeout_s": 10})
        assert waited["verified"] is True
        assert waited["commitment_verified"] is True
        assert waited["cert"]["result"]["winner"] == "alice"
        assert waited["cert"]["result"]["price"] == 350

        # Offline verify tool
        verified = _call_tool(proc, 13, "redeal_verify_certificate", {"cert": waited["cert"]})
        assert verified["verified"] is True

        # Cancel flow on a second deal
        created2 = _call_tool(
            proc,
            14,
            "redeal_create_deal",
            {
                "mechanism": "flip.v1",
                "parties": [{"label": "p0"}, {"label": "p1"}],
                "commit_ttl_s": 300,
                "reveal_ttl_s": 600,
            },
        )
        cancelled = _call_tool(proc, 15, "redeal_cancel_deal", {"deal_id": created2["deal_id"]})
        assert cancelled["state"] == "CANCELLED"

        # overlap.v1 lifecycle through MCP
        t1, t2, t3 = f"{1:064x}", f"{2:064x}", f"{3:064x}"
        ov = _call_tool(
            proc,
            16,
            "redeal_create_deal",
            {
                "mechanism": "overlap.v1",
                "parties": [{"label": "firm_a"}, {"label": "firm_b"}],
                "params": {"mode": "tags", "max_items": 10},
                "commit_ttl_s": 300,
                "reveal_ttl_s": 600,
            },
        )
        ov_id = ov["deal_id"]
        _call_tool(proc, 17, "redeal_save_token", {"alias": "fa", "token": ov["parties"][0]["invite_token"], "deal_id": ov_id})
        _call_tool(proc, 18, "redeal_save_token", {"alias": "fb", "token": ov["parties"][1]["invite_token"], "deal_id": ov_id})
        _call_tool(
            proc,
            19,
            "redeal_seal",
            {
                "deal_id": ov_id,
                "alias": "fa",
                "input": {"tags": [t1, t2]},
                "expect": {"mechanism": "overlap.v1", "mode": "tags", "max_items": 10},
            },
        )
        _call_tool(
            proc,
            20,
            "redeal_seal",
            {
                "deal_id": ov_id,
                "alias": "fb",
                "input": {"tags": [t2, t3]},
                "expect": {"mechanism": "overlap.v1", "mode": "tags", "max_items": 10},
            },
        )
        _call_tool(proc, 21, "redeal_reveal", {"deal_id": ov_id, "alias": "fb"})
        ov_wait = _call_tool(proc, 22, "redeal_wait_certificate", {"deal_id": ov_id, "alias": "fa", "timeout_s": 10})
        assert ov_wait["verified"] is True
        assert ov_wait["cert"]["result"]["overlap"] is True
        assert ov_wait["cert"]["result"]["overlap_count"] == 1
        assert ov_wait["cert"]["result"]["matched_tags"] == [t2]

        proc.stdin.close()
        rc = proc.wait(timeout=5)
        assert rc == 0, proc.stderr.read().decode("utf-8") if proc.stderr else ""
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        srv.shutdown()
        srv.server_close()
