#!/usr/bin/env bash
# Redeal v2 AWS KMS ML_DSA_65 EXTERNAL_MU smoke test (spec 3.2/9.1).
# Honest by construction: without real credentials it prints BLOCKED and
# exits 3, writing nothing. On real success it completes a flip deal against
# a production-mode server, verifies the cert offline, and only then writes
# vectors/kms-smoke.json.
set -euo pipefail
cd "$(dirname "$0")/.."

if [ -z "${REDEAL_KMS_KEY_ID:-}" ]; then
  echo "BLOCKED: REDEAL_KMS_KEY_ID is required for the KMS smoke test" >&2
  exit 3
fi
if [ -z "${AWS_PROFILE:-}" ] && { [ -z "${AWS_ACCESS_KEY_ID:-}" ] || [ -z "${AWS_SECRET_ACCESS_KEY:-}" ]; }; then
  echo "BLOCKED: AWS credentials (AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY or AWS_PROFILE) are required" >&2
  exit 3
fi

PORT="${REDEAL_SMOKE_PORT:-18080}"
DB="$(mktemp "${TMPDIR:-/tmp}/redeal-kms-smoke.XXXXXX")"
cargo build --release -p server || { echo "BLOCKED: cargo build failed" >&2; exit 3; }

./target/release/server --db "$DB" --bind "127.0.0.1:$PORT" &
PID=$!
cleanup() {
  kill "$PID" 2>/dev/null || true
  wait "$PID" 2>/dev/null || true
  rm -f -- "$DB" "$DB-wal" "$DB-shm"
}
trap cleanup EXIT

PY_BIN="${REDEAL_PYTHON:-python3}"
[ -x .venv/bin/python ] && PY_BIN=.venv/bin/python
"$PY_BIN" - "$PORT" "$PID" <<'PY'
import hashlib, json, os, sys, time, urllib.request, urllib.error

port, pid = sys.argv[1], int(sys.argv[2])
base = f"http://127.0.0.1:{port}"

def req(method, path, token=None, body=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(base + path, data=data, method=method)
    r.add_header("X-Real-IP", "127.0.0.1")
    if body is not None:
        r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(r, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        raw = e.read().decode(errors="replace")
        try:
            parsed = json.loads(raw or "{}")
        except ValueError:
            parsed = {"raw": raw}
        ra = e.headers.get("Retry-After") if e.headers else None
        if isinstance(parsed, dict) and ra is not None:
            parsed["_retry_after"] = ra
        return e.code, parsed

def commitment(input_obj, salt_hex):
    jcs = json.dumps(input_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return "sha256:" + hashlib.sha256(jcs + bytes.fromhex(salt_hex)).hexdigest()

# Wait for the production server (it fetches the KMS public key at startup).
deadline = time.time() + 60
while True:
    try:
        os.kill(pid, 0)
    except OSError:
        print("BLOCKED: spawned server exited early (port conflict or KMS startup error)", file=sys.stderr)
        sys.exit(3)
    try:
        status, _ = req("GET", "/v1/status")
        if status == 200:
            break
    except Exception:
        pass
    if time.time() > deadline:
        print("BLOCKED: server did not become ready", file=sys.stderr); sys.exit(3)
    time.sleep(0.5)

status, st = req("GET", "/v1/status")
pubkey_hex = st["current_pubkey"].split(":", 1)[1]

s, deal = req("POST", "/v1/deals", body={
    "mechanism": "flip.v1",
    "parties": [{"label": "alice"}, {"label": "bob"}],
    "params": {},
    "commit_ttl_s": 600,
    "reveal_ttl_s": 600,
})
assert s == 201, (s, deal)
deal_id, invites = deal["deal_id"], [p["invite_token"] for p in deal["parties"]]
nonces = ["11" * 32, "22" * 32]
salts = ["aa" * 32, "bb" * 32]
cert_id = None
for i in range(2):
    inp = {"nonce": nonces[i]}
    s, r = req("POST", f"/v1/deals/{deal_id}/commit", invites[i], {"commitment": commitment(inp, salts[i])})
    assert s == 200, (s, r)
for i in range(2):
    for _ in range(10):
        s, r = req("POST", f"/v1/deals/{deal_id}/reveal", invites[i], {"input": {"nonce": nonces[i]}, "salt": salts[i]})
        if s == 200:
            break
        if s != 503:
            break
        time.sleep(min(int(r.get("_retry_after", 2)) if isinstance(r, dict) and str(r.get("_retry_after", "")).isdigit() else 2, 10))
    assert s == 200, (s, r)
    cert_id = r.get("cert_id") or cert_id
assert cert_id, "missing cert_id after reveal"

for _ in range(120):
    s, cert = req("GET", f"/v1/certificates/{cert_id}")
    if s == 200:
        break
    time.sleep(0.5)
else:
    print("BLOCKED: certificate never available", file=sys.stderr); sys.exit(3)

sys.path.insert(0, os.path.abspath("python"))
from redeal.verify import verify_certificate
verify_certificate(cert, pubkeys=[st["current_pubkey"]])

os.makedirs("vectors", exist_ok=True)
with open("vectors/kms-smoke.json", "w") as f:
    f.write(json.dumps(cert, indent=2, sort_keys=True) + "\n")
print("KMS smoke OK: vectors/kms-smoke.json written and verified offline")
PY
