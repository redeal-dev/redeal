#!/usr/bin/env bash
# Redeal CI gate. Fail-fast.
# Missing tools fail loudly (BLOCKED), never a silent PASS.
set -u
cd "$(dirname "$0")/.."
fail=0
err() { echo "CI-FAIL: $*" >&2; fail=1; }

if ! command -v cargo >/dev/null 2>&1; then
  err "BLOCKED: cargo missing"
elif [ -f Cargo.toml ] && [ -d engine/src ]; then
  cargo fmt --check || err "cargo fmt --check failed"
  cargo clippy -p engine -p server --all-targets -- -D warnings \
    || err "cargo clippy (engine/server) failed"
  if [ -d notifier/src ]; then
    cargo clippy -p notifier --all-targets -- -D warnings \
      || err "cargo clippy (notifier) failed"
  fi
fi

RUFF=""
if command -v ruff >/dev/null 2>&1; then
  RUFF=ruff
elif [ -x .venv/bin/ruff ]; then
  RUFF=.venv/bin/ruff
fi
if [ -d python/redeal ]; then
  if [ -z "$RUFF" ]; then
    err "BLOCKED: ruff missing (PATH or .venv/bin/ruff)"
  else
    "$RUFF" format --check python/redeal examples mcp || err "ruff format --check"
    "$RUFF" check python/redeal python/tests vectors/reference.py tests/e2e examples mcp || err "ruff check"
  fi
fi

check_absent() {
  local dir="$1" pat="$2" label="$3"; shift 3
  local hits
  if [ "$#" -gt 0 ]; then
    hits=$(grep -rnE "$pat" "$@" 2>/dev/null || true)
  else
    hits=$(grep -rnE "$pat" "$dir" --include='*.rs' 2>/dev/null || true)
  fi
  [ -n "$hits" ] && { echo "$hits" | head -20; err "$label"; }
}
[ -d engine/src ] && check_absent engine/src 'serde|serde_json' "engine must have zero serde" || true
[ -d server/src ] && check_absent server/src 'axum::(extract::)?Json|axum::\{[^}]*\bJson\b|serde_json::(Value|value::|json!)' "banned patterns in server" || true
[ -d engine/src ] && check_absent engine/src 'axum::(extract::)?Json|serde_json::|serde_json::json!' "banned patterns in engine" || true
for f in server/src/routes.rs server/src/service.rs server/src/db.rs; do
  [ -f "$f" ] && check_absent x 'serde_json::from_' "no serde_json::from_ in $f" "$f" || true
done
[ -d engine/src ] && check_absent engine/src 'serde_json::to_' "no serde_json::to_ in engine" || true
for f in server/src/service.rs server/src/signer.rs server/src/db.rs; do
  [ -f "$f" ] && check_absent x 'serde_json::to_' "no serde_json::to_ on cert paths ($f)" "$f" || true
done
[ -d server/src ] && check_absent server/src '\.to_bytes\(' "no to_bytes (use read_into poll_frame)" || true
[ -d engine/src ] && check_absent engine/src 'HashMap|HashSet|std::time|println!|eprintln!|print!|eprint!|dbg!' "engine bans" || true
[ -d server/src ] && check_absent server/src 'println!|eprintln!|print!|eprint!|tracing::|dbg!' "no body/auth logging in server" || true
[ -d notifier/src ] && check_absent notifier/src 'danger_accept_invalid_certs|tracing::|dbg!' "banned TLS/logging patterns in notifier" || true
if [ -d mcp/redeal_mcp ]; then
  [ -f docs/redeal.dev.pubkey ] && [ -f mcp/redeal_mcp/redeal.dev.pubkey ] \
    && cmp -s docs/redeal.dev.pubkey mcp/redeal_mcp/redeal.dev.pubkey \
    || err "mcp bundled pubkey missing or out of sync with docs/redeal.dev.pubkey"
fi
# unsafe-inline / external resources in HTML, CSS, JS, and Caddyfile
hits=$(grep -rn "unsafe-inline" site --include='*.html' 2>/dev/null || true)
[ -n "$hits" ] && { echo "$hits" | head; err "unsafe-inline banned"; }
hits=$(grep -rn 'unsafe-inline' Caddyfile 2>/dev/null || true)
[ -n "$hits" ] && { echo "$hits" | head; err "unsafe-inline banned in Caddyfile"; }
hits=$(grep -rnE 'https?://|url\(["'\'']?//' site --include='*.css' --include='*.js' 2>/dev/null | grep -v '/vendor/' || true)
[ -n "$hits" ] && { echo "$hits" | head; err "external resources banned in site CSS/JS"; }
hits=$(grep -rnE 'https?://|url\(["'\'']?//' site/d site/c --include='*.html' 2>/dev/null || true)
[ -n "$hits" ] && { echo "$hits" | head; err "external URLs banned in portal HTML"; }
hits=$(grep -rnE '<(script|link|img|iframe|object|embed|source)[^>]+(https?:)?//|src=["'\''](https?:)?//|url\(["'\'']?(https?:)?//' site/index.html 2>/dev/null || true)
[ -n "$hits" ] && { echo "$hits" | head; err "external resources banned in site/index.html"; }

# Dependency allowlists (spec 9.4.2) + allow/forbid attrs + LOC gate.
python3 - <<'PY' || err "allow/dependency/vendor/LOC gate failed"
import ast, glob, hashlib, os, re, sys

def strip_cfg_test(lines):
    out, i = [], 0
    while i < len(lines):
        if '#[cfg(test)]' not in lines[i]:
            out.append(lines[i]); i += 1; continue
        depth, started, j = 0, False, i
        while j < len(lines):
            seg = lines[j].split(']', 1)[1] if j == i and ']' in lines[j] else lines[j]
            seg = re.sub(r'r#*"(?:[^"]|"[^#])*?"#*', '""', seg)
            seg = re.sub(r"'(?:\\.|[^'\\])'", "''", seg)
            seg = re.sub(r'"(?:\\.|[^"\\])*"', '""', seg)
            seg = re.sub(r'//.*$', '', seg)
            depth += seg.count('{') - seg.count('}')
            if '{' in seg: started = True
            j += 1
            if started and depth <= 0: break
            if not started and seg.rstrip().endswith((';', ',')): break
        i = j
    return out

def cargo_deps(path):
    out, sec = {}, None
    for line in open(path, encoding='utf-8'):
        s = re.sub(r'#.*$', '', line).strip()
        if not s: continue
        m = re.match(r'^\[([^\]]+)\]$', s)
        if m:
            sec = m.group(1).strip()
            if 'build-dependencies' in sec or sec.startswith(('target.', 'dependencies.', 'dev-dependencies.')):
                raise ValueError(f"{path}: banned section [{sec}]")
            continue
        if sec in ('dependencies', 'dev-dependencies'):
            km = re.match(r'^([A-Za-z0-9_-]+)\s*=', s)
            if km: out.setdefault(sec, set()).add(km.group(1))
    return out

bad = []
for p in glob.glob('engine/src/**/*.rs', recursive=True) + glob.glob('server/src/**/*.rs', recursive=True) + glob.glob('notifier/src/**/*.rs', recursive=True):
    with open(p, encoding='utf-8') as f:
        stripped = strip_cfg_test(f.readlines())
    joined = "".join(stripped)
    for m in re.finditer(r'#?!?\s*\[\s*allow\s*\([^)]*(?:clippy::|warnings|dead_code|unused)[^)]*\)', joined, re.S):
        bad.append(f"{p}: {m.group(0).strip()}")
lib = open('engine/src/lib.rs', encoding='utf-8').read() if os.path.exists('engine/src/lib.rs') else ''
for needle in ['#![forbid(unsafe_code)]', 'clippy::float_arithmetic', 'clippy::unwrap_used',
               'clippy::expect_used', 'clippy::panic', 'clippy::indexing_slicing']:
    if needle not in lib:
        bad.append(f"engine/src/lib.rs missing {needle}")
for entry_rs in ('server/src/main.rs', 'notifier/src/main.rs'):
    src_rs = open(entry_rs, encoding='utf-8').read() if os.path.exists(entry_rs) else ''
    if '#![forbid(unsafe_code)]' not in src_rs:
        bad.append(f"{entry_rs} missing #![forbid(unsafe_code)]")

try:
    eng = cargo_deps('engine/Cargo.toml')
    if eng.get('dependencies') != {'sha2', 'sha3', 'ml-dsa', 'zeroize'}: bad.append(f"engine deps {eng}")
    if eng.get('dev-dependencies', set()) - {'proptest'}: bad.append(f"engine dev deps {eng}")
    srv = cargo_deps('server/Cargo.toml')
    want = {'engine', 'axum', 'tokio', 'rusqlite', 'aws-config', 'aws-sdk-kms', 'getrandom', 'serde', 'serde_json'}
    if srv.get('dependencies') != want: bad.append(f"server deps {srv}")
    if srv.get('dev-dependencies', set()) - {'proptest'}: bad.append(f"server dev deps {srv}")
    ntf = cargo_deps('notifier/Cargo.toml')
    want_ntf = {'tokio', 'rusqlite', 'reqwest', 'hickory-resolver', 'hmac', 'sha2', 'url'}
    if ntf.get('dependencies') != want_ntf: bad.append(f"notifier deps {ntf}")
    if ntf.get('dev-dependencies', set()) - {'serde_json'}: bad.append(f"notifier dev deps {ntf}")
except ValueError as exc:
    bad.append(str(exc))
srv_text = open('server/Cargo.toml', encoding='utf-8').read()
if 'arbitrary_precision' in srv_text: bad.append("serde_json arbitrary_precision banned")
ntf_text = open('notifier/Cargo.toml', encoding='utf-8').read()
if '"limits"' in ntf_text: bad.append("notifier rusqlite limits feature disallowed")
m = re.search(r'tokio\s*=\s*\{[^}]*features\s*=\s*\[([^\]]*)\]', srv_text, re.S)
feats = set(re.findall(r'"([^"]+)"', m.group(1))) if m else set()
if feats != {'rt-multi-thread', 'macros', 'net', 'sync', 'time', 'signal'}: bad.append(f"tokio features {feats}")

allowed_py = {'argparse', 'collections', 'dataclasses', 'functools', 'hashlib', 'hmac', 'itertools',
              'json', 'math', 'os', 'pathlib', 'random', 're', 'secrets', 'string', 'struct',
              'sys', 'textwrap', 'time', 'traceback', 'typing', 'urllib', 'warnings',
              'cryptography', 'redeal'}
for p in glob.glob('python/redeal/**/*.py', recursive=True):
    tree = ast.parse(open(p, encoding='utf-8').read())
    for node in ast.walk(tree):
        roots = [a.name.split('.')[0] for a in node.names] if isinstance(node, ast.Import) else (
            [node.module.split('.')[0]] if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module else [])
        for r in roots:
            if r not in allowed_py: bad.append(f"{p}: import {r}")
if os.path.exists('python/pyproject.toml'):
    pyt = open('python/pyproject.toml', encoding='utf-8').read()
    pm = re.search(r'(?m)^dependencies\s*=\s*\[([^\]]*)\]', pyt)
    for d in (re.findall(r'''["']([^"']+)["']''', pm.group(1)) if pm else []):
        if not d.startswith('cryptography'): bad.append(f"python dep {d}")

allowed_mcp = {'__future__', 'argparse', 'concurrent', 'contextlib', 'dataclasses', 'hashlib',
               'importlib', 'ipaddress', 'json', 'math', 'os', 'pathlib', 're', 'stat',
               'sys', 'tempfile', 'threading', 'typing', 'urllib', 'redeal', 'redeal_mcp'}
for p in glob.glob('mcp/redeal_mcp/**/*.py', recursive=True):
    tree = ast.parse(open(p, encoding='utf-8').read())
    for node in ast.walk(tree):
        roots = [a.name.split('.')[0] for a in node.names] if isinstance(node, ast.Import) else (
            [node.module.split('.')[0]] if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module else [])
        for r in roots:
            if r not in allowed_mcp: bad.append(f"{p}: import {r}")
if os.path.exists('mcp/pyproject.toml'):
    mcpt = open('mcp/pyproject.toml', encoding='utf-8').read()
    mm = re.search(r'(?m)^dependencies\s*=\s*\[([^\]]*)\]', mcpt)
    for d in (re.findall(r'''["']([^"']+)["']''', mm.group(1)) if mm else []):
        if not re.fullmatch(r'redeal(?:\s*[<>=!~].*)?', d): bad.append(f"mcp dep {d}")

if bad:
    print("\n".join(bad)); sys.exit(1)
PY

python3 - <<'PY' || err "serde_json::to_ on cert path in routes.rs"
import re, sys
src = open('server/src/routes.rs', encoding='utf-8').read()
bad = []
for m in re.finditer(r'serde_json::to_\w+', src):
    window = src[m.end():m.end() + 48]
    if re.search(r'\b(CanonValue|payload|cert|canon)\b', window):
        bad.append(src[max(0, m.start() - 20):m.end() + 30].replace('\n', ' '))
if bad:
    print("\n".join(bad)); sys.exit(1)
PY

if [ -d site ]; then
  hits=$(grep -rnE 'JSON\.parse\(|\.json\s*\(|JSON\.stringify\(|innerHTML|insertAdjacentHTML|outerHTML' \
    site --include='*.js' 2>/dev/null | grep -v '/vendor/' || true)
  [ -n "$hits" ] && { echo "$hits" | head; err "banned JSON/DOM APIs in site JS"; }
  python3 - <<'PY' || err "site JS line-length/semicolon check"
import glob, re, sys
bad = []
for p in glob.glob('site/**/*.js', recursive=True):
    if '/vendor/' in p: continue
    for i, line in enumerate(open(p, encoding='utf-8'), 1):
        s = line.rstrip('\n')
        if len(s) > 100: bad.append(f"{p}:{i}: len {len(s)} > 100")
        no_str = re.sub(r"'(?:\\.|[^'\\])*'", "''", s)
        if ';' in no_str and not re.match(r'^\s*for\s*\(', no_str):
            bad.append(f"{p}:{i}: packed semicolon")
if bad: print("\n".join(bad[:20])); sys.exit(1)
PY
  python3 - <<'PY' || err "vendor integrity check"
import glob, hashlib, os, re, sys
bad, base = [], 'site/vendor'
sums = os.path.join(base, 'SHA256SUMS')
if os.path.isdir(base):
    if not os.path.exists(sums):
        bad.append("site/vendor/SHA256SUMS missing")
    else:
        listed, actual = set(), {os.path.relpath(p, base) for p in glob.glob(base + '/**/*', recursive=True) if os.path.isfile(p) and p != sums}
        for line in open(sums, encoding='utf-8'):
            parts = line.split()
            if len(parts) < 2: continue
            rel = parts[1].lstrip('*')
            listed.add(rel)
            path = os.path.join(base, rel)
            if not os.path.exists(path): bad.append(f"missing {path}"); continue
            if hashlib.sha256(open(path, 'rb').read()).hexdigest() != parts[0]: bad.append(f"hash mismatch {path}")
        if actual != listed: bad.append(f"untracked vendor files: {sorted(actual - listed)}")
    for p in [x for x in glob.glob('site/**/*.js', recursive=True) if '/vendor/' not in x] + glob.glob('site/vendor/**/*.js', recursive=True):
        src = open(p, encoding='utf-8').read()
        for spec in re.findall(r'''(?:from|import)\s*\(?\s*["']([^"']+)["']''', src):
            if not (spec.startswith('.') or spec.startswith('/')): bad.append(f"{p}: bare specifier {spec}")
if bad: print("\n".join(bad[:20])); sys.exit(1)
PY
fi

python3 - <<'PY' || err "LOC ceiling exceeded"
import glob, re, sys
BRACE = re.compile(r'^[}\)\]]+[,;]?$')
def eff(line):
    t = line.strip()
    return bool(t) and not BRACE.match(t)
def strip_cfg_test(lines):
    out, i = [], 0
    while i < len(lines):
        if '#[cfg(test)]' not in lines[i]:
            out.append(lines[i]); i += 1; continue
        depth, started, j = 0, False, i
        while j < len(lines):
            seg = lines[j].split(']', 1)[1] if j == i and ']' in lines[j] else lines[j]
            seg = re.sub(r'r#*"(?:[^"]|"[^#])*?"#*', '""', seg)
            seg = re.sub(r"'(?:\\.|[^'\\])'", "''", seg)
            seg = re.sub(r'"(?:\\.|[^"\\])*"', '""', seg)
            seg = re.sub(r'//.*$', '', seg)
            depth += seg.count('{') - seg.count('}')
            if '{' in seg: started = True
            j += 1
            if started and depth <= 0: break
            if not started and seg.rstrip().endswith((';', ',')): break
        i = j
    return out
def count_rs(paths):
    return sum(1 for p in paths for line in strip_cfg_test(open(p, encoding='utf-8').readlines()) if eff(line))
def count_plain(paths):
    return sum(1 for p in paths for line in open(p, encoding='utf-8') if eff(line))
def count_js(paths):
    return sum(1 for p in paths for line in open(p, encoding='utf-8') if line.strip())
checks = [
    ("engine/src", count_rs(sorted(glob.glob('engine/src/**/*.rs', recursive=True))), 1280),
    ("server/src", count_rs(sorted(glob.glob('server/src/**/*.rs', recursive=True))), 2800),
    ("notifier/src", count_rs(sorted(glob.glob('notifier/src/**/*.rs', recursive=True))), 950),
    ("python/redeal", count_plain(sorted(glob.glob('python/redeal/**/*.py', recursive=True))), 1350),
    ("mcp/redeal_mcp", count_plain(sorted(glob.glob('mcp/redeal_mcp/**/*.py', recursive=True))), 1250),
    ("site custom JS", count_js([p for p in glob.glob('site/**/*.js', recursive=True) if '/vendor/' not in p]), 2800),
]
bad = 0
for name, n, ceil in checks:
    print(f"LOC {name}: {n} / {ceil}")
    if n > ceil: print(f"CI-FAIL: {name} {n} > {ceil}", file=sys.stderr); bad = 1
sys.exit(bad)
PY

if [ "$fail" != "0" ]; then echo "ci-check: FAIL" >&2; exit 1; fi
echo "ci-check: PASS"
