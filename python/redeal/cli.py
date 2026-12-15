"""Redeal CLI (spec 8.2)."""

import argparse
import hashlib
import json
import os
import re
import secrets
import sys
import time
from dataclasses import asdict, is_dataclass
from pathlib import Path

from .client import (
    Deal,
    DealCancelledError,
    DealExpiredError,
    ExpectMismatch,
    RedealClient,
    RedealError,
    SealReceipt,
    _deadline,
    check_terminal,
)
from .jcs import parse_strict
from .verify import verify_certificate


def _state_default():
    root = os.environ.get("XDG_STATE_HOME")
    return Path(root) / "redeal" if root else Path.home() / ".local" / "state" / "redeal"


def _pending(state_dir, deal_id, token):
    if not re.fullmatch(r"d_[0-9a-f]{64}", str(deal_id)):
        raise ValueError(f"invalid deal_id: {deal_id}")
    return Path(state_dir) / f"{deal_id}.{hashlib.sha256(str(token).encode()).hexdigest()[:12]}.json"


def _save(path, text, *, is_state=False):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True, mode=0o700 if is_state else 0o777)
    if is_state and not os.stat(p.parent).st_mode & 0o1000:
        os.chmod(p.parent, 0o700)
    tmp = p.parent / f".{p.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(str(text))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, p)
    except Exception:
        if tmp.exists():
            tmp.unlink()
        raise


def _receipt(path):
    p = Path(path)
    if p.is_symlink():
        raise ValueError(f"refusing symlink receipt: {p}")
    return SealReceipt.from_json(p.read_text())


def _pending_receipt(state_dir, deal_id, token):
    path = _pending(state_dir, deal_id, token)
    return _receipt(path) if path.exists() or path.is_symlink() else None


def _dict_of(obj):
    if isinstance(obj, dict):
        return obj
    return asdict(obj) if is_dataclass(obj) else dict(vars(obj))


def _print(obj, as_json=False):
    if as_json:
        print(json.dumps(obj, sort_keys=True, default=str))
    elif isinstance(obj, dict):
        for k in sorted(obj):
            v = obj[k]
            print(f"{k}: {v if not isinstance(v, (dict, list)) else json.dumps(v, sort_keys=True, default=str)}")
    else:
        print(obj)


def _json_obj(text, what="JSON"):
    value = parse_strict(text)
    if not isinstance(value, dict):
        raise ValueError(f"{what} must be a JSON object")  # noqa: TRY004
    return value


def _nonempty(p):
    if p == "":
        raise ValueError("empty file path")
    return p


def _clean_secret(raw, label):
    val = raw.strip()
    if not val or not val.isascii() or not val.isprintable() or any(c.isspace() for c in val):
        raise ValueError(f"invalid {label}")
    return val


def _read_secret_file(path, what):
    p = Path(_nonempty(path))
    if p.is_symlink():
        raise ValueError(f"refusing symlink {what} file: {p}")
    fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    try:
        st = os.fstat(fd)
        if (st.st_mode & 0o170000) != 0o100000:
            raise ValueError(f"{what} file must be a regular file: {p}")
        with os.fdopen(fd, "rb", closefd=False) as f:
            data = f.read(4097)
    finally:
        os.close(fd)
    if len(data) > 4096:
        raise ValueError(f"{what} file too large")
    return _clean_secret(data.decode("utf-8"), f"{what} file")


def _resolve_secret(direct, file_path, env_var, what):
    if direct is not None and file_path is not None:
        raise ValueError(f"conflicting --{what} and --{what}-file flags")
    if direct is not None:
        return _clean_secret(direct, what)
    if file_path is not None:
        return _read_secret_file(file_path, what)
    if env_var:
        env = os.environ.get(env_var)
        if env is not None and env.strip():
            return _clean_secret(env, env_var)
    raise ValueError(f"{what} required: set {env_var} or pass --{what}-file / --{what}")


def _input(args):
    a = args
    given = [x for x in (a.input is not None, a.input_file is not None, bool(a.input_stdin)) if x]
    if len(given) > 1 or (a.auto_nonce and given):
        raise ValueError("conflicting input flags")
    src = sys.stdin.read() if a.input_stdin else Path(_nonempty(a.input_file)).read_text() if a.input_file is not None else a.input
    return (_json_obj(src, "input"), True) if src is not None else (None, False)


def _expect(args):
    a = args
    flag_keys = "expect_mechanism expect_item expect_terms_hash expect_external_ref expect_parties_count expect_min_commits expect_min_reveal_ttl_s expect_role expect_unit expect_direction expect_pick expect_bound expect_candidate".split()  # noqa: SIM905
    modes = sum([bool(a.no_expect), a.expect_json is not None, any(getattr(a, k, None) is not None for k in flag_keys)])
    if modes > 1:
        raise ValueError("conflicting --no-expect / --expect-json / --expect-* flags")
    if modes == 0:
        raise ValueError("specify --expect-* / --expect-json or explicit --no-expect")
    if a.no_expect:
        return {}
    if a.expect_json is not None:
        return _json_obj(a.expect_json, "expect")
    out = {k[7:]: getattr(a, k) for k in flag_keys[:-2] if getattr(a, k, None) is not None}
    if a.expect_bound is not None:
        out["bound"] = None if a.expect_bound == "none" else int(a.expect_bound)
    if a.expect_candidate:
        out["candidates"] = list(a.expect_candidate)
    return out


def _committed(deal, token):
    party = deal.your_party() if isinstance(deal, Deal) else None
    if party is not None:
        return bool(party.committed)
    d = _dict_of(deal)
    your = d.get("your_party_index")
    for p in d.get("parties") or []:
        pd = p if isinstance(p, dict) else _dict_of(p)
        if pd.get("index") == your or (your is None and pd.get("invite_token") == token):
            return bool(pd.get("committed", False))
    return False


def _code(cert):
    return 2 if isinstance(cert, dict) and cert.get("outcome") == "VOID" else 0


def _exit(exc):
    print(f"error: {exc}", file=sys.stderr)
    if isinstance(exc, ExpectMismatch):
        return 5
    if isinstance(exc, RedealError) and exc.code == "DEAL_VOID":
        return 2
    if isinstance(exc, DealExpiredError) or (isinstance(exc, RedealError) and exc.code == "DEAL_EXPIRED"):
        return 3
    if isinstance(exc, DealCancelledError) or (isinstance(exc, RedealError) and exc.code in ("DEAL_CANCELLED", "CANCELLED")):
        return 4
    return 1


def _parser():
    def common(suppress):
        p, s = argparse.ArgumentParser(add_help=False), argparse.SUPPRESS
        d = lambda x: s if suppress else x
        p.add_argument("--base-url", default=d("https://redeal.dev"))
        p.add_argument("--state-dir", default=d(None))
        p.add_argument("--json", action="store_true", default=d(False))
        return p

    parser = argparse.ArgumentParser(prog="redeal", parents=[common(False)])
    parser.add_argument("--version", action="store_true")
    subs, sub_p = parser.add_subparsers(dest="command"), common(True)
    opt = lambda p, s, **k: [p.add_argument(f, **k) for f in s.split()]
    ps = {
        n: subs.add_parser(n, parents=[sub_p])
        for n in ["create", "inspect", "cancel", "seal", "wait", "reveal", "cert", "webhook", "status", "verify"]
    }
    for n in ("inspect", "cancel", "seal", "wait", "reveal", "webhook"):
        opt(ps[n], "deal_id")
        opt(ps[n], "--token --token-file")
    p = ps["create"]
    opt(p, "--mechanism", required=True)
    opt(p, "--party", action="append", dest="parties")
    opt(p, "--buyer --seller --params --params-file --terms-hash --external-ref")
    opt(p, "--params-stdin", action="store_true")
    opt(p, "--min-commits", type=int)
    opt(p, "--commit-ttl --reveal-ttl", type=int, default=300)
    p = ps["seal"]
    opt(
        p,
        "--input --input-file --receipt-out --expect-mechanism --expect-item --expect-terms-hash --expect-external-ref --expect-role --expect-unit --expect-direction --expect-bound --expect-json",
    )
    opt(p, "--input-stdin --auto-nonce --no-expect --force", action="store_true")
    opt(p, "--expect-parties-count --expect-min-commits --expect-pick", type=int)
    opt(p, "--expect-min-reveal-ttl", type=int, dest="expect_min_reveal_ttl_s")
    opt(p, "--expect-candidate", action="append", dest="expect_candidate")
    p = ps["wait"]
    opt(p, "--until", choices=["REVEALING", "TERMINAL"])
    opt(p, "--no-auto-reveal", action="store_true")
    opt(p, "--receipt-file")
    opt(p, "--timeout", type=float, default=3600)
    opt(ps["reveal"], "--receipt-file --salt --salt-file")
    opt(ps["reveal"], "--input-stdin", action="store_true")
    opt(ps["cert"], "deal_or_cert_id")
    opt(ps["cert"], "--token --token-file")
    opt(ps["cert"], "--wait", action="store_true")
    opt(ps["verify"], "cert_file")
    opt(ps["verify"], "--pubkey", action="append", dest="pubkey")
    opt(ps["verify"], "--pubkey-file --replay")
    opt(ps["webhook"], "--url --secret --secret-file")
    opt(ps["webhook"], "--event", action="append", dest="events")
    opt(ps["webhook"], "--delete", action="store_true")
    return parser


def _params(args):
    a = args
    if sum([a.params is not None, a.params_file is not None, bool(a.params_stdin)]) > 1:
        raise ValueError("conflicting params flags")
    src = (
        sys.stdin.read()
        if a.params_stdin
        else Path(_nonempty(a.params_file)).read_text()
        if a.params_file is not None
        else a.params
    )
    value = _json_obj(src, "params") if src is not None else {}
    if a.min_commits is not None:
        value = dict(value, min_commits=a.min_commits)
    return value


def _create(client, args):
    a = args
    if a.parties and (a.buyer or a.seller):
        raise ValueError("cannot combine --party with --buyer/--seller")
    if bool(a.buyer) != bool(a.seller):
        raise ValueError("--buyer and --seller must be given together")
    parties = (
        [{"label": a.buyer, "role": "buyer"}, {"label": a.seller, "role": "seller"}]
        if a.buyer
        else [{"label": x} for x in a.parties or []]
    )
    if not parties:
        raise ValueError("--party, or --buyer/--seller, is required")
    data = _dict_of(client.create_deal(a.mechanism, parties, _params(a), a.commit_ttl, a.reveal_ttl, a.terms_hash, a.external_ref))
    if a.json:
        return _print(data, True) or 0
    base = str(a.base_url).rstrip("/")
    print(f"deal_id: {data.get('deal_id')}\ncreator_token: {data.get('creator_token')}")
    for p in data.get("parties") or []:
        pd = p if isinstance(p, dict) else _dict_of(p)
        if pd.get("invite_token"):
            who = f"party {pd.get('index')} ({pd.get('label')})"
            print(
                f"{who} invite_token: {pd['invite_token']}\n{who} invite_link: {base}/d/{data.get('deal_id')}#{pd['invite_token']}"
            )
    return 0


def _pick_receipt(a, state_dir):
    return _receipt(_nonempty(a.receipt_file)) if a.receipt_file is not None else _pending_receipt(state_dir, a.deal_id, a.token)


def _seal(client, args, state_dir):
    a, c = args, client
    path, pending = _pending(state_dir, a.deal_id, a.token), _pending_receipt(state_dir, a.deal_id, a.token)
    if pending is not None:
        os.chmod(path, 0o600)
    explicit, has_explicit = _input(a)
    expect = _expect(a)
    reuse = pending is not None and (a.auto_nonce or not has_explicit or explicit == pending.input)
    if pending is not None and not reuse:
        if _committed(c.get_deal(a.deal_id, a.token), a.token):
            raise ValueError("already committed; refusing to overwrite pending receipt")
        if not a.force:
            raise ValueError("pending receipt exists; pass --force to overwrite before commit")
    if reuse:
        receipt = pending
        c.verify_reuse_expect(a.deal_id, a.token, expect)
    else:
        if explicit is None and not a.auto_nonce:
            raise ValueError("input is required (use --input, --input-stdin, --input-file, or --auto-nonce)")
        receipt = c.prepare_seal(a.deal_id, a.token, None if a.auto_nonce else explicit, expect=expect)
        _save(path, receipt.to_json(), is_state=True)
    if a.receipt_out is not None:
        _save(_nonempty(a.receipt_out), receipt.to_json())
    result = c.commit_receipt(receipt)
    out = {"deal_id": receipt.deal_id, "party_index": receipt.party_index, "commitment": receipt.commitment}
    if isinstance(result, dict):
        out.update({k: result[k] for k in ("state", "cert_id", "next_deadline") if k in result})
    return _print(out, a.json) or 0


def _wait(client, args, state_dir):
    a, c = args, client
    if a.until == "REVEALING":
        deadline, last_state = _deadline(3600.0 if a.timeout is None else a.timeout), None
        while True:
            wait_args, t0 = {}, time.monotonic()
            if last_state in ("OPEN", "COMMITTING"):
                rem = (deadline - t0) if deadline is not None else 25.0
                if rem >= 1.5:
                    wait_args = {"after_state": last_state, "wait_s": min(25, max(1, int(rem)))}
            deal = c._retry(lambda wa=wait_args: c.get_deal(a.deal_id, a.token, **wa), deadline=deadline)
            elapsed, data = time.monotonic() - t0, deal if isinstance(deal, dict) else _dict_of(deal)
            state = data.get("state")
            check_terminal(state)
            if state in ("REVEALING", "CERTIFIED", "VOID"):
                return _print(data, a.json) or (2 if state == "VOID" else 0)
            if deadline is not None and time.monotonic() >= deadline:
                raise TimeoutError("wait timed out")
            prev_state, last_state = last_state, state
            if not wait_args or (state == prev_state and elapsed < 0.5):
                c._sleep(None, deadline)
    cert = c.wait_certificate(
        a.deal_id, a.token, receipt=_pick_receipt(a, state_dir), auto_reveal=not a.no_auto_reveal, timeout_s=a.timeout
    )
    return _print(cert, a.json) or _code(cert)


def _webhook(client, args):
    a = args
    if bool(a.delete) == bool(a.url is not None):
        raise ValueError("specify either --url or --delete")
    if a.delete:
        if a.secret is not None or a.secret_file is not None or a.events:
            raise ValueError("--secret/--event cannot be combined with --delete")
        return _print(client.delete_webhook(a.deal_id, a.token), a.json) or 0
    secret = None
    env_secret = os.environ.get("REDEAL_WEBHOOK_SECRET")
    if a.secret is not None or a.secret_file is not None or env_secret is not None:
        if env_secret is not None and not env_secret.strip() and a.secret is None and a.secret_file is None:
            raise ValueError("invalid REDEAL_WEBHOOK_SECRET")
        secret = _resolve_secret(a.secret, a.secret_file, "REDEAL_WEBHOOK_SECRET", "secret")
    res = client.register_webhook(a.deal_id, a.token, a.url, secret=secret, events=a.events)
    return _print(res, a.json) or 0


def _reveal(client, args, state_dir):
    a, c = args, client
    if a.input_stdin:
        if a.receipt_file is not None:
            raise ValueError("conflicting --receipt-file and --input-stdin flags")
        salt = _resolve_secret(a.salt, a.salt_file, "REDEAL_SALT", "salt")
        result = c.reveal(a.deal_id, a.token, _json_obj(sys.stdin.read(), "input"), salt)
    else:
        if a.salt is not None or a.salt_file is not None:
            raise ValueError("--salt/--salt-file require --input-stdin")
        receipt = _pick_receipt(a, state_dir)
        if receipt is None:
            raise ValueError("receipt required: use --receipt-file or pending state receipt")
        if receipt.deal_id != a.deal_id or receipt.invite_token != a.token:
            raise ValueError("receipt deal_id/token mismatch")
        result = c.reveal(a.deal_id, a.token, receipt.input, receipt.salt)
    return _print(result, a.json) or 0


def _cert(client, args, state_dir):
    a, c, ident = args, client, args.deal_or_cert_id
    if ident.startswith("c_"):
        if a.token is not None or a.token_file is not None:
            _resolve_secret(a.token, a.token_file, None, "token")
        cert = c.get_certificate(ident)
    elif ident.startswith("d_"):
        a.token = _resolve_secret(a.token, a.token_file, "REDEAL_TOKEN", "token")
        if a.wait:
            cert = c.wait_certificate(ident, a.token, receipt=_pending_receipt(state_dir, ident, a.token), auto_reveal=True)
        else:
            data = _dict_of(c.get_deal(ident, a.token))
            if not data.get("cert_id"):
                check_terminal(data.get("state"))
                raise ValueError(f"deal has no cert yet (state={data.get('state')})")
            cert = c.get_certificate(data["cert_id"])
    else:
        raise ValueError("id must start with d_ (deal) or c_ (cert)")
    return _print(cert, a.json) or _code(cert)


def _pubkeys_file(path):
    return re.findall(r"(?<![0-9a-fA-F])mldsa65:[0-9a-f]{3904}(?![0-9a-fA-F])", Path(path).read_text())


def _verify(a):
    try:
        pubkeys = list(a.pubkey or []) + (_pubkeys_file(_nonempty(a.pubkey_file)) if a.pubkey_file is not None else [])
        if not pubkeys:
            raise ValueError("at least one --pubkey is required")
        reveals = parse_strict(Path(_nonempty(a.replay)).read_text()) if a.replay is not None else None
        if a.replay is not None and not isinstance(reveals, list):
            raise ValueError("replay must be a JSON array")
        verify_certificate(Path(_nonempty(a.cert_file)).read_text(), pubkeys=pubkeys, reveals=reveals)
    except Exception as e:  # noqa: BLE001
        return print(f"VERIFY_FAIL: {e}", file=sys.stderr) or 6
    return _print({"ok": True} if a.json else "OK", a.json) or 0


def main(argv=None, client_factory=None):
    parser = _parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as e:
        return 1 if e.code else 0
    if getattr(args, "version", False):
        return print("redeal 2.1.0") or 0
    if not getattr(args, "command", None):
        return parser.print_help() or 1
    if args.command == "verify":
        return _verify(args)
    try:
        if args.command in ("inspect", "cancel", "seal", "wait", "reveal", "webhook"):
            args.token = _resolve_secret(args.token, args.token_file, "REDEAL_TOKEN", "token")
        state_dir = Path(_nonempty(args.state_dir)) if getattr(args, "state_dir", None) is not None else _state_default()
        client = (client_factory or (lambda url: RedealClient(base_url=url)))(args.base_url or "https://redeal.dev")
        fn = {
            "create": lambda: _create(client, args),
            "inspect": lambda: _print(_dict_of(client.get_deal(args.deal_id, args.token)), args.json) or 0,
            "cancel": lambda: _print(client.cancel_deal(args.deal_id, args.token), args.json) or 0,
            "seal": lambda: _seal(client, args, state_dir),
            "wait": lambda: _wait(client, args, state_dir),
            "reveal": lambda: _reveal(client, args, state_dir),
            "cert": lambda: _cert(client, args, state_dir),
            "webhook": lambda: _webhook(client, args),
            "status": lambda: _print(client.status(), args.json) or 0,
        }.get(args.command)
        return fn() if fn else 1
    except Exception as e:  # noqa: BLE001
        return _exit(e)
