# /// script
# requires-python = ">=3.11"
# dependencies = ["redeal>=2.0.1"]
# ///
"""Bilateral settle.v1 double-blind midpoint example with offline ML-DSA-65 verify."""

import argparse
import concurrent.futures
import hashlib
import math
import os
import pathlib
import re
import stat
import sys
import urllib.parse

from redeal import RedealClient, verify_certificate, verify_commitments

PROD_FINGERPRINT = (
    "sha256:558a69843481afe8db71f05fefeccd6c846a9a0bd079de5c987f74bffd6a7159"
)
PUBKEY_RE = re.compile(r"^mldsa65:[0-9a-f]{3904}$")
PUBKEY_FIND_RE = re.compile(r"(?<![0-9a-fA-F])mldsa65:[0-9a-f]{3904}(?![0-9a-fA-F])")
MAX_PUBKEY_BYTES = 262_144
MAX_BOUND = (1 << 62) - 1

ITEM = "Q4 SaaS renewal"
EXTERNAL_REF = "settle-example-001"
UNIT = "USD_CENTS"
COMMIT_TTL_S = 120
REVEAL_TTL_S = 120
MIN_REVEAL_TTL_S = 60
SETTLE_TERMS = (
    "Settlement settle-example-001: Q4 enterprise SaaS renewal, annual seat "
    "bundle in USD_CENTS, midpoint clearing if buyer_max >= seller_min."
)


def fmt_cents(cents: int) -> str:
    dollars, rem = divmod(cents, 100)
    return f"${dollars:,}.{rem:02d}"


def pubkey_fingerprint(pubkey: str) -> str:
    raw = bytes.fromhex(pubkey[8:])
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def parse_base_url(raw: str | None):
    text = (raw if raw is not None else os.environ.get("REDEAL_URL") or "").strip()
    if not text:
        text = "https://redeal.dev"
    parsed = urllib.parse.urlsplit(text)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("invalid --base-url: expected http(s)://host[:port]")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("invalid --base-url: userinfo is not allowed")
    try:
        port_num = parsed.port
    except ValueError as exc:
        raise ValueError("invalid --base-url: invalid port") from exc
    if parsed.path not in ("", "/"):
        raise ValueError(
            "invalid --base-url path: pass origin only (e.g. https://redeal.dev), "
            "without /v1"
        )
    if parsed.query or parsed.fragment:
        raise ValueError("invalid --base-url: query and fragment are not allowed")
    is_loopback = parsed.hostname in ("127.0.0.1", "localhost", "::1")
    if parsed.scheme == "http" and not is_loopback:
        raise ValueError(
            "plaintext http:// is only allowed for loopback dev servers; use https://"
        )
    host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    default_port = 443 if parsed.scheme == "https" else 80
    port = f":{port_num}" if port_num not in (None, default_port) else ""
    base_url = f"{parsed.scheme}://{host}{port}"
    is_prod_redeal = (
        parsed.scheme == "https"
        and parsed.hostname in ("redeal.dev", "api.redeal.dev")
        and port_num in (None, 443)
    )
    return base_url, parsed, is_loopback, is_prod_redeal


def read_pubkey_text(path: pathlib.Path) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f"pubkey path is not a regular file: {path}")
        with os.fdopen(fd, "rb", closefd=False) as fh:
            data = fh.read(MAX_PUBKEY_BYTES + 1)
    finally:
        os.close(fd)
    if len(data) > MAX_PUBKEY_BYTES:
        raise ValueError(f"pubkey file exceeds {MAX_PUBKEY_BYTES} bytes: {path}")
    return data.decode("utf-8")


def resolve_pubkeys(
    base_url: str,
    parsed: urllib.parse.SplitResult,
    is_loopback: bool,
    is_prod_redeal: bool,
    pubkey_file: str | None,
    dev_fetch_pubkey: bool,
) -> list[str]:
    if pubkey_file is not None and dev_fetch_pubkey:
        raise ValueError("cannot combine --pubkey-file and --dev-fetch-pubkey")
    if pubkey_file is not None:
        text = read_pubkey_text(pathlib.Path(pubkey_file))
        keys = list(dict.fromkeys(PUBKEY_FIND_RE.findall(text)))
        if not keys:
            raise ValueError(f"no valid ML-DSA-65 pubkey found in {pubkey_file}")
        return keys
    if dev_fetch_pubkey:
        if not (parsed.scheme == "http" and is_loopback):
            raise ValueError(
                "--dev-fetch-pubkey is only allowed for http:// loopback dev servers"
            )
        st = RedealClient(base_url).status()
        if not isinstance(st, dict):
            raise ValueError("unexpected /v1/status payload")
        raw = [st.get("current_pubkey")]
        for item in st.get("legacy_pubkeys") or []:
            if not isinstance(item, dict):
                raise TypeError("malformed legacy_pubkeys entry in /v1/status")
            raw.append(item.get("pubkey"))
        for k in raw:
            if not isinstance(k, str) or not PUBKEY_RE.fullmatch(k):
                raise ValueError("malformed pubkey returned by /v1/status")
        return list(dict.fromkeys(raw))
    if is_prod_redeal:
        pinned = (
            pathlib.Path(__file__).resolve().parent.parent
            / "docs"
            / ("redeal.dev.pubkey")
        )
        if not pinned.exists() and not pinned.is_symlink():
            raise ValueError(
                "pinned docs/redeal.dev.pubkey not found; download and verify it:\n"
                "  curl -fsSL https://raw.githubusercontent.com/redeal-dev/redeal/"
                "main/docs/redeal.dev.pubkey -o redeal.dev.pubkey\n"
                '  python3 -c \'import hashlib; pk=open("redeal.dev.pubkey").read().'
                'strip(); assert "sha256:"+hashlib.sha256(bytes.fromhex(pk[8:])).'
                f'hexdigest()=="{PROD_FINGERPRINT}"\'\n'
                "Then pass --pubkey-file redeal.dev.pubkey"
            )
        lines = [
            ln.strip() for ln in read_pubkey_text(pinned).splitlines() if ln.strip()
        ]
        if not lines or any(not PUBKEY_RE.fullmatch(ln) for ln in lines):
            raise ValueError(f"invalid pubkey format in {pinned}")
        return list(dict.fromkeys(lines))
    raise ValueError(
        "pass --pubkey-file <path> (or --dev-fetch-pubkey for a loopback "
        "http:// dev server)"
    )


def cert_link(
    base_url: str,
    parsed: urllib.parse.SplitResult,
    is_prod_redeal: bool,
    cert_id: str,
) -> str:
    if is_prod_redeal:
        return f"Browser verifier: https://redeal.dev/c/{cert_id}"
    if (
        parsed.scheme == "https"
        and parsed.hostname == "stage.redeal.dev"
        and parsed.port in (None, 443)
    ):
        return f"Browser verifier: https://stage.redeal.dev/c/{cert_id}"
    return f"Certificate JSON: {base_url}/v1/certificates/{cert_id}"


def check_cert_binding(cert: dict, deal_id: str, base_expect: dict) -> None:
    if cert.get("outcome") != "COMPUTED":
        raise ValueError(f"expected COMPUTED cert, got {cert.get('outcome')}")
    if (
        cert.get("deal_id") != deal_id
        or cert.get("mechanism") != base_expect["mechanism"]
    ):
        raise ValueError("certificate deal_id/mechanism mismatch")
    if cert.get("terms_hash") != base_expect["terms_hash"]:
        raise ValueError("certificate terms_hash mismatch")
    if cert.get("external_ref") != base_expect["external_ref"]:
        raise ValueError("certificate external_ref mismatch")
    parties = cert.get("parties") or []
    got = [(p.get("label"), p.get("role")) for p in parties]
    if got != [("buyer_agent", "buyer"), ("seller_agent", "seller")]:
        raise ValueError("certificate parties mismatch")
    if (cert.get("result") or {}).get("unit") != base_expect["unit"]:
        raise ValueError("certificate unit mismatch")


def party_worker(
    base_url: str,
    deal_id: str,
    invite_token: str,
    label: str,
    role: str,
    bound_cents: int,
    expect: dict,
    pubkeys: list[str],
    timeout_s: float,
) -> tuple[str, dict]:
    client = RedealClient(base_url)
    receipt = client.seal(deal_id, invite_token, {"bound": bound_cents}, expect=expect)
    cert = client.wait_certificate(
        deal_id, invite_token, receipt=receipt, timeout_s=timeout_s
    )
    verify_commitments(cert, [receipt.to_reveal()], pubkeys=pubkeys)
    check_cert_binding(cert, deal_id, expect)
    if cert["parties"][receipt.party_index].get("role") != role:
        raise ValueError("certificate party role mismatch")
    return label, cert


def run(args: argparse.Namespace) -> int:
    if not (math.isfinite(args.timeout) and args.timeout > 0):
        raise ValueError("--timeout must be finite and > 0")
    if not (0 <= args.buyer_max <= MAX_BOUND and 0 <= args.seller_min <= MAX_BOUND):
        raise ValueError("--buyer-max / --seller-min must be integers in 0..2^62-1")
    base_url, parsed, is_loopback, is_prod_redeal = parse_base_url(args.base_url)
    pubkeys = resolve_pubkeys(
        base_url,
        parsed,
        is_loopback,
        is_prod_redeal,
        args.pubkey_file,
        args.dev_fetch_pubkey,
    )
    terms_hash = "sha256:" + hashlib.sha256(SETTLE_TERMS.encode("utf-8")).hexdigest()
    base_expect = {
        "mechanism": "settle.v1",
        "unit": UNIT,
        "item": ITEM,
        "parties_count": 2,
        "terms_hash": terms_hash,
        "external_ref": EXTERNAL_REF,
        "min_reveal_ttl_s": MIN_REVEAL_TTL_S,
    }
    seats = (
        ("buyer_agent", "buyer", args.buyer_max),
        ("seller_agent", "seller", args.seller_min),
    )

    creator_client = RedealClient(base_url)
    deal = creator_client.create_deal(
        "settle.v1",
        [{"label": label, "role": role} for label, role, _ in seats],
        {"unit": UNIT, "item": ITEM},
        commit_ttl_s=COMMIT_TTL_S,
        reveal_ttl_s=REVEAL_TTL_S,
        terms_hash=terms_hash,
        external_ref=EXTERNAL_REF,
    )

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        futures = [
            pool.submit(
                party_worker,
                base_url,
                deal.deal_id,
                deal.parties[idx].invite_token,
                label,
                role,
                bound_cents,
                {**base_expect, "role": role},
                pubkeys,
                args.timeout,
            )
            for idx, (label, role, bound_cents) in enumerate(seats)
        ]
        worker_certs = [fut.result() for fut in futures]

    creator_cert = creator_client.wait_certificate(
        deal.deal_id,
        deal.creator_token,
        auto_reveal=False,
        timeout_s=args.timeout,
    )
    verify_certificate(creator_cert, pubkeys=pubkeys)
    check_cert_binding(creator_cert, deal.deal_id, base_expect)
    if any(cert != creator_cert for _, cert in worker_certs):
        raise ValueError("party certificates diverged from creator certificate")

    res = creator_cert["result"]
    print(f"deal_id: {deal.deal_id}")
    print(f"mechanism: {creator_cert['mechanism']}")
    print(f"terms_hash: {terms_hash}")
    if res["outcome"] == "settled":
        print(
            f"outcome: settled | price: {fmt_cents(res['price'])} "
            f"({res['price']} {UNIT})"
        )
    else:
        print(
            "outcome: no_deal (bounds did not overlap; neither party's bound was "
            "disclosed)"
        )
    print(f"cert_id: {creator_cert['cert_id']}")
    print(
        "verification: OK (ML-DSA-65 offline; creator + buyer + seller matched "
        "identical cert + private commitments)"
    )
    fps = ", ".join(pubkey_fingerprint(pk) for pk in pubkeys)
    print(f"pubkey_fingerprint: {fps}")
    print(cert_link(base_url, parsed, is_prod_redeal, creator_cert["cert_id"]))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run a bilateral settle.v1 double-blind midpoint negotiation."
    )
    parser.add_argument(
        "--base-url",
        default=None,
        help="Redeal origin (default: REDEAL_URL or https://redeal.dev)",
    )
    parser.add_argument(
        "--pubkey-file",
        default=None,
        help="Path to pinned ML-DSA-65 pubkey file or `redeal status --json` output",
    )
    parser.add_argument(
        "--dev-fetch-pubkey",
        action="store_true",
        help="Fetch pubkey from /v1/status (http:// loopback dev servers only)",
    )
    parser.add_argument(
        "--buyer-max",
        type=int,
        default=1_250_000,
        help=(
            "Buyer max price in integer USD_CENTS (synthetic local demo only; "
            "real agents must read private bounds from env/stdin/0600 files, "
            "never CLI argv)"
        ),
    )
    parser.add_argument(
        "--seller-min",
        type=int,
        default=1_100_000,
        help=(
            "Seller min price in integer USD_CENTS (synthetic local demo only; "
            "real agents must read private bounds from env/stdin/0600 files, "
            "never CLI argv)"
        ),
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=90.0,
        help="Wait timeout in seconds (default: 90)",
    )
    args = parser.parse_args(argv)
    try:
        return run(args)
    except Exception as exc:  # noqa: BLE001
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
