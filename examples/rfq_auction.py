# /// script
# requires-python = ">=3.11"
# dependencies = ["redeal>=2.0.1"]
# ///
"""Flagship auction.v1 reverse sealed-bid RFQ example with offline ML-DSA-65 verify."""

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

ITEM = "1000x aluminum enclosures"
EXTERNAL_REF = "rfq-example-001"
UNIT = "USD_CENTS"
BOUND = 500_000
MIN_COMMITS = 2
COMMIT_TTL_S = 120
REVEAL_TTL_S = 120
MIN_REVEAL_TTL_S = 60
VENDOR_BIDS = (
    ("vendor_a", 425_000),
    ("vendor_b", 389_000),
    ("vendor_c", 515_000),
)
RFQ_TERMS = (
    "RFQ rfq-example-001: 1000x CNC aluminum enclosures, net-30 delivery, "
    "all-in USD_CENTS, reserve cap $5,000.00."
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


def check_cert_binding(
    cert: dict, deal_id: str, expect: dict, expected_labels: list[str]
) -> None:
    if cert.get("outcome") != "COMPUTED":
        raise ValueError(f"expected COMPUTED cert, got {cert.get('outcome')}")
    if cert.get("deal_id") != deal_id or cert.get("mechanism") != expect["mechanism"]:
        raise ValueError("certificate deal_id/mechanism mismatch")
    if cert.get("terms_hash") != expect["terms_hash"]:
        raise ValueError("certificate terms_hash mismatch")
    if cert.get("external_ref") != expect["external_ref"]:
        raise ValueError("certificate external_ref mismatch")
    parties = cert.get("parties") or []
    if [p.get("label") for p in parties] != expected_labels:
        raise ValueError("certificate parties mismatch")
    res = cert.get("result") or {}
    if (
        res.get("direction") != expect["direction"]
        or res.get("unit") != expect["unit"]
        or res.get("bound") != expect["bound"]
        or res.get("min_commits") != expect["min_commits"]
    ):
        raise ValueError("certificate result parameters mismatch")


def vendor_worker(
    base_url: str,
    deal_id: str,
    invite_token: str,
    label: str,
    bid_cents: int,
    expect: dict,
    expected_labels: list[str],
    pubkeys: list[str],
    timeout_s: float,
) -> tuple[str, dict]:
    client = RedealClient(base_url)
    receipt = client.seal(deal_id, invite_token, {"bid": bid_cents}, expect=expect)
    cert = client.wait_certificate(
        deal_id, invite_token, receipt=receipt, timeout_s=timeout_s
    )
    verify_commitments(cert, [receipt.to_reveal()], pubkeys=pubkeys)
    check_cert_binding(cert, deal_id, expect, expected_labels)
    if cert["parties"][receipt.party_index].get("label") != label:
        raise ValueError("certificate party label mismatch")
    return label, cert


def run(args: argparse.Namespace) -> int:
    if not (math.isfinite(args.timeout) and args.timeout > 0):
        raise ValueError("--timeout must be finite and > 0")
    base_url, parsed, is_loopback, is_prod_redeal = parse_base_url(args.base_url)
    pubkeys = resolve_pubkeys(
        base_url,
        parsed,
        is_loopback,
        is_prod_redeal,
        args.pubkey_file,
        args.dev_fetch_pubkey,
    )
    terms_hash = "sha256:" + hashlib.sha256(RFQ_TERMS.encode("utf-8")).hexdigest()
    expected_labels = [label for label, _ in VENDOR_BIDS]
    expect = {
        "mechanism": "auction.v1",
        "direction": "reverse",
        "unit": UNIT,
        "bound": BOUND,
        "min_commits": MIN_COMMITS,
        "item": ITEM,
        "parties_count": len(VENDOR_BIDS),
        "terms_hash": terms_hash,
        "external_ref": EXTERNAL_REF,
        "min_reveal_ttl_s": MIN_REVEAL_TTL_S,
    }

    creator_client = RedealClient(base_url)
    deal = creator_client.create_deal(
        "auction.v1",
        [{"label": label} for label in expected_labels],
        {
            "direction": "reverse",
            "unit": UNIT,
            "bound": BOUND,
            "min_commits": MIN_COMMITS,
            "item": ITEM,
        },
        commit_ttl_s=COMMIT_TTL_S,
        reveal_ttl_s=REVEAL_TTL_S,
        terms_hash=terms_hash,
        external_ref=EXTERNAL_REF,
    )

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(VENDOR_BIDS)) as pool:
        futures = [
            pool.submit(
                vendor_worker,
                base_url,
                deal.deal_id,
                deal.parties[idx].invite_token,
                label,
                bid_cents,
                expect,
                expected_labels,
                pubkeys,
                args.timeout,
            )
            for idx, (label, bid_cents) in enumerate(VENDOR_BIDS)
        ]
        worker_certs = [fut.result() for fut in futures]

    creator_cert = creator_client.wait_certificate(
        deal.deal_id,
        deal.creator_token,
        auto_reveal=False,
        timeout_s=args.timeout,
    )
    verify_certificate(creator_cert, pubkeys=pubkeys)
    check_cert_binding(creator_cert, deal.deal_id, expect, expected_labels)
    if any(cert != creator_cert for _, cert in worker_certs):
        raise ValueError("party certificates diverged from creator certificate")

    res = creator_cert["result"]
    if res.get("outcome") != "awarded":
        raise ValueError(f"unexpected auction outcome: {res.get('outcome')}")
    print(f"deal_id: {deal.deal_id}")
    print(f"mechanism: {creator_cert['mechanism']}")
    print(f"terms_hash: {terms_hash}")
    print(
        f"outcome: awarded | winner: {res['winner']} | "
        f"price: {fmt_cents(res['price'])} ({res['price']} {UNIT}) | "
        f"counts: {res['bid_count']} committed, {res['qualifying_count']} "
        f"qualifying (<= {fmt_cents(BOUND)})"
    )
    print(f"cert_id: {creator_cert['cert_id']}")
    print(
        "verification: OK (ML-DSA-65 offline; creator + 3 vendors matched "
        "identical cert + private commitments)"
    )
    fps = ", ".join(pubkey_fingerprint(pk) for pk in pubkeys)
    print(f"pubkey_fingerprint: {fps}")
    print(cert_link(base_url, parsed, is_prod_redeal, creator_cert["cert_id"]))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run a sealed-bid auction.v1 reverse RFQ with 3 vendor agents."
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
