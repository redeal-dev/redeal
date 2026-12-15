# /// script
# requires-python = ">=3.11"
# dependencies = ["redeal>=2.0.1"]
# ///
"""Sealed-bid multi-agent task market example with offline ML-DSA-65 verify."""

import argparse
import concurrent.futures
import dataclasses
import decimal
import hashlib
import json
import math
import os
import pathlib
import re
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request

from redeal import (
    DealCancelledError,
    DealExpiredError,
    RedealClient,
    RedealError,
    verify_certificate,
    verify_commitments,
)

PROD_FINGERPRINT = (
    "sha256:558a69843481afe8db71f05fefeccd6c846a9a0bd079de5c987f74bffd6a7159"
)
PUBKEY_RE = re.compile(r"^mldsa65:[0-9a-f]{3904}$")
PUBKEY_FIND_RE = re.compile(r"(?<![0-9a-fA-F])mldsa65:[0-9a-f]{3904}(?![0-9a-fA-F])")
MAX_PUBKEY_BYTES = 262_144
MAX_LLM_RESPONSE_BYTES = 262_144
MAX_BID = (1 << 62) - 1
MAX_TOKENS_CAP = 10**9

UNIT = "MICRO_USD"
COMMIT_TTL_S = 120
REVEAL_TTL_S = 120
MIN_REVEAL_TTL_S = 60
MIN_COMMITS = 2
LLM_TIMEOUT_S = 60
LLM_MAX_TOKENS = 256
EST_OUTPUT_TOKENS = 120

BOUND_BPS = 12_500
IN_DOMAIN_BPS = 12_000
STOCK_BPS = 11_500
OUT_OF_DOMAIN_BPS = 14_000

BUILDERS = ("builder_stock", "builder_extract", "builder_audit")

MODEL_RATES = {
    "gpt-4o-mini": (150_000, 600_000),
    "gpt-4.1-mini": (400_000, 1_600_000),
    "claude-haiku-4-5": (1_000_000, 5_000_000),
    "gemini-2.5-flash-lite": (100_000, 400_000),
}
DEFAULT_MODELS = {
    "mock": "gpt-4o-mini",
    "openai-compat": "gpt-4o-mini",
    "anthropic": "claude-haiku-4-5",
}


@dataclasses.dataclass(frozen=True)
class TaskSpec:
    task_id: str
    title: str
    item: str
    external_ref: str
    domain: str
    instruction: str
    schema_hint: str
    raw_payload: str
    expected: dict


def _build_log_triage_payload() -> str:
    services = ("edge-proxy", "auth-svc", "checkout-api", "catalog-svc", "media-cdn")
    noise = [
        f"2026-12-15T09:{10 + i // 60:02d}:{i % 60:02d}Z INFO "
        f"{services[i % len(services)]}: GET /healthz 200 OK latency_ms={2 + (i % 7)} "
        f"req_id=req_{10000 + i} worker=w{i % 8} keepalive=true pool_idle={12 - (i % 5)}"
        for i in range(66)
    ]
    metrics = [
        f"2026-12-15T09:12:{i % 60:02d}Z INFO metrics-agent: flush series=http_2xx "
        f"count={420 + i * 3} p95_ms={11 + (i % 9)} shard=eu-north-{i % 3} status=ok"
        for i in range(32)
    ]
    events = [
        "2026-12-15T09:13:58Z WARN media-cdn: image resize slow (410ms) asset=thumb_91",
        (
            "2026-12-15T09:14:02Z ERROR ledger-db: primary pool exhausted "
            "(active=64/64 waiting=19); refusing new write leases"
        ),
        (
            "2026-12-15T09:14:03Z WARN checkout-api: order=ord_88412 retrying ledger "
            "lease after db timeout (attempt 2/3)"
        ),
        (
            "2026-12-15T09:14:04Z ERROR checkout-api: order=ord_88412 failed "
            "permanently (upstream ledger lease timeout)"
        ),
        (
            "2026-12-15T09:14:05Z ERROR edge-proxy: 504 gateway timeout on POST "
            "/v1/checkout order=ord_88412 (upstream checkout-api stalled)"
        ),
        (
            "2026-12-15T09:14:06Z ERROR checkout-api: order=ord_88419 failed "
            "permanently (upstream ledger lease timeout)"
        ),
    ]
    lines = noise[:33] + metrics[:16] + events + noise[33:] + metrics[16:]
    return "\n".join(lines)


def _build_security_audit_payload() -> str:
    sections = []
    for i in range(1, 35):
        sections.append(
            f"[ui.widget_{i:02d}]\n"
            f'label = "Panel {i}"\n'
            f'color_hex = "#{(10 + i * 7) % 256:02x}45ad"\n'
            f"padding_px = {8 + (i % 8)}\n"
            f'telemetry_tag = "panel_{i:02d}_render_v2"\n'
            f"cache_ttl_seconds = {300 + i * 30}"
        )
    for i in range(1, 29):
        sections.append(
            f"[build.target_{i:02d}]\n"
            f'artifact = "bundle-{i:02d}.tar.zst"\n'
            f'opt_level = "3"\n'
            f"strip_symbols = true\n"
            f'runner_pool = "ci-linux-x86-{i % 4}"'
        )
    security_blocks = [
        (
            "[security.tls]\n"
            'tls_min_version = "1.2"  # rule R-TLS-01 requires >=1.3 unless excepted\n'
            "hsts_max_age = 31536000"
        ),
        (
            "[security.api]\n"
            'cors_allow_origin = "*"  # rule R-CORS-01 bans wildcard on auth routes\n'
            "rate_limit_rpm = 120"
        ),
        (
            "[security.iam]\n"
            "session_cookie_httponly = false  # rule R-COOKIE-02 requires true\n"
            "admin_mfa_required = false  # rule R-MFA-03 requires true in production"
        ),
        (
            "[security.exceptions]\n"
            "EX-104: Approved exception for rule R-TLS-01 (legacy B2B partner gateway "
            "requires TLS 1.2; signed off by CISO until 2027-03-01).\n"
            "EX-109: Expired exception for rule R-CORS-01 (temporary partner test "
            "expired 2026-11-01; wildcard CORS on authenticated endpoints is "
            "prohibited).\n"
            "NOTE-MFA: Staging admin_mfa_required=false override was promoted by "
            "mistake; no MFA exception exists for production."
        ),
    ]
    mid = len(sections) // 2
    ordered = sections[:mid] + security_blocks + sections[mid:]
    return "\n\n".join(ordered)


def _build_invoice_payload() -> str:
    clauses = [
        f"[CLAUSE {i}: STANDARD MASTER SERVICE TERMS]\n"
        f"Section {i}.1 Definitions and Notices: Counterparty communications under "
        f"Master Agreement MSA-2026-{i:02d} apply strictly to ordinary non-pricing "
        f"administrative schedules, archival retention windows ({30 + i} days), "
        f"governing venue records, and quarterly compliance attestations."
        for i in range(1, 31)
    ]
    core = [
        (
            "[PO #PO-2026-410]\n"
            "line_a: 1000x CNC enclosures = 400000 cents ($4,000.00)\n"
            "line_b: expedited_freight = 0 cents ($0.00)\n"
            "line_c: rush_handling_surcharge = 0 cents ($0.00)"
        ),
        (
            "[INVOICE #INV-9902]\n"
            "line_a: 1000x CNC enclosures = 400000 cents ($4,000.00)\n"
            "line_b: expedited_freight = 12000 cents ($120.00)\n"
            "line_c: rush_handling_surcharge = 25000 cents ($250.00)\n"
            "invoice_total = 437000 cents ($4,370.00)"
        ),
        (
            "[CLAUSE 24: PRICE & FREIGHT VARIANCE]\n"
            "Expedited freight up to 15000 cents ($150.00) is pre-approved ONLY when "
            "supported by a written carrier delay notice. Any unit price increase or "
            "handling surcharge without a signed PO amendment is unapproved and must "
            "be deducted from payable total."
        ),
        (
            "[VENDOR EMAIL NOTES]\n"
            "Hi AP team - For INV-9902: (1) Written carrier weather delay notice "
            "#CD-882 held port clearance by 48h, so we routed expedited_freight at "
            "$120.00 (12000 cents). (2) We also added a $250.00 (25000 cents) "
            "rush_handling_surcharge for internal warehouse overtime; no PO amendment "
            "has been signed yet."
        ),
    ]
    return "\n\n".join(clauses[:14] + core + clauses[14:])


TASKS = (
    TaskSpec(
        task_id="task-1",
        title="Incident log triage",
        item="Incident log root-cause triage",
        external_ref="agent-market-task-1",
        domain="extract",
        instruction=(
            "Analyze the incident logs and attribute the cascading root cause. "
            "Return JSON only with the exact schema."
        ),
        schema_hint=(
            '{"root_cause_service": string, "first_error_ts": string, '
            '"failed_orders": [string, ...], '
            '"downstream_symptom_service": string}'
        ),
        raw_payload=_build_log_triage_payload(),
        expected={
            "root_cause_service": "ledger-db",
            "first_error_ts": "2026-12-15T09:14:02Z",
            "failed_orders": ["ord_88412", "ord_88419"],
            "downstream_symptom_service": "edge-proxy",
        },
    ),
    TaskSpec(
        task_id="task-2",
        title="Config security audit",
        item="Security policy config audit",
        external_ref="agent-market-task-2",
        domain="audit",
        instruction=(
            "Audit the configuration and security exception notes. Classify only "
            "unexcused or expired policy violations. Return JSON only."
        ),
        schema_hint=(
            '{"failing_rules": [string, ...], '
            '"approved_exception_ids": [string, ...], '
            '"expired_exception_ids": [string, ...]}'
        ),
        raw_payload=_build_security_audit_payload(),
        expected={
            "failing_rules": ["R-COOKIE-02", "R-CORS-01", "R-MFA-03"],
            "approved_exception_ids": ["EX-104"],
            "expired_exception_ids": ["EX-109"],
        },
    ),
    TaskSpec(
        task_id="task-3",
        title="Invoice reconciliation",
        item="Invoice and contract reconciliation",
        external_ref="agent-market-task-3",
        domain="extract",
        instruction=(
            "Reconcile the PO, invoice, contract variance clause, and vendor "
            "email notes using integer cents. Use exact snake_case item names "
            "from the invoice (`expedited_freight`, `rush_handling_surcharge`) "
            "in `approved_exception_items` and `rejected_items` (exclude "
            "line_a). Return JSON only."
        ),
        schema_hint=(
            '{"approved_total_cents": int, "disputed_deduction_cents": int, '
            '"approved_exception_items": [string, ...], '
            '"rejected_items": [string, ...]}'
        ),
        raw_payload=_build_invoice_payload(),
        expected={
            "approved_total_cents": 412000,
            "disputed_deduction_cents": 25000,
            "approved_exception_items": ["expedited_freight"],
            "rejected_items": ["rush_handling_surcharge"],
        },
    ),
)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _reject_constant(token: str):
    raise ValueError(f"non-standard JSON constant {token!r} is not allowed")


def fmt_micro_usd(micro: int, *, signed: bool = False) -> str:
    sign = "-" if micro < 0 else ("+" if signed and micro > 0 else "")
    abs_val = abs(micro)
    dollars, rem = divmod(abs_val, 1_000_000)
    return f"{sign}${dollars:,}.{rem:06d}"


def fmt_cost_pair(micro: int) -> str:
    return f"{fmt_micro_usd(micro)} ({micro:,} {UNIT})"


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
    if port_num == 0:
        raise ValueError("invalid --base-url: port must be 1..65535")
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


def _validate_ascii_no_ws(text: str, label: str) -> str:
    if not text or any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in text):
        raise ValueError(
            f"invalid {label}: must be non-empty printable ASCII without whitespace"
        )
    return text


def parse_llm_base_url(raw: str | None, provider: str):
    if provider == "mock":
        if raw is not None:
            raise ValueError("--llm-base-url cannot be used with --provider mock")
        return None, None, False
    if raw is None:
        default_origin = (
            "https://api.anthropic.com"
            if provider == "anthropic"
            else "https://api.openai.com"
        )
        raw_clean = default_origin
    else:
        raw_clean = _validate_ascii_no_ws(raw.strip(), "--llm-base-url")
    parsed = urllib.parse.urlsplit(raw_clean)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(
            "invalid --llm-base-url: expected http(s)://host[:port][/path]"
        )
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("invalid --llm-base-url: userinfo is not allowed")
    try:
        port_num = parsed.port
    except ValueError as exc:
        raise ValueError("invalid --llm-base-url: invalid port") from exc
    if port_num is not None and not (1 <= port_num <= 65535):
        raise ValueError("invalid --llm-base-url: port must be 1..65535")
    if parsed.query or parsed.fragment:
        raise ValueError("invalid --llm-base-url: query and fragment are not allowed")
    if ".." in parsed.path.split("/"):
        raise ValueError("invalid --llm-base-url: '..' path segment is not allowed")
    is_loopback = parsed.hostname in ("127.0.0.1", "localhost", "::1")
    if parsed.scheme == "http" and not is_loopback:
        raise ValueError(
            "invalid --llm-base-url: plaintext http:// is only allowed for loopback"
        )
    host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    default_port = 443 if parsed.scheme == "https" else 80
    port = f":{port_num}" if port_num not in (None, default_port) else ""
    path = parsed.path.rstrip("/")
    if provider == "openai-compat":
        if not path:
            full_path = "/v1/chat/completions"
        elif path.endswith("/chat/completions"):
            full_path = path
        else:
            full_path = f"{path}/chat/completions"
    else:
        if not path:
            full_path = "/v1/messages"
        elif path.endswith("/messages"):
            full_path = path
        elif path.endswith("/v1"):
            full_path = f"{path}/messages"
        else:
            full_path = f"{path}/v1/messages"
    endpoint = f"{parsed.scheme}://{host}{port}{full_path}"
    return endpoint, (parsed, port_num), is_loopback


def resolve_llm_api_key(
    provider: str,
    llm_base_url_arg: str | None,
    parsed_info,
    is_loopback: bool,
) -> str | None:
    if provider == "mock":
        return None
    env_llm = os.environ.get("LLM_API_KEY")
    if env_llm is not None and env_llm != "":
        return _validate_ascii_no_ws(env_llm.strip(" "), "LLM_API_KEY")
    parsed, port_num = parsed_info
    is_official_openai = provider == "openai-compat" and (
        llm_base_url_arg is None
        or (
            parsed.scheme == "https"
            and parsed.hostname == "api.openai.com"
            and port_num in (None, 443)
        )
    )
    is_official_anthropic = provider == "anthropic" and (
        llm_base_url_arg is None
        or (
            parsed.scheme == "https"
            and parsed.hostname == "api.anthropic.com"
            and port_num in (None, 443)
        )
    )
    if is_official_openai:
        env_key = os.environ.get("OPENAI_API_KEY")
        if env_key is not None and env_key != "":
            return _validate_ascii_no_ws(env_key.strip(" "), "OPENAI_API_KEY")
    if is_official_anthropic:
        env_key = os.environ.get("ANTHROPIC_API_KEY")
        if env_key is not None and env_key != "":
            return _validate_ascii_no_ws(env_key.strip(" "), "ANTHROPIC_API_KEY")
    if is_loopback and parsed.scheme == "http":
        return None
    expected = (
        "LLM_API_KEY or OPENAI_API_KEY"
        if is_official_openai
        else (
            "LLM_API_KEY or ANTHROPIC_API_KEY"
            if is_official_anthropic
            else "LLM_API_KEY"
        )
    )
    raise ValueError(
        f"missing API key for --provider {provider}: export {expected}, "
        "or run with --provider mock"
    )


def parse_rate_micro_usd(raw: str, flag: str) -> int:
    with decimal.localcontext() as ctx:
        ctx.prec = 28
        try:
            rate = decimal.Decimal(raw.strip())
        except decimal.InvalidOperation as exc:
            raise ValueError(f"{flag} must be a valid decimal number") from exc
        if (
            not rate.is_finite()
            or rate < decimal.Decimal("0.01")
            or rate > decimal.Decimal(1_000_000)
        ):
            raise ValueError(f"{flag} must be finite and between 0.01 and 1000000")
        micro = int(
            (rate * decimal.Decimal(1_000_000)).to_integral_value(
                rounding=decimal.ROUND_CEILING
            )
        )
    if micro < 1:
        raise ValueError(f"{flag} must resolve to at least 1 MICRO_USD per 1M tokens")
    return micro


def resolve_rates(
    model: str, in_rate_arg: str | None, out_rate_arg: str | None
) -> tuple[int, int]:
    defaults = MODEL_RATES.get(model)
    if defaults is None and (in_rate_arg is None or out_rate_arg is None):
        raise ValueError(
            f"unknown model {model!r}: pass both --input-usd-per-1m and "
            "--output-usd-per-1m"
        )
    in_micro = (
        parse_rate_micro_usd(in_rate_arg, "--input-usd-per-1m")
        if in_rate_arg is not None
        else defaults[0]
    )
    out_micro = (
        parse_rate_micro_usd(out_rate_arg, "--output-usd-per-1m")
        if out_rate_arg is not None
        else defaults[1]
    )
    return in_micro, out_micro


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
            / "redeal.dev.pubkey"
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


def preprocess_extract(task: TaskSpec) -> str:
    if task.task_id == "task-1":
        kept = [
            line
            for line in task.raw_payload.splitlines()
            if " INFO " not in line
            and "/healthz" not in line
            and "metrics-agent:" not in line
        ]
        return "\n".join(kept)
    kept_blocks = [
        block
        for block in task.raw_payload.split("\n\n")
        if not block.startswith("[CLAUSE ") or "PRICE & FREIGHT VARIANCE" in block
    ]
    return "\n\n".join(kept_blocks)


def preprocess_audit(task: TaskSpec) -> str:
    if task.task_id == "task-2":
        kept = [
            block
            for block in task.raw_payload.split("\n\n")
            if block.startswith("[security.")
        ]
        return "\n\n".join(kept)
    return task.raw_payload


def builder_prompts(builder: str, task: TaskSpec) -> tuple[str, str]:
    if builder == "builder_stock":
        system = (
            "You are an accurate engineering assistant. Output one JSON object "
            "only matching the exact schema; no markdown tables or trailing "
            "explanations."
        )
        payload = task.raw_payload
    elif builder == "builder_extract":
        system = (
            "You are a concise operations and finance analyst. Output one JSON "
            "object only matching the exact schema; no markdown tables or "
            "trailing explanations."
        )
        payload = (
            preprocess_extract(task) if task.domain == "extract" else task.raw_payload
        )
    else:
        system = (
            "You are a concise security compliance auditor. Output one JSON "
            "object only matching the exact schema; no markdown tables or "
            "trailing explanations."
        )
        payload = preprocess_audit(task) if task.domain == "audit" else task.raw_payload
    user = (
        f"Task: {task.title}\n"
        f"Instructions: {task.instruction}\n"
        f"Schema: {task.schema_hint}\n\n"
        f"<task_payload>\n{payload}\n</task_payload>"
    )
    return system, user


def estimate_tokens(system_prompt: str, user_prompt: str) -> int:
    total_bytes = len(system_prompt.encode("utf-8")) + len(user_prompt.encode("utf-8"))
    return (total_bytes + 2) // 3


def compute_cost_micro_usd(
    in_tok: int, out_tok: int, in_rate: int, out_rate: int
) -> int:
    if type(in_tok) is not int or not (0 <= in_tok <= MAX_TOKENS_CAP):
        raise ValueError("invalid input token count")
    if type(out_tok) is not int or not (0 <= out_tok <= MAX_TOKENS_CAP):
        raise ValueError("invalid output token count")
    return (in_tok * in_rate + out_tok * out_rate + 999_999) // 1_000_000


def scale_bps(amount: int, bps: int) -> int:
    return (amount * bps + 9_999) // 10_000


def compute_task_bound(
    task: TaskSpec, in_rate: int, out_rate: int, bound_override: int | None = None
) -> int:
    if bound_override is not None:
        if type(bound_override) is not int or not (1 <= bound_override <= MAX_BID):
            raise ValueError("invalid bound_override")
        return bound_override
    sys_p, usr_p = builder_prompts("builder_stock", task)
    raw_est = compute_cost_micro_usd(
        estimate_tokens(sys_p, usr_p), EST_OUTPUT_TOKENS, in_rate, out_rate
    )
    bound = scale_bps(raw_est, BOUND_BPS)
    if not (1 <= bound <= MAX_BID):
        raise ValueError("computed bound out of range")
    return bound


def compute_local_bid(builder: str, task: TaskSpec, in_rate: int, out_rate: int) -> int:
    sys_p, usr_p = builder_prompts(builder, task)
    est_cost = compute_cost_micro_usd(
        estimate_tokens(sys_p, usr_p), EST_OUTPUT_TOKENS, in_rate, out_rate
    )
    if builder == "builder_stock":
        bps = STOCK_BPS
    elif (builder == "builder_extract" and task.domain == "extract") or (
        builder == "builder_audit" and task.domain == "audit"
    ):
        bps = IN_DOMAIN_BPS
    else:
        bps = OUT_OF_DOMAIN_BPS
    bid = scale_bps(est_cost, bps)
    if type(bid) is not int or not (0 <= bid <= MAX_BID):
        raise ValueError("computed bid out of range")
    return bid


def compute_terms_hash(task: TaskSpec, bound: int) -> str:
    canonical = json.dumps(
        {
            "task_id": task.task_id,
            "external_ref": task.external_ref,
            "unit": UNIT,
            "bound": bound,
            "instruction": task.instruction,
            "schema_hint": task.schema_hint,
            "raw_payload": task.raw_payload,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def strip_single_fence(text: str) -> str:
    s = text.strip()
    if not s.startswith("```"):
        return s
    end = s.find("```", 3)
    if end == -1:
        return s
    inner = s[3:end]
    if "\n" in inner:
        first, rest = inner.split("\n", 1)
        if first.strip() in ("", "json", "JSON"):
            return rest.strip()
        return inner.strip()
    stripped = inner.lstrip()
    if stripped.startswith(("json ", "JSON ")):
        return stripped[5:].strip()
    return stripped.strip()


def parse_llm_json_output(raw_text: str) -> dict:
    cleaned = strip_single_fence(raw_text)
    obj = json.loads(cleaned, parse_constant=_reject_constant)
    if not isinstance(obj, dict):
        raise TypeError("model output JSON must be an object")
    return obj


def call_llm(
    provider: str,
    model: str,
    endpoint: str | None,
    api_key: str | None,
    system_prompt: str,
    user_prompt: str,
    llm_timeout_s: float = LLM_TIMEOUT_S,
    reasoning_effort: str | None = None,
) -> tuple[str, int, int]:
    if provider == "mock":
        in_tok = estimate_tokens(system_prompt, user_prompt)
        out_tok = 78
        for task in TASKS:
            if f"Task: {task.title}" in user_prompt:
                return json.dumps(task.expected), in_tok, out_tok
        raise ValueError("unknown task prompt in mock mode")

    if provider == "openai-compat":
        payload = {
            "model": model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "max_tokens": LLM_MAX_TOKENS,
            "temperature": 0,
        }
        if reasoning_effort is not None:
            payload["reasoning_effort"] = reasoning_effort
        body = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if api_key is not None:
            headers["Authorization"] = f"Bearer {api_key}"
    else:
        body = json.dumps(
            {
                "model": model,
                "system": system_prompt,
                "messages": [{"role": "user", "content": user_prompt}],
                "max_tokens": LLM_MAX_TOKENS,
                "temperature": 0,
            }
        ).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "anthropic-version": "2023-06-01",
        }
        if api_key is not None:
            headers["x-api-key"] = api_key

    req = urllib.request.Request(endpoint, data=body, headers=headers, method="POST")
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(req, timeout=llm_timeout_s) as resp:
            raw = resp.read(MAX_LLM_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        with exc:
            code = exc.code
        raise RuntimeError(f"LLM endpoint returned HTTP {code}") from None
    except urllib.error.URLError as exc:
        raise RuntimeError(f"LLM request failed: {exc.reason}") from None
    if len(raw) > MAX_LLM_RESPONSE_BYTES:
        raise ValueError(f"LLM response exceeded {MAX_LLM_RESPONSE_BYTES} byte cap")
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("LLM response is not valid UTF-8") from exc
    data = json.loads(decoded, parse_constant=_reject_constant)
    if not isinstance(data, dict):
        raise TypeError("LLM HTTP JSON payload must be an object")
    usage = data.get("usage")
    if not isinstance(usage, dict):
        raise TypeError("LLM response missing usage object")
    if provider == "openai-compat":
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices:
            raise ValueError("LLM response missing choices")
        msg = choices[0].get("message") if isinstance(choices[0], dict) else None
        text = msg.get("content") if isinstance(msg, dict) else None
        in_tok = usage.get("prompt_tokens")
        out_tok = usage.get("completion_tokens")
    else:
        blocks = data.get("content")
        if not isinstance(blocks, list) or not blocks:
            raise ValueError("LLM response missing content blocks")
        parts = [
            b.get("text")
            for b in blocks
            if isinstance(b, dict) and b.get("type") == "text"
        ]
        if not parts or any(not isinstance(p, str) for p in parts):
            raise ValueError("LLM response missing text block")
        text = "\n".join(parts)
        in_tok = usage.get("input_tokens")
        out_tok = usage.get("output_tokens")

    if not isinstance(text, str) or not text.strip():
        raise ValueError("LLM response returned empty text")
    if type(in_tok) is not int or not (0 <= in_tok <= MAX_TOKENS_CAP):
        raise ValueError("LLM usage missing valid integer input tokens")
    if type(out_tok) is not int or not (0 <= out_tok <= MAX_TOKENS_CAP):
        raise ValueError("LLM usage missing valid integer output tokens")
    return text, in_tok, out_tok


def verify_task_answer(task: TaskSpec, raw_text: str) -> bool:
    try:
        ans = parse_llm_json_output(raw_text)
    except (ValueError, TypeError, json.JSONDecodeError, RecursionError):
        return False
    exp = task.expected
    if set(ans.keys()) != set(exp.keys()):
        return False
    if task.task_id == "task-1":
        orders = ans.get("failed_orders")
        return (
            ans.get("root_cause_service") == exp["root_cause_service"]
            and ans.get("first_error_ts") == exp["first_error_ts"]
            and ans.get("downstream_symptom_service")
            == exp["downstream_symptom_service"]
            and isinstance(orders, list)
            and all(isinstance(x, str) for x in orders)
            and sorted(orders) == sorted(exp["failed_orders"])
        )
    if task.task_id == "task-2":
        for k in ("failing_rules", "approved_exception_ids", "expired_exception_ids"):
            vals = ans.get(k)
            if not isinstance(vals, list) or any(not isinstance(x, str) for x in vals):
                return False
            if sorted(vals) != sorted(exp[k]):
                return False
        return True
    for int_key in ("approved_total_cents", "disputed_deduction_cents"):
        val = ans.get(int_key)
        if type(val) is not int or val != exp[int_key]:
            return False
    for list_key in ("approved_exception_items", "rejected_items"):
        vals = ans.get(list_key)
        if not isinstance(vals, list) or any(not isinstance(x, str) for x in vals):
            return False
        if sorted(vals) != sorted(exp[list_key]):
            return False
    return True


def check_cert_binding(
    cert: dict, deal_id: str, expect: dict, expected_labels: list[str]
) -> None:
    outcome = cert.get("outcome")
    if outcome not in ("COMPUTED", "VOID"):
        raise ValueError(f"unexpected certificate outcome: {outcome!r}")
    if cert.get("deal_id") != deal_id or cert.get("mechanism") != expect["mechanism"]:
        raise ValueError("certificate deal_id/mechanism mismatch")
    if cert.get("terms_hash") != expect["terms_hash"]:
        raise ValueError("certificate terms_hash mismatch")
    if cert.get("external_ref") != expect["external_ref"]:
        raise ValueError("certificate external_ref mismatch")
    parties = cert.get("parties") or []
    if [p.get("label") for p in parties] != expected_labels:
        raise ValueError("certificate parties mismatch")
    if outcome == "VOID":
        if cert.get("result") is not None:
            raise ValueError("VOID certificate must have null result")
        return
    res = cert.get("result") or {}
    if (
        res.get("direction") != expect["direction"]
        or res.get("unit") != expect["unit"]
        or res.get("bound") != expect["bound"]
        or res.get("min_commits") != expect["min_commits"]
    ):
        raise ValueError("certificate result parameters mismatch")


def cert_link(
    base_url: str,
    parsed: urllib.parse.SplitResult,
    is_prod_redeal: bool,
    cert_id: str,
) -> str:
    if is_prod_redeal:
        return f"https://redeal.dev/c/{cert_id}"
    if (
        parsed.scheme == "https"
        and parsed.hostname == "stage.redeal.dev"
        and parsed.port in (None, 443)
    ):
        return f"https://stage.redeal.dev/c/{cert_id}"
    return f"{base_url}/v1/certificates/{cert_id}"


def _builder_seal_and_wait(
    base_url: str,
    deal_id: str,
    invite_token: str,
    label: str,
    bid: int,
    expect: dict,
    expected_labels: list[str],
    pubkeys: list[str],
    timeout_s: float,
) -> tuple[str, dict]:
    client = RedealClient(base_url)
    receipt = client.seal(deal_id, invite_token, {"bid": bid}, expect=expect)
    cert = client.wait_certificate(
        deal_id, invite_token, receipt=receipt, timeout_s=timeout_s
    )
    verify_commitments(cert, [receipt.to_reveal()], pubkeys=pubkeys)
    check_cert_binding(cert, deal_id, expect, expected_labels)
    if cert["parties"][receipt.party_index].get("label") != label:
        raise ValueError("certificate party label mismatch")
    return label, cert


def run_task_auction(
    base_url: str,
    pubkeys: list[str],
    task: TaskSpec,
    in_rate: int,
    out_rate: int,
    timeout_s: float,
    bound_override: int | None = None,
) -> tuple[dict, str, int]:
    bound = compute_task_bound(task, in_rate, out_rate, bound_override=bound_override)
    terms_hash = compute_terms_hash(task, bound)
    bids = {
        builder: compute_local_bid(builder, task, in_rate, out_rate)
        for builder in BUILDERS
    }
    expected_labels = list(BUILDERS)
    expect = {
        "mechanism": "auction.v1",
        "direction": "reverse",
        "unit": UNIT,
        "bound": bound,
        "min_commits": MIN_COMMITS,
        "item": task.item,
        "parties_count": len(BUILDERS),
        "terms_hash": terms_hash,
        "external_ref": task.external_ref,
        "min_reveal_ttl_s": MIN_REVEAL_TTL_S,
    }
    creator = RedealClient(base_url)
    deal = creator.create_deal(
        "auction.v1",
        [{"label": lbl} for lbl in expected_labels],
        {
            "direction": "reverse",
            "unit": UNIT,
            "bound": bound,
            "min_commits": MIN_COMMITS,
            "item": task.item,
        },
        commit_ttl_s=COMMIT_TTL_S,
        reveal_ttl_s=REVEAL_TTL_S,
        terms_hash=terms_hash,
        external_ref=task.external_ref,
    )
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(BUILDERS)) as pool:
        futures = [
            pool.submit(
                _builder_seal_and_wait,
                base_url,
                deal.deal_id,
                deal.parties[idx].invite_token,
                label,
                bids[label],
                expect,
                expected_labels,
                pubkeys,
                timeout_s,
            )
            for idx, label in enumerate(BUILDERS)
        ]
        worker_certs = [fut.result() for fut in futures]

    creator_cert = creator.wait_certificate(
        deal.deal_id, deal.creator_token, auto_reveal=False, timeout_s=timeout_s
    )
    verify_certificate(creator_cert, pubkeys=pubkeys)
    check_cert_binding(creator_cert, deal.deal_id, expect, expected_labels)
    if any(cert != creator_cert for _, cert in worker_certs):
        raise ValueError("party certificates diverged from creator certificate")
    return creator_cert, terms_hash, bound


def _style(text: str, code: str, use_color: bool) -> str:
    return f"\x1b[{code}m{text}\x1b[0m" if use_color else text


def run(args: argparse.Namespace) -> int:
    if not (math.isfinite(args.timeout) and args.timeout > 0):
        raise ValueError("--timeout must be finite and > 0")
    if not (math.isfinite(args.llm_timeout) and args.llm_timeout > 0):
        raise ValueError("--llm-timeout must be finite and > 0")
    base_url, parsed, is_loopback, is_prod_redeal = parse_base_url(args.base_url)
    provider = args.provider
    if args.reasoning_effort is not None and provider != "openai-compat":
        raise ValueError(
            "--reasoning-effort is only supported with --provider openai-compat"
        )
    model = args.model or DEFAULT_MODELS[provider]
    endpoint, llm_parsed_info, llm_is_loopback = parse_llm_base_url(
        args.llm_base_url, provider
    )
    api_key = resolve_llm_api_key(
        provider, args.llm_base_url, llm_parsed_info, llm_is_loopback
    )
    in_rate, out_rate = resolve_rates(
        model, args.input_usd_per_1m, args.output_usd_per_1m
    )
    pubkeys = resolve_pubkeys(
        base_url,
        parsed,
        is_loopback,
        is_prod_redeal,
        args.pubkey_file,
        args.dev_fetch_pubkey,
    )

    use_color = (
        not args.no_color and os.environ.get("NO_COLOR") is None and sys.stdout.isatty()
    )

    def bold(s: str) -> str:
        return _style(s, "1", use_color)

    def green(s: str) -> str:
        return _style(s, "32", use_color)

    def yellow(s: str) -> str:
        return _style(s, "33", use_color)

    def cyan(s: str) -> str:
        return _style(s, "36", use_color)

    print(bold(f"Redeal Agent Market · auction.v1 · {model} ({provider})"))
    print(
        f"  endpoint: {base_url} · rates: in {fmt_micro_usd(in_rate)}/1M, "
        f"out {fmt_micro_usd(out_rate)}/1M"
    )
    if provider == "mock":
        print(
            yellow(
                "[MOCK LLM] Zero-key stub active; Redeal clearing & ML-DSA-65 "
                "signing are live."
            )
        )
        print("  Live LLM: export OPENAI_API_KEY=... &&")
        print("    uv run examples/agent_market.py --provider openai-compat")
    mode_note = "1 API key" if api_key is not None else "1 local process"
    print(f"  3 builders ({mode_note} here for demo convenience)")
    print("On Redeal: sealed bids, terms_hash, offline ML-DSA-65 cert")
    print("Off-protocol: LLM execution, verifier, simulated P&L (no funds held)\n")

    ledger = {b: {"won": 0, "exec_cost": 0, "revenue": 0} for b in BUILDERS}
    buyer_awarded = 0
    buyer_paid = 0
    awarded_count = 0
    market_passed = 0
    stock_passed = 0
    stock_bench_total = 0
    cert_links: list[str] = []

    for idx, task in enumerate(TASKS, 1):
        try:
            cert, terms_hash, bound = run_task_auction(
                base_url, pubkeys, task, in_rate, out_rate, args.timeout
            )
        except (DealExpiredError, DealCancelledError, RedealError) as exc:
            print(f"[Task {idx}/{len(TASKS)}] {task.title} · deal ended: {exc}")
            return 1

        if cert.get("outcome") == "VOID":
            flakers = [f.get("label") for f in cert.get("void_flakers") or []]
            print(
                f"[Task {idx}/{len(TASKS)}] {task.title} · VOID "
                f"(flakers: {', '.join(str(x) for x in flakers)})"
            )
            return 1

        res = cert["result"]
        cert_id = cert["cert_id"]
        cert_links.append(cert_link(base_url, parsed, is_prod_redeal, cert_id))
        print(
            f"{bold(f'[Task {idx}/{len(TASKS)}]')} {task.title} · "
            f"bound {fmt_cost_pair(bound)}"
        )
        print(f"  terms     {terms_hash[:24]}...")
        print("  sealing   " + " · ".join(f"{b} [sealed]" for b in BUILDERS))

        if res.get("outcome") != "awarded":
            print(
                f"  cleared   {yellow('no_award')} "
                f"({res['qualifying_count']}/{res['bid_count']} qualifying)"
            )
            print(f"  verified  {cert_id[:18]}...  ML-DSA-65 OK (offline)\n")
            continue

        winner = res["winner"]
        price = res["price"]
        buyer_awarded += price
        awarded_count += 1
        print(f"  cleared   winner: {cyan(winner)} · {fmt_cost_pair(price)}")
        print(
            f"            {res['qualifying_count']}/{res['bid_count']} "
            "qualifying (losing bids hidden)"
        )

        sys_p, usr_p = builder_prompts(winner, task)
        raw_out, in_tok, out_tok = call_llm(
            provider,
            model,
            endpoint,
            api_key,
            sys_p,
            usr_p,
            llm_timeout_s=args.llm_timeout,
            reasoning_effort=args.reasoning_effort,
        )
        exec_cost = compute_cost_micro_usd(in_tok, out_tok, in_rate, out_rate)
        passed = verify_task_answer(task, raw_out)
        payout = price if passed else 0
        buyer_paid += payout
        market_passed += int(passed)
        ledger[winner]["won"] += 1
        ledger[winner]["exec_cost"] += exec_cost
        ledger[winner]["revenue"] += payout
        status_tag = green("PASS") if passed else yellow("FAIL")

        print(
            f"  executed  {status_tag} · LLM usage cost {fmt_micro_usd(exec_cost)} "
            f"· net {fmt_micro_usd(payout - exec_cost, signed=True)}"
        )
        if args.compare_stock:
            st_sys, st_usr = builder_prompts("builder_stock", task)
            st_out, st_in, st_out_tok = call_llm(
                provider,
                model,
                endpoint,
                api_key,
                st_sys,
                st_usr,
                llm_timeout_s=args.llm_timeout,
                reasoning_effort=args.reasoning_effort,
            )
            st_cost = compute_cost_micro_usd(st_in, st_out_tok, in_rate, out_rate)
            st_pass = verify_task_answer(task, st_out)
            stock_passed += int(st_pass)
            stock_bench_total += st_cost
            tag = "MOCK BENCHMARK" if provider == "mock" else "stock benchmark"
            print(
                f"  stock     {'PASS' if st_pass else 'FAIL'} · measured LLM "
                f"usage {fmt_micro_usd(st_cost)} [{tag}]"
            )
        print(f"  verified  {cert_id[:18]}...  ML-DSA-65 OK (offline)\n")

    print(
        bold(
            "Summary (simulated local P&L; Redeal never holds funds or judges delivery)"
        )
    )
    print(
        f"  {'builder':<16} {'won':>3}  {'exec LLM cost':>13}  "
        f"{'revenue':>12}  {'net profit':>12}"
    )
    for b in BUILDERS:
        row = ledger[b]
        net = row["revenue"] - row["exec_cost"]
        print(
            f"  {b:<16} {row['won']:>3}  "
            f"{fmt_micro_usd(row['exec_cost']):>13}  "
            f"{fmt_micro_usd(row['revenue']):>12}  "
            f"{fmt_micro_usd(net, signed=True):>12}"
        )

    print(
        f"\nBuyer paid {fmt_cost_pair(buyer_paid)} "
        f"(awarded {fmt_micro_usd(buyer_awarded)})"
    )
    if args.compare_stock and stock_bench_total > 0:
        if buyer_paid <= stock_bench_total:
            pct = ((stock_bench_total - buyer_paid) * 100) // stock_bench_total
            cmp_msg = f"{pct}% saved vs stock"
        else:
            over = fmt_micro_usd(buyer_paid - stock_bench_total)
            cmp_msg = f"+{over} vs stock"
        print(
            f"  stock baseline: {fmt_micro_usd(stock_bench_total)} "
            f"({cmp_msg}; passed {market_passed}/{awarded_count} vs "
            f"{stock_passed}/{awarded_count})"
        )
    fps = ", ".join(pubkey_fingerprint(pk) for pk in pubkeys)
    print(f"pubkey_fingerprint: {fps}")
    for link in cert_links:
        print(f"cert: {link}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Run a sealed-bid AI agent task market (auction.v1) with offline "
            "ML-DSA-65 verification."
        )
    )
    parser.add_argument(
        "--provider",
        choices=("mock", "openai-compat", "anthropic"),
        default="mock",
        help="LLM provider backend (default: mock, zero API key required)",
    )
    parser.add_argument(
        "--model",
        default=None,
        help="Model name (defaults: gpt-4o-mini or claude-haiku-4-5)",
    )
    parser.add_argument(
        "--llm-base-url",
        default=None,
        help="OpenAI-compatible or Anthropic base URL (HTTPS, or http:// loopback)",
    )
    parser.add_argument(
        "--reasoning-effort",
        choices=("none", "low", "medium", "high"),
        default=None,
        help="Optional reasoning_effort sent to openai-compat endpoints",
    )
    parser.add_argument(
        "--llm-timeout",
        type=float,
        default=float(LLM_TIMEOUT_S),
        help=f"HTTP timeout per LLM request in seconds (default: {LLM_TIMEOUT_S})",
    )
    parser.add_argument(
        "--input-usd-per-1m",
        default=None,
        help="Override input price in USD per 1M tokens (0.01..1000000)",
    )
    parser.add_argument(
        "--output-usd-per-1m",
        default=None,
        help="Override output price in USD per 1M tokens (0.01..1000000)",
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
        default=120.0,
        help="Wait timeout per deal in seconds (default: 120)",
    )
    parser.add_argument(
        "--compare-stock",
        action="store_true",
        help="Run off-protocol stock baseline on awarded tasks to measure savings",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color formatting",
    )
    args = parser.parse_args(argv)
    try:
        return run(args)
    except Exception as exc:  # noqa: BLE001
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
