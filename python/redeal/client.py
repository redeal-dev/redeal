"""Redeal Python SDK client (spec 8.1)."""

import itertools
import math
import secrets
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field

from .jcs import MAX_BID, commitment_of, is_lower_hex, jcs_bytes, parse_strict, validate_salt

_KEYS = "mechanism item terms_hash external_ref parties_count min_commits role unit direction bound pick candidates min_reveal_ttl_s mode max_items".split()  # noqa: SIM905


class RedealError(Exception):
    def __init__(self, status=None, code=None, message=None, retry_after=None):
        self.status, self.code, self.retry_after = status, code, retry_after
        self.message = message or code or "redeal error"
        super().__init__(self.message)


class DealExpiredError(RedealError):
    pass


class DealCancelledError(RedealError):
    pass


def check_terminal(state):
    if state == "EXPIRED":
        raise DealExpiredError(409, "DEAL_EXPIRED", "deal expired")
    if state == "CANCELLED":
        raise DealCancelledError(409, "DEAL_CANCELLED", "deal cancelled")


def _deadline(timeout_s):
    if timeout_s is None:
        return None
    if type(timeout_s) is bool or not isinstance(timeout_s, (int, float)) or not math.isfinite(timeout_s) or timeout_s < 0:
        raise ValueError("timeout_s must be finite and >= 0")
    return time.monotonic() + float(timeout_s)


class ExpectMismatch(ValueError):
    pass


def _build(cls, data, defaults=None):
    merged = {**(defaults or {}), **(data or {})}
    return cls(**{k: v for k, v in merged.items() if k in cls.__dataclass_fields__ and k != "parties"})


@dataclass
class DealParty:
    index: int = 0
    label: str = ""
    role: str | None = None
    invite_token: str | None = None
    committed: bool = False
    did_not_bid: bool = False
    revealed: bool = False
    commitment: str | None = None

    @classmethod
    def from_api(cls, data):
        return _build(cls, data)


@dataclass
class Deal:
    deal_id: str = ""
    mechanism: str = ""
    params: dict = field(default_factory=dict)
    terms_hash: str | None = None
    external_ref: str | None = None
    state: str = ""
    server_now: int = 0
    commit_deadline: int = 0
    reveal_deadline: int = 0
    commits_closed_at: int | None = None
    next_deadline: int | None = None
    creator_token: str | None = None
    your_party_index: int | None = None
    cert_id: str | None = None
    parties: list = field(default_factory=list)

    @classmethod
    def from_api(cls, data, defaults=None):
        deal, src = _build(cls, data, defaults), {**(defaults or {}), **(data or {})}
        deal.parties = [DealParty.from_api(p) for p in src.get("parties") or []]
        deal.params = deal.params or src.get("params") or {}
        return deal

    def your_party(self):
        return next((p for p in self.parties if p.index == self.your_party_index), None)


@dataclass
class SealReceipt:
    deal_id: str = ""
    party_index: int = 0
    invite_token: str = ""
    commitment: str = ""
    input: dict = field(default_factory=dict)
    salt: str = ""

    def to_dict(self):
        return dict(vars(self))

    def to_json(self):
        return jcs_bytes(self.to_dict()).decode()

    @classmethod
    def from_json(cls, text):
        data = parse_strict(text) if isinstance(text, (str, bytes)) else text
        if not isinstance(data, dict):
            raise ValueError("receipt must be a JSON object")  # noqa: TRY004
        if not (isinstance(data.get("deal_id"), str) and _check_id(data["deal_id"], "d_")):
            raise ValueError("invalid receipt deal_id")
        if type(data.get("party_index")) is not int or not isinstance(data.get("input"), dict):
            raise ValueError("invalid receipt party_index/input")
        c = data.get("commitment")
        if not (isinstance(c, str) and c.startswith("sha256:") and is_lower_hex(c[7:], 32, 32)):
            raise ValueError("invalid receipt commitment")
        validate_salt(data.get("salt"))
        return _build(cls, data)

    def to_reveal(self):
        return dict(index=self.party_index, input=self.input, salt=self.salt)  # noqa: C408


def _check_id(ident, prefix):
    if not (isinstance(ident, str) and ident.startswith(prefix) and is_lower_hex(ident[len(prefix) :], 32, 32)):
        raise ValueError(f"invalid id: {ident}")
    return ident


def _retry_after(headers):
    for k, v in (headers or {}).items():
        if str(k).lower() == "retry-after":
            try:
                return int(v)
            except (TypeError, ValueError):
                return None


def _validate_input(mech, value, params=None):
    if mech == "overlap.v1":
        if not isinstance(value, dict) or set(value) != {"tags"}:
            raise ValueError("overlap.v1 input must be exactly {tags}")
        tags = value["tags"]
        limit = (params or {}).get("max_items", 1000)
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("max_items must be an integer in 1..1000")
        if not isinstance(tags, list) or len(tags) > limit:
            raise ValueError(f"tags must be a list of at most {limit} items")
        if not all(is_lower_hex(t, 32, 32) for t in tags):
            raise ValueError("each tag must be 64 lowercase hex chars")
        if any(a >= b for a, b in itertools.pairwise(tags)):
            raise ValueError("tags must be strictly ascending and unique")
        return value
    name = {"auction.v1": "bid", "settle.v1": "bound", "flip.v1": "nonce"}.get(mech)
    if name is None:
        raise ValueError(f"unknown mechanism: {mech}")
    if not isinstance(value, dict) or set(value) != {name}:
        raise ValueError(f"{mech} input must be exactly {{{name}}}")
    if name == "nonce":
        if not is_lower_hex(value[name], 16, 64):
            raise ValueError("nonce must be lowercase hex 16..64 bytes")
    elif type(value[name]) is not int or not 0 <= value[name] <= MAX_BID:
        raise ValueError(f"{name} must be an integer in 0..2^62-1")
    return value


class _Redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class RedealClient:
    def __init__(self, base_url="https://redeal.dev", transport=None, timeout=30):
        self.base_url, self.timeout, self._poll_s = str(base_url).rstrip("/"), timeout, 1.0
        self.transport = transport if transport is not None else self._default_transport

    def _default_transport(self, method, path, body, headers, timeout=None):
        req = urllib.request.Request(self.base_url + path, data=body, method=method, headers=dict(headers or {}))
        use_timeout = self.timeout if timeout is None else timeout
        try:
            with urllib.request.build_opener(_Redirect).open(req, timeout=use_timeout) as r:
                return r.status, dict(r.headers or {}), r.read()
        except urllib.error.HTTPError as e:
            with e:
                return e.code, dict(e.headers or {}), e.read()

    def _request(self, method, path, token=None, body_obj=None, timeout=None):
        headers = {"Accept": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        body = jcs_bytes(body_obj) if body_obj is not None else None
        if body is not None:
            headers["Content-Type"] = "application/json"
        if timeout is not None and self.transport == self._default_transport:
            status, resp_headers, resp_body = self._default_transport(method, path, body, headers, timeout=timeout)
        else:
            status, resp_headers, resp_body = self.transport(method, path, body, headers)
        if not 200 <= status < 300:
            self._raise_error(status, resp_body, _retry_after(resp_headers))
        return {} if resp_body in (None, b"", "") else resp_body if isinstance(resp_body, (dict, list)) else parse_strict(resp_body)

    @staticmethod
    def _raise_error(status, body, retry_after):
        code, message = f"HTTP_{status}", f"HTTP {status}"
        try:
            p = body if isinstance(body, dict) else parse_strict(body)
            if isinstance(p, dict):
                code, message = p.get("error") or code, p.get("message") or p.get("error") or code
        except (ValueError, TypeError, AttributeError):
            pass
        raise RedealError(status, code, message, retry_after=retry_after)

    def create_deal(self, mechanism, parties, params, commit_ttl_s, reveal_ttl_s, terms_hash=None, external_ref=None):
        body = {
            "mechanism": mechanism,
            "parties": parties,
            "params": params or {},
            "commit_ttl_s": commit_ttl_s,
            "reveal_ttl_s": reveal_ttl_s,
        }
        if terms_hash is not None:
            body["terms_hash"] = terms_hash
        if external_ref is not None:
            body["external_ref"] = external_ref
        return Deal.from_api(self._request("POST", "/v1/deals", body_obj=body), body)

    def get_deal(self, deal_id, token, *, after_state=None, wait_s=None):
        path = f"/v1/deals/{_check_id(deal_id, 'd_')}"
        req_timeout = None
        if after_state is not None or wait_s is not None:
            if after_state not in ("OPEN", "COMMITTING", "REVEALING", "CERTIFIED", "VOID", "EXPIRED", "CANCELLED"):
                raise ValueError(f"invalid after_state: {after_state}")
            if type(wait_s) is not int or not 1 <= wait_s <= 25:
                raise ValueError("wait_s must be an int in 1..25")
            path = f"{path}?after_state={after_state}&wait_s={wait_s}"
            req_timeout = float(wait_s) + 5.0 if self.timeout is None else max(float(self.timeout), float(wait_s) + 5.0)
        return Deal.from_api(self._request("GET", path, token=token, timeout=req_timeout))

    def cancel_deal(self, deal_id, creator_token):
        return self._request("POST", f"/v1/deals/{_check_id(deal_id, 'd_')}/cancel", token=creator_token)

    def _inspect_for_seal(self, deal_id, invite_token, expect, allow_committed):
        deal = self.get_deal(deal_id, invite_token)
        party = deal.your_party() or next((p for p in deal.parties if p.invite_token == invite_token), None)
        check_terminal(deal.state)
        if deal.state == "VOID":
            raise RedealError(409, "DEAL_VOID", "deal void")
        if party is not None and party.did_not_bid:
            raise ValueError("party did_not_bid: cannot seal")
        ok = ("OPEN", "COMMITTING") + (("REVEALING", "CERTIFIED") if allow_committed and party and party.committed else ())
        if deal.state not in ok:
            raise ValueError(f"state not open for commits: {deal.state}")
        self._check_expect(deal, party, expect)
        if party is None:
            raise ValueError("your party not found in deal")
        return deal, party

    def verify_reuse_expect(self, deal_id, invite_token, expect):
        self._inspect_for_seal(deal_id, invite_token, expect, allow_committed=True)

    def prepare_seal(self, deal_id, invite_token, input, *, expect, salt=None):
        deal, party = self._inspect_for_seal(deal_id, invite_token, expect, allow_committed=False)
        salt = validate_salt(salt) if salt is not None else secrets.token_hex(32)
        if input is None:
            if deal.mechanism != "flip.v1":
                raise ValueError("input is required for this mechanism")
            value = {"nonce": secrets.token_hex(32)}
        else:
            value = _validate_input(deal.mechanism, input, deal.params)
        return SealReceipt(deal_id, party.index, invite_token, commitment_of(value, salt), value, salt)

    def _check_expect(self, deal, party, expect):
        if not isinstance(expect, dict):
            raise ExpectMismatch("expect must be a dict")
        if set(expect) - set(_KEYS):
            raise ExpectMismatch(f"unknown expect keys: {sorted(set(expect) - set(_KEYS))}")
        p = deal.params or {}
        actual = {
            "mechanism": deal.mechanism,
            "terms_hash": deal.terms_hash,
            "external_ref": deal.external_ref,
            "item": p.get("item"),
            "parties_count": len(deal.parties),
            "unit": p.get("unit"),
            "direction": p.get("direction"),
            "pick": p.get("pick"),
            "mode": p.get("mode"),
            "max_items": p.get("max_items"),
            "role": party.role if party else None,
            "min_commits": p.get("min_commits", 2 if deal.mechanism == "auction.v1" else len(deal.parties)),
        }
        for name, want in actual.items():
            if name in expect and (type(expect[name]) is not type(want) or expect[name] != want):
                raise ExpectMismatch(f"expect {name} mismatch")
        if "bound" in expect:
            eb, pb = expect["bound"], p.get("bound")
            if (eb is None) != ("bound" not in p) or (eb is not None and (type(eb) is not int or pb != eb)):
                raise ExpectMismatch("expect bound mismatch")
        if "candidates" in expect:
            src, cands = p.get("candidates") or [x.label for x in deal.parties], expect["candidates"]
            ok_cands = deal.mechanism == "flip.v1" and isinstance(cands, list) and all(isinstance(c, str) for c in cands)
            if not ok_cands or sorted(cands, key=str.encode) != sorted(src, key=str.encode):
                raise ExpectMismatch("expect candidates mismatch")
        if "min_reveal_ttl_s" in expect:
            m = expect["min_reveal_ttl_s"]
            if type(m) is not int or (deal.reveal_deadline - deal.commit_deadline) < m:
                raise ExpectMismatch("expect min_reveal_ttl_s mismatch")

    def _sleep(self, retry_after, deadline=None):
        delay = min(float(retry_after) if retry_after is not None and retry_after >= 0 else float(self._poll_s), 30.0)
        if deadline is not None:
            delay = min(delay, max(0.0, deadline - time.monotonic()))
        if delay > 0:
            time.sleep(delay)

    def _retry(self, fn, *, deadline=None, attempts=None, statuses=(429, 502, 503, 504)):
        n = 0
        while True:
            if n > 0 and deadline is not None and time.monotonic() >= deadline:
                raise TimeoutError("wait_certificate timed out")
            try:
                return fn()
            except RedealError as e:
                if e.status not in statuses or (attempts is not None and n + 1 >= attempts):
                    raise
                fb = min(0.5 * 2**n, 8.0) if attempts is not None else None
                self._sleep(e.retry_after if e.retry_after is not None and e.retry_after >= 0 else fb, deadline)
            except (TimeoutError, OSError):
                if attempts is not None and n + 1 >= attempts:
                    raise
                time.sleep(min(0.5 * 2**n, 8.0)) if attempts is not None else self._sleep(None, deadline)
            n += 1

    def commit_receipt(self, receipt):
        r = receipt
        path, body = f"/v1/deals/{_check_id(r.deal_id, 'd_')}/commit", {"commitment": r.commitment}
        return self._retry(lambda: self._request("POST", path, token=r.invite_token, body_obj=body), attempts=5)

    def seal(self, deal_id, invite_token, input, *, expect, salt=None):
        receipt = self.prepare_seal(deal_id, invite_token, input, expect=expect, salt=salt)
        self.commit_receipt(receipt)
        return receipt

    def reveal(self, deal_id, invite_token, input, salt):
        validate_salt(salt)
        if not isinstance(input, dict):
            raise ValueError("input must be an object")  # noqa: TRY004
        return self._request(
            "POST", f"/v1/deals/{_check_id(deal_id, 'd_')}/reveal", token=invite_token, body_obj={"input": input, "salt": salt}
        )

    def get_certificate(self, cert_id):
        value = self._request("GET", f"/v1/certificates/{_check_id(cert_id, 'c_')}")
        if not isinstance(value, dict):
            raise RedealError(500, "INTERNAL_ERROR", "bad cert")
        return value

    def status(self):
        return self._request("GET", "/v1/status")

    def wait_certificate(self, deal_id, token, *, receipt=None, auto_reveal=True, timeout_s=None):
        deadline, server_deadline, polled, recheck, rechecked = _deadline(timeout_s), None, False, False, False
        get_cert = lambda cid: self._retry(lambda: self.get_certificate(cid), deadline=deadline, statuses=(404, 429, 502, 503, 504))
        last_state = None
        while True:
            if polled and not recheck and deadline is not None and time.monotonic() >= deadline:
                raise TimeoutError("wait_certificate timed out")
            wait_args, t0 = {}, time.monotonic()
            if polled and last_state in ("OPEN", "COMMITTING", "REVEALING"):
                rem = (deadline - t0) if deadline is not None else 25.0
                if rem >= 1.5:
                    wait_args = {"after_state": last_state, "wait_s": min(25, max(1, int(rem)))}
            deal = self._retry(lambda wa=wait_args: self.get_deal(deal_id, token, **wa), deadline=deadline)
            elapsed, polled, recheck = time.monotonic() - t0, True, False
            if timeout_s is not None and server_deadline is None and type(deal.server_now) is int:
                server_deadline = deal.server_now + timeout_s
            if server_deadline is not None and type(deal.server_now) is int and deal.server_now > server_deadline:
                raise TimeoutError("wait_certificate timed out")
            party = deal.your_party()
            if receipt is not None:
                bad_id = receipt.deal_id != deal_id or receipt.invite_token != token
                if bad_id or deal.your_party_index is None or receipt.party_index != deal.your_party_index:
                    raise ValueError("receipt deal/token/party_index mismatch")
                if party is not None and party.did_not_bid:
                    raise ValueError("party did_not_bid: cannot reveal")
            check_terminal(deal.state)
            if deal.state in ("CERTIFIED", "VOID") and deal.cert_id:
                return get_cert(deal.cert_id)
            if deal.state == "REVEALING" and auto_reveal and party and not party.did_not_bid and not party.revealed:
                if receipt is None:
                    raise ValueError("receipt required for auto-reveal in REVEALING state")
                try:
                    res = self.reveal(deal_id, token, receipt.input, receipt.salt)
                    if isinstance(res, dict) and res.get("cert_id"):
                        return get_cert(res["cert_id"])
                except RedealError as e:
                    if e.code in ("DEAL_VOID", "DEAL_EXPIRED", "INVALID_STATE"):
                        recheck, rechecked = not rechecked, True
                    elif e.status not in (429, 502, 503, 504):
                        raise
                    else:
                        self._sleep(e.retry_after, deadline)
                    last_state = None
                    continue
                except (TimeoutError, OSError):
                    self._sleep(None, deadline)
                    last_state = None
                    continue
                last_state = deal.state
                continue
            prev_state, last_state = last_state, deal.state
            if not wait_args or (deal.state == prev_state and elapsed < 0.5):
                self._sleep(None, deadline)
