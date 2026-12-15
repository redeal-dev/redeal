"""Playwright browser E2E for /d/ and /c/ (requires a downloaded browser).

Run with: .venv/bin/python -m pytest tests/e2e/test_playwright.py -q
If Playwright browsers are unavailable in the environment this file
cannot execute; fail loudly rather than skipping quietly.
"""

import copy
import hashlib
import json
import os
import re
import sys

import pytest
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
sys.path.insert(0, os.path.abspath(os.path.join(_HERE, "..", "..", "python")))
from harness import CSP, Harness
from redeal import RedealClient, verify_certificate
from redeal.jcs import jcs_bytes
from test_e2e import LiveServer, pubkeys


@pytest.fixture()
def stack(tmp_path):
    backend = LiveServer(tmp_path / "pw.db").start()
    harness = Harness(backend.port).start()
    yield backend, RedealClient(backend.base), harness
    harness.stop()
    backend.stop()


def expect_text(page, text, timeout_s=30):
    page.wait_for_function(
        """(needle) => document.body && document.body.innerText
             && document.body.innerText.includes(needle)""",
        arg=text, timeout=timeout_s * 1000,
    )


def test_browser_portals_seal_restart_cert(stack, tmp_path):
    pw = pytest.importorskip("playwright.sync_api")
    backend, client, harness = stack
    deal = client.create_deal(
        "auction.v1", [{"label": "vendor_a"}, {"label": "vendor_b"}],
        {"direction": "reverse", "unit": "USD_CENTS", "bound": 500000},
        300, 300)
    invite0 = deal.parties[0].invite_token
    invite1 = deal.parties[1].invite_token
    errors = []

    with pw.sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        ctx = browser.new_context()
        page = ctx.new_page()
        page.on("console", lambda m: errors.append(m.text)
                if m.type == "error" else None)
        page.on("pageerror", lambda e: errors.append(str(e)))

        # Branch 4 -> seal with decimal preview (USD_CENTS scale 2).
        page.goto(f"{harness.base}/d/{deal.deal_id}#{invite0}")
        page.wait_for_selector("#amount-input")
        page.fill("#amount-input", "3800.00")
        expect_text(page, "Integer units: 380000")
        # Poll tick across 5-6s must preserve focus and input value.
        page.focus("#amount-input")
        page.wait_for_timeout(6200)
        active = page.evaluate("document.activeElement && document.activeElement.id")
        assert active == "amount-input", f"lost focus across poll tick: {active}"
        assert page.input_value("#amount-input") == "3800.00"
        page.get_by_role("button", name="Seal").click()
        page.wait_for_selector("#reveal-link")
        reveal_link = page.input_value("#reveal-link")
        assert "#r=" in reveal_link
        expect_text(page, "Contains your sealed offer")

        # F5 same-tab: sessionStorage preserves committed state.
        page.reload()
        page.wait_for_selector("#reveal-link")

        # Cross-tab recovery via the #r= secret link.
        page2 = ctx.new_page()
        page2.goto(reveal_link)
        expect_text(page2, "Your offer is sealed")
        page2.close()

        # Party 1 seals via SDK -> deal enters REVEALING.
        receipt1 = client.seal(
            deal.deal_id, invite1, {"bid": 420000},
            expect={"mechanism": "auction.v1", "direction": "reverse",
                    "unit": "USD_CENTS", "bound": 500000})

        # Tick 1: Branch 5 auto-reveal -> Branch 6.
        expect_text(page, "You have revealed")

        # Server restart wipes RAM: next tick must revert Branch 6 -> 5
        # and auto-re-reveal (sequential multi-tick liveness).
        backend.stop()
        backend2 = LiveServer(backend.db_path, port=backend.port).start()
        try:
            expect_text(page, "Your offer is sealed")
            expect_text(page, "You have revealed")

            # Party 1 reveals via SDK; party 0 browser polls to certified.
            client2 = RedealClient(backend2.base)
            client2.reveal(deal.deal_id, invite1,
                           receipt1.input, receipt1.salt)
            expect_text(page, "Deal certified")
            cert_id = client2.get_deal(
                deal.deal_id, deal.creator_token).cert_id
            page.goto(harness.base + "/c/" + cert_id)
            expect_text(page, "VERIFIED")
        finally:
            backend2.stop()
        browser.close()
    assert not errors


def test_browser_cert_page(stack):
    pw = pytest.importorskip("playwright.sync_api")
    _backend, client, harness = stack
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
    assert verify_certificate(cert, pubkeys=pubkeys(client)) is True

    with pw.sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        page = browser.new_page()
        errors = []
        page.on("console", lambda m: errors.append(m.text)
                if m.type == "error" else None)
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(f"{harness.base}/c/{cert['cert_id']}")
        pubkey = client.status()["current_pubkey"]
        expected_fp = hashlib.sha256(bytes.fromhex(pubkey.split(":")[1])).hexdigest()
        expect_text(page, "VERIFIED — signature valid (server-supplied key)")
        expect_text(page, "Key fetched from this server")
        expect_text(page, f"fingerprint: sha256:{expected_fp}")
        # Commitment checker on /c/{cert_id}: match & mismatch.
        page.fill("#checker-input", json.dumps(r0.input))
        page.fill("#checker-salt", r0.salt)
        page.get_by_role("button", name="Check commitment").click()
        expect_text(page, "Match.")
        page.fill("#checker-salt", "ff" * 32)
        page.get_by_role("button", name="Check commitment").click()
        expect_text(page, "Mismatch:")

        # Offline panel with a mutated cert must show INVALID.
        mutated = json.loads(json.dumps(cert))
        mutated["result"]["winner"] = "mallory"
        page.fill("#offline-cert", json.dumps(mutated))
        page.fill("#offline-pubkey", pubkey)
        page.locator("#offline-panel button", has_text="Verify").click()
        expect_text(page, "INVALID")

        # Offline panel: valid auction baseline + freshly signed impossible auction.v1 certs.
        key = MLDSA65PrivateKey.from_seed_bytes(bytes(range(32)))
        test_pubkey = "mldsa65:" + key.public_key().public_bytes_raw().hex()
        test_fp = hashlib.sha256(bytes.fromhex(test_pubkey.split(":")[1])).hexdigest()

        def sign_payload(payload):
            body = {k: v for k, v in payload.items() if k != "signature"}
            sig = key.sign(jcs_bytes(body), context=b"")
            return dict(body, signature="mldsa65:" + sig.hex())

        base_auction = {
            "cert_version": "2",
            "cert_id": "c_" + "12" * 32,
            "deal_id": "d_" + "34" * 32,
            "outcome": "COMPUTED",
            "mechanism": "auction.v1",
            "parties": [
                {"index": 0, "label": "alice", "commitment": "sha256:" + "aa" * 32},
                {"index": 1, "label": "bob", "commitment": "sha256:" + "bb" * 32},
            ],
            "result": {
                "method": "sealed_auction",
                "direction": "reverse",
                "outcome": "awarded",
                "winner": "alice",
                "winner_index": 0,
                "price": 400,
                "unit": "USD",
                "min_commits": 2,
                "bid_count": 2,
                "qualifying_count": 2,
                "bound": 500,
            },
            "properties": ["sealed_bidding"],
            "timing": {
                "created_at": 100,
                "commits_closed_at": 200,
                "reveals_closed_at": 300,
                "computed_at": 300,
            },
        }
        page.fill("#offline-pubkey", test_pubkey)
        page.fill("#offline-cert", json.dumps(sign_payload(base_auction)))
        page.locator("#offline-panel button", has_text="Verify").click()
        page.wait_for_function(
            "() => document.querySelector('#offline-banner')?.innerText === 'VERIFIED — signature valid'"
        )
        assert (
            f"Verified with supplied pubkey (fingerprint: sha256:{test_fp})."
            in page.locator("#offline-origin").inner_text()
        )

        bad_bound = copy.deepcopy(base_auction)
        bad_bound["result"]["price"] = 999999

        bad_no_award = copy.deepcopy(base_auction)
        bad_no_award["result"].pop("bound")
        bad_no_award["result"].update(
            outcome="no_award",
            winner=None,
            winner_index=None,
            price=None,
            qualifying_count=0,
        )

        bad_extra_key = copy.deepcopy(base_auction)
        bad_extra_key["result"]["extra"] = 1

        bad_unbounded = copy.deepcopy(base_auction)
        bad_unbounded["result"].pop("bound")
        bad_unbounded["result"]["qualifying_count"] = 1

        bad_void_active = copy.deepcopy(base_auction)
        bad_void_active["outcome"] = "VOID"
        bad_void_active["parties"] = [
            {"index": 0, "label": "alice", "did_not_bid": True},
            {"index": 1, "label": "bob", "commitment": "sha256:" + "bb" * 32},
        ]
        bad_void_active["result"] = None
        bad_void_active["void_flakers"] = [
            {"index": 1, "label": "bob", "commitment": "sha256:" + "bb" * 32}
        ]
        bad_void_active["properties"] = []
        bad_void_active["timing"].pop("reveals_closed_at")

        for bad_cert, reason in (
            (bad_bound, "awarded winner/price invalid"),
            (bad_no_award, "no_award invalid"),
            (bad_extra_key, "auction params invalid"),
            (bad_unbounded, "unbounded qualifying_count != bid_count"),
            (bad_void_active, "VOID active parties < 2"),
        ):
            page.fill("#offline-cert", json.dumps(sign_payload(bad_cert)))
            page.locator("#offline-panel button", has_text="Verify").click()
            page.wait_for_function(
                """(needle) => {
                    const el = document.querySelector('#offline-banner');
                    return Boolean(el && el.innerText.includes(needle));
                }""",
                arg=reason,
            )
            banner_text = page.locator("#offline-banner").inner_text()
            assert banner_text.startswith("INVALID — "), banner_text
            origin_text = page.locator("#offline-origin").inner_text()
            assert "certificate checks failed" in origin_text, origin_text
            assert "Verified with" not in origin_text, origin_text

        # Branch 0 gate + Branch 2 creator Cancel Deal + #remember wipe.
        d_cancel = client.create_deal(
            "auction.v1", [{"label": "a"}, {"label": "b"}],
            {"direction": "reverse", "unit": "USD"}, 300, 300)
        page.goto(f"{harness.base}/d/{d_cancel.deal_id}")
        page.wait_for_selector("#token-input")
        page.check("#remember")
        page.fill("#token-input", d_cancel.creator_token)
        page.get_by_role("button", name="Enter").click()
        expect_text(page, "Creator monitor")
        page.get_by_role("button", name="Cancel Deal").click()
        expect_text(page, "Deal cancelled")
        assert page.evaluate("localStorage.length") == 0
        browser.close()
    assert not errors


def _attach_err_listeners(page, errors):
    page.on("console", lambda m: errors.append(m.text)
            if m.type == "error" else None)
    page.on("pageerror", lambda e: errors.append(str(e)))


def test_browser_create_routing_and_validation(stack, tmp_path):
    pw = pytest.importorskip("playwright.sync_api")
    _backend, client, harness = stack
    errors = []

    with pw.sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        ctx = browser.new_context()
        page = ctx.new_page()
        _attach_err_listeners(page, errors)

        # Scenario 1: /d/, /d, /d/index.html enter Create-a-Deal mode.
        for path in ("/d/", "/d", "/d/index.html"):
            page.goto(f"{harness.base}{path}")
            page.wait_for_selector("#create-form")
            assert page.is_hidden("#remember-row")
            assert page.is_disabled("#remember")

        # Truncated secret fragment is stripped with warning and zero storage.
        page.goto(f"{harness.base}/d/#it_{'a' * 64}")
        page.wait_for_selector("#create-form")
        assert page.evaluate("location.hash") == ""
        expect_text(page, "missing a deal ID")
        assert page.evaluate("sessionStorage.length") == 0
        assert page.evaluate("localStorage.length") == 0

        # Existing deal URL keeps #remember visible.
        deal = client.create_deal(
            "auction.v1", [{"label": "a"}, {"label": "b"}],
            {"direction": "reverse", "unit": "USD"}, 300, 300)
        page.goto(f"{harness.base}/d/{deal.deal_id}")
        page.wait_for_selector("#token-input")
        assert page.is_visible("#remember-row")
        assert not page.is_disabled("#remember")

        # Scenario 2: client-side validation rejects invalid inputs (0 POSTs).
        page.goto(f"{harness.base}/d/")
        page.wait_for_selector("#create-form")
        deal_posts = []
        page.on("request", lambda r: deal_posts.append(r.url)
                if r.method == "POST" and "/v1/deals" in r.url else None)

        page.fill("#parties", "dup\ndup")
        page.click("#create-submit")
        expect_text(page, "Duplicate party label")

        page.fill("#parties", "vendor_a\nvendor_b")
        page.fill("#commit-ttl", "9")
        page.click("#create-submit")
        expect_text(page, "at least 10 seconds")

        page.fill("#commit-ttl", "7776000")
        page.fill("#reveal-ttl", "30")
        page.click("#create-submit")
        expect_text(page, "must not exceed 7776000")

        page.get_by_role("button", name="10m / 1h").click()
        page.fill("#unit", "USD")
        page.fill("#bound", "12.34")
        expect_text(page, "Invalid: no decimal part")
        page.click("#create-submit")
        expect_text(page, "Bound: no decimal part")

        page.fill("#bound", "")
        page.fill("#min-commits", "abc")
        page.click("#create-submit")
        expect_text(page, "Min commits must be an integer")
        assert not deal_posts

        # Scenario 3: dynamic bound label/preview + local terms file hashing.
        page.fill("#min-commits", "")
        page.fill("#unit", "USD_CENTS")
        page.fill("#bound", "5000.00")
        expect_text(page, "Max qualifying bid / bound")
        expect_text(page, "5000.00 USD_CENTS (500000)")
        page.select_option("#direction", "forward")
        expect_text(page, "Min qualifying bid / bound")
        page.fill("#unit", "USD")
        page.fill("#bound", "4611686018427387903")
        expect_text(page, "4611686018427387903 USD")

        terms_file = tmp_path / "terms.txt"
        terms_file.write_bytes(b"redeal-terms-v2")
        want_hash = "sha256:" + hashlib.sha256(b"redeal-terms-v2").hexdigest()
        page.locator("summary", has_text="Optional metadata").click()
        page.set_input_files("#terms-file", str(terms_file))
        expect_text(page, "SHA-256 computed locally.")
        assert page.input_value("#terms-hash") == want_hash
        browser.close()
    assert not errors


def test_browser_create_auction_roundtrip_and_mechanisms(stack):
    pw = pytest.importorskip("playwright.sync_api")
    _backend, client, harness = stack
    errors = []

    with pw.sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        ctx = browser.new_context()
        ctx.grant_permissions(["clipboard-read", "clipboard-write"])
        page = ctx.new_page()
        _attach_err_listeners(page, errors)

        # Scenario 4: full 2-tab auction.v1 round-trip from /d/.
        page.goto(f"{harness.base}/d/")
        page.wait_for_selector("#create-form")
        page.fill("#bound", "5000.00")
        page.fill("#min-commits", "2")
        page.fill("#item", "Q4 audit")
        page.locator("summary", has_text="Optional metadata").click()
        page.fill("#external-ref", "rfq-e2e")
        page.click("#create-submit")
        page.wait_for_selector("#creator-link")
        assert page.evaluate("localStorage.length") == 0
        assert page.evaluate("sessionStorage.length") == 0

        with page.expect_download() as dl_info:
            page.get_by_role("button", name="Download deal.json").click()
        dl_path = dl_info.value.path()
        with open(dl_path, encoding="utf-8") as fh:
            dl_obj = json.loads(fh.read())
        assert dl_obj["mechanism"] == "auction.v1"
        assert dl_obj["params"]["bound"] == 500000
        assert dl_obj["params"]["min_commits"] == 2
        assert dl_obj["external_ref"] == "rfq-e2e"
        assert len(dl_obj["parties"]) == 2

        # Copy button feedback + clipboard content.
        page.locator("#creator-link ~ .row-actions button").click()
        expect_text(page, "Copied.")
        creator_url = page.input_value("#creator-link")
        assert page.evaluate("navigator.clipboard.readText()") == creator_url

        party0_url = page.input_value("#party-link-0")
        party1_url = page.input_value("#party-link-1")

        # Open creator monitor and both party invite links in separate tabs.
        c_page = ctx.new_page()
        _attach_err_listeners(c_page, errors)
        c_page.goto(creator_url)
        expect_text(c_page, "Creator monitor")
        assert c_page.title() == "Creator monitor \u2014 Redeal"

        p0 = ctx.new_page()
        _attach_err_listeners(p0, errors)
        p0.goto(party0_url)
        p0.wait_for_selector("#amount-input")
        expect_text(p0, "Your party: vendor_a")
        expect_text(p0, "#0, vendor_a (you)")
        assert p0.title() == "vendor_a \u2014 Redeal"

        p1 = ctx.new_page()
        _attach_err_listeners(p1, errors)
        p1.goto(party1_url)
        p1.wait_for_selector("#amount-input")
        expect_text(p1, "Your party: vendor_b")
        expect_text(p1, "#1, vendor_b (you)")
        assert p1.title() == "vendor_b \u2014 Redeal"

        p0.fill("#amount-input", "3800.00")
        p0.get_by_role("button", name="Seal").click()
        p0.wait_for_selector("#reveal-link")

        p1.fill("#amount-input", "4200.00")
        p1.get_by_role("button", name="Seal").click()
        expect_text(p1, "Deal certified")
        expect_text(p0, "Deal certified")
        expect_text(c_page, "Deal certified")

        cert_href = p0.locator("a", has_text="View certificate").get_attribute("href")
        p0.goto(harness.base + cert_href)
        expect_text(p0, "VERIFIED")
        c_page.close()
        p0.close()
        p1.close()

        # 2-step Create another deal flow.
        page.get_by_role("button", name="Create another deal").click()
        page.get_by_role("button", name="Keep links").click()
        assert page.is_visible("#creator-link")
        page.get_by_role("button", name="Create another deal").click()
        page.get_by_role("button", name="Confirm new deal").click()
        page.wait_for_selector("#create-form")
        assert page.evaluate("localStorage.length") == 0
        assert page.evaluate("sessionStorage.length") == 0

        # Scenario 5: settle.v1, flip.v1, and 2^62 - 1 BigInt round-trip.
        page.select_option("#mechanism", "settle.v1")
        page.fill("#buyer-label", "acme")
        page.fill("#seller-label", "globex")
        page.click("#create-submit")
        page.wait_for_selector("#party-link-0")
        expect_text(page, "#0 acme (buyer)")
        expect_text(page, "#1 globex (seller)")
        s_creator = page.input_value("#creator-link")
        s_did, s_ct = s_creator.split("/d/")[1].split("#")
        s_deal = client.get_deal(s_did, s_ct)
        assert s_deal.mechanism == "settle.v1"
        assert s_deal.params["unit"] == "USD_CENTS"
        assert [p.role for p in s_deal.parties] == ["buyer", "seller"]
        s_p0 = ctx.new_page()
        _attach_err_listeners(s_p0, errors)
        s_p0.goto(page.input_value("#party-link-0"))
        s_p0.wait_for_selector("#amount-input")
        expect_text(s_p0, "Your party: acme")
        expect_text(s_p0, "Your role: buyer")
        expect_text(s_p0, "Your bound (USD_CENTS)")
        s_p0.fill("#amount-input", "150.00")
        expect_text(s_p0, "150.00 USD_CENTS (15000)")
        s_p0.close()

        page.get_by_role("button", name="Create another deal").click()
        page.get_by_role("button", name="Confirm new deal").click()
        page.wait_for_selector("#create-form")

        page.select_option("#mechanism", "flip.v1")
        page.fill("#candidates", "heads\ntails\nedge")
        page.fill("#pick", "2")
        page.click("#create-submit")
        page.wait_for_selector("#party-link-0")
        expect_text(page, "Mechanism: flip.v1")
        f_creator = page.input_value("#creator-link")
        f_did, f_ct = f_creator.split("/d/")[1].split("#")
        f_deal = client.get_deal(f_did, f_ct)
        assert f_deal.mechanism == "flip.v1"
        assert f_deal.params["candidates"] == ["edge", "heads", "tails"]
        assert f_deal.params["pick"] == 2

        page.get_by_role("button", name="Create another deal").click()
        page.get_by_role("button", name="Confirm new deal").click()
        page.wait_for_selector("#create-form")

        page.fill("#unit", "USD")
        page.fill("#bound", "4611686018427387903")
        page.click("#create-submit")
        page.wait_for_selector("#party-link-0")
        big_p0 = page.input_value("#party-link-0")
        big_p1 = page.input_value("#party-link-1")

        t0 = ctx.new_page()
        _attach_err_listeners(t0, errors)
        t0.goto(big_p0)
        t0.wait_for_selector("#amount-input")
        expect_text(t0, "4611686018427387903 USD")
        t0.fill("#amount-input", "4611686018427387903")
        t0.get_by_role("button", name="Seal").click()
        t0.wait_for_selector("#reveal-link")

        t1 = ctx.new_page()
        _attach_err_listeners(t1, errors)
        t1.goto(big_p1)
        t1.wait_for_selector("#amount-input")
        t1.fill("#amount-input", "4611686018427387900")
        t1.get_by_role("button", name="Seal").click()
        expect_text(t1, "Deal certified")
        cert_id = t1.locator("a", has_text="View certificate").get_attribute("href")
        t1.goto(harness.base + cert_id)
        expect_text(t1, "VERIFIED")
        cert_raw = client.get_certificate(cert_id.split("/")[-1])
        assert cert_raw["result"]["bound"] == 4611686018427387903
        assert cert_raw["result"]["price"] == 4611686018427387900
        t0.close()
        t1.close()
        browser.close()
    assert not errors


def test_browser_homepage_smoke(stack):
    pw = pytest.importorskip("playwright.sync_api")
    _backend, _client, harness = stack
    errors = []
    bad_responses = []

    pubkey_path = os.path.abspath(
        os.path.join(_HERE, "..", "..", "docs", "redeal.dev.pubkey")
    )
    with open(pubkey_path, encoding="utf-8") as fh:
        raw_pk = fh.read().strip()
    assert raw_pk.startswith("mldsa65:")
    want_fp = "sha256:" + hashlib.sha256(bytes.fromhex(raw_pk[8:])).hexdigest()

    with pw.sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        page = browser.new_page()
        _attach_err_listeners(page, errors)
        page.on(
            "response",
            lambda r: bad_responses.append((r.status, r.url))
            if r.status >= 400 and not r.url.endswith("/favicon.ico")
            else None,
        )

        resp = page.goto(f"{harness.base}/")
        assert resp is not None and resp.status == 200
        assert resp.header_value("content-security-policy") == CSP
        meta_csp = page.locator(
            'meta[http-equiv="Content-Security-Policy"]'
        ).get_attribute("content")
        assert meta_csp == CSP.replace("frame-ancestors 'none'; ", "")

        banned = (
            "script, style, [style], img, iframe, object, embed, "
            'a[rel*="prefetch"], a[rel*="prerender"], '
            'link[rel*="prefetch"], link[rel*="prerender"]'
        )
        assert page.locator(banned).count() == 0

        for asset, ctype_prefix in (
            ("/style.css", "text/css"),
            ("/skill.md", "text/markdown"),
            ("/openapi.json", "application/json"),
            ("/robots.txt", "text/plain"),
            ("/sitemap.xml", "application/xml"),
            ("/llms.txt", "text/plain"),
        ):
            asset_resp = page.request.get(f"{harness.base}{asset}")
            assert asset_resp.status == 200, asset
            ctype = asset_resp.headers.get("content-type") or ""
            assert ctype.startswith(ctype_prefix), f"{asset}: {ctype}"

        assert page.request.get(f"{harness.base}/nonexistent-discovery-check").status == 404
        for bare, dest in (("/d", "/d/"), ("/c", "/c/"), ("/index.html", "/")):
            redir = page.request.get(f"{harness.base}{bare}", max_redirects=0)
            assert redir.status == 301, bare
            assert redir.headers.get("location") == dest
        for portal in ("/d/", "/c/"):
            p_resp = page.request.get(f"{harness.base}{portal}")
            assert p_resp.status == 200
            assert p_resp.headers.get("x-robots-tag") == "noindex, nofollow"

        llms_link = page.locator('footer a[href="/llms.txt"]')
        assert llms_link.count() == 1
        assert llms_link.inner_text().strip() == "llms.txt"

        assert page.locator("body > header").count() == 1
        assert page.locator("body > main").count() == 1
        assert page.locator("body > footer").count() == 1
        assert page.locator("main header, main footer").count() == 0

        fig = page.locator("figure.terminal")
        assert fig.count() == 1
        cap = fig.locator("figcaption#terminal-title.terminal-bar")
        assert cap.count() == 1 and cap.get_attribute("aria-hidden") is None
        term_pre = fig.locator(
            'pre.terminal-body[tabindex="0"][role="region"][aria-labelledby="terminal-title"]'
        )
        assert term_pre.count() == 1

        term_links = fig.locator('a.t-cert[href^="/c/c_"]')
        assert term_links.count() == 6
        term_cids = []
        for i in range(term_links.count()):
            cid = (term_links.nth(i).get_attribute("href") or "")[3:]
            if cid not in term_cids:
                term_cids.append(cid)
        assert len(term_cids) == 3
        demo_cid = term_cids[0]

        cert_links = page.locator('a[href^="/c/c_"]')
        assert cert_links.count() >= 8
        cert_ids = set()
        for i in range(cert_links.count()):
            link = cert_links.nth(i)
            href = link.get_attribute("href")
            assert re.fullmatch(r"/c/c_[0-9a-f]{64}", href or "")
            assert link.get_attribute("rel") == "nofollow"
            cid = href[3:]
            cert_ids.add(cid)
            label = link.inner_text().strip()
            if label.startswith("/c/c_"):
                prefix = label.removeprefix("/c/").rstrip("\u2026")
                assert cid.startswith(prefix)
            elif label.startswith("https://redeal.dev/c/c_"):
                assert label == f"https://redeal.dev{href}"
            elif label.startswith("c_"):
                prefix = label.rstrip(".\u2026")
                assert cid.startswith(prefix)
        assert cert_ids == set(term_cids)

        hero_href = page.locator("header .cta-secondary").get_attribute("href")
        try_href = page.locator('main ol a[href^="/c/c_"]').first.get_attribute("href")
        assert hero_href == f"/c/{demo_cid}"
        assert try_href == f"/c/{demo_cid}"

        cli_text = "\n".join(page.locator("pre code").all_inner_texts())
        m = re.search(r"uvx redeal cert (c_[0-9a-f]{64})", cli_text)
        assert m is not None and m.group(1) == demo_cid

        body_text = page.inner_text("body")
        fps = re.findall(r"sha256:[0-9a-f]{64}", body_text)
        assert len(fps) >= 5
        assert all(fp == want_fp for fp in fps)
        for bad_pat in (
            r"(?:ct|it|d)_[0-9a-f]{64}",
            r"(?<![A-Za-z0-9])sk-",
            r"/Users/",
            r"/home/",
            r"127\.0\.0\.1",
            r"localhost",
            r"::1",
            r"\x1b",
        ):
            assert not re.search(bad_pat, body_text), f"matched {bad_pat}"

        pres = page.locator("pre")
        assert pres.count() >= 4
        for i in range(pres.count()):
            assert pres.nth(i).get_attribute("tabindex") == "0"

        page.set_viewport_size({"width": 320, "height": 800})
        assert page.evaluate(
            """() => {
                const fig = document.querySelector('figure.terminal');
                const pre = document.querySelector('pre.terminal-body');
                const rect = fig.getBoundingClientRect();
                return document.documentElement.scrollWidth
                    <= document.documentElement.clientWidth
                    && rect.left >= 0 && rect.right <= 320
                    && pre.scrollWidth > pre.clientWidth;
            }"""
        )

        page.set_viewport_size({"width": 1280, "height": 800})
        page.locator(".cta").click()
        page.wait_for_selector("#create-form")
        assert page.url.endswith("/d/")

        page.goto(f"{harness.base}/")
        page.locator('nav a[href="/c/"]').click()
        page.wait_for_selector("#offline-panel")
        assert page.url.endswith("/c/")

        browser.close()
    assert not bad_responses
    assert not errors
