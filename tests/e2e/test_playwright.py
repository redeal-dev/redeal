"""Playwright browser E2E for /d/ and /c/ (requires a downloaded browser).

Run with: .venv/bin/python -m pytest tests/e2e/test_playwright.py -q
If Playwright browsers are unavailable in the environment this file
cannot execute; fail loudly rather than skipping quietly.
"""

import json
import os
import sys

import pytest

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
sys.path.insert(0, os.path.abspath(os.path.join(_HERE, "..", "..", "python")))
from harness import Harness
from redeal import RedealClient, verify_certificate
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
        expect_text(page, "VERIFIED")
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
        page.fill("#offline-pubkey", client.status()["current_pubkey"])
        page.locator("#offline-panel button", has_text="Verify").click()
        expect_text(page, "INVALID")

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
