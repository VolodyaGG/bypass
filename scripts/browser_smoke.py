"""Check registration and the complete demo in two fresh browser sessions.

Install playwright and its Chromium browser before running this script.
BYPASS_URL selects the deployment; no shared profile password is needed.
"""

import json
import os
import secrets

from playwright.sync_api import expect, sync_playwright

base = os.environ.get("BYPASS_URL", "http://127.0.0.1:18000").rstrip("/")

with sync_playwright() as playwright:
    options = {"headless": True}
    if executable := os.environ.get("PLAYWRIGHT_CHROMIUM_EXECUTABLE"):
        options["executable_path"] = executable
    browser = playwright.chromium.launch(**options)
    first = browser.new_context()
    second = browser.new_context()
    page = first.new_page()
    other = second.new_page()
    password = secrets.token_urlsafe(18)
    profile = "smoke-" + secrets.token_hex(6)
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))

    def register(target, name):
        target.goto(base + "/login", timeout=180000)
        target.get_by_role("link", name="Зарегистрироваться", exact=True).click()
        target.locator("#profile").fill(name)
        target.locator("#password").fill(password)
        target.locator("#confirmation").fill(password)
        target.get_by_role("button", name="Создать профиль").click()
        expect(target.locator("#app")).to_have_attribute("data-profile", name)

    register(page, profile)
    register(other, profile + "-other")
    hosted = page.locator("#app").get_attribute("data-hosted") == "true"
    assert first.request.post(base + "/api/deploy", form={"payload": "{}"}).status == (
        422 if hosted else 403
    )
    assert (
        first.request.post(
            base + "/api/deploy/demo",
            form={"payload": json.dumps({"ip": "", "protocols": {"hysteria2": True}})},
        ).status
        == 422
    )
    page.locator("#demo-fill-btn").click()
    with page.expect_response(
        lambda response: response.url == base + "/api/deploy/demo"
    ) as pending:
        page.get_by_role("button", name="Запустить демо").click()
    job = pending.value.json()["job_id"]
    for suffix in ["stream/", "cancel/"]:
        response = (
            second.request.get(base + "/api/deploy/" + suffix + job)
            if suffix == "stream/"
            else second.request.post(base + "/api/deploy/" + suffix + job)
        )
        assert response.status == 404
    expect(page.locator("#deploy-status")).to_have_text("Симуляция завершена", timeout=360000)
    journal = page.locator("#deploy-journal").inner_text()
    assert "idempotence" in journal and "verify" in journal
    page.reload()
    expect(page.locator("#vps-ip")).to_have_value("203.0.113.10")
    expect(page.locator("#last-demo-result")).to_contain_text("Симуляция завершена")
    other.reload()
    expect(other.locator("#vps-ip")).to_have_value("")
    expect(other.locator("#last-demo-result")).to_be_hidden()
    page.get_by_role("button", name="Выйти", exact=True).click()
    expect(page.locator("#profile")).to_be_visible()
    page.locator("#profile").fill(profile)
    page.locator("#password").fill(password)
    page.get_by_role("button", name="Войти", exact=True).click()
    expect(page.locator("#last-demo-result")).to_contain_text("Симуляция завершена")
    if hosted:
        expect(page.locator("#vps-known-hosts")).to_have_count(0)
        trust_calls = {"inspect": 0, "confirm": 0}

        def inspect_mock(route):
            trust_calls["inspect"] += 1
            route.fulfill(
                json={
                    "needs_confirmation": trust_calls["confirm"] == 0,
                    "changed": False,
                    "fingerprint": "SHA256:smoke-test-public-key",
                    "previous_fingerprint": None,
                    "token": "mock-proof",
                }
            )

        def confirm_mock(route):
            trust_calls["confirm"] += 1
            route.fulfill(json={"ok": True})

        page.route("**/api/ssh/inspect", inspect_mock)
        page.route("**/api/ssh/confirm", confirm_mock)
        for accept in [False, True]:
            page.evaluate("window.trustCheck = ensureSshTrust({ip:'1.2.3.4',ssh_port:22}); void 0")
            expect(page.locator("#ssh-trust-dialog")).to_be_visible()
            page.locator(
                '#ssh-trust-dialog button[value="' + ("trust" if accept else "cancel") + '"]'
            ).click()
            assert page.evaluate("window.trustCheck") is accept
        assert page.evaluate("ensureSshTrust({ip:'1.2.3.4',ssh_port:22})") is True
        expect(page.locator("#ssh-trust-dialog")).not_to_be_visible()
        assert trust_calls == {"inspect": 3, "confirm": 1}
        page.unroute("**/api/ssh/inspect")
        page.unroute("**/api/ssh/confirm")
    assert not errors, errors
    first.close()
    second.close()
    browser.close()
print("Browser smoke passed: registration, isolation, Molecule, SSE, refresh, logout and login")
