"""Exercise the PostgreSQL backend against a separate, disposable test database."""

import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import psycopg
import pytest
from httpx import ASGITransport, AsyncClient

from vpnforge.config import Settings
from vpnforge.main import create_app
from vpnforge.postgres_auth import AuthDatabaseUnavailable, PostgresAuth


@pytest.fixture()
def pg_auth() -> PostgresAuth:
    url = os.environ.get("BYPASS_TEST_DATABASE_URL")
    if not url:
        pytest.skip("Set BYPASS_TEST_DATABASE_URL to an isolated test database")
    auth = PostgresAuth(url)
    with auth._connect() as db:
        db.execute("TRUNCATE bypass_accounts, bypass_sessions RESTART IDENTITY CASCADE")
    return auth


def test_accounts_sessions_and_reconnect(pg_auth: PostgresAuth) -> None:
    first = pg_auth.register_account("First", "first-test-password")
    second = pg_auth.register_account("Second", "second-test-password")
    assert first and second and pg_auth.configured()
    assert pg_auth.register_account("FIRST", "duplicate-password") is None
    assert pg_auth.create_account("Blocked", "another-password") is None
    assert pg_auth.sign_in("First", "incorrect-password") is None
    assert pg_auth.sign_in("Unknown", "first-test-password") is None
    assert pg_auth.profile_for("invalid") is None
    restarted = PostgresAuth(os.environ["BYPASS_TEST_DATABASE_URL"])
    assert restarted.profile_for(first) == "First"
    token = restarted.sign_in("FIRST", "first-test-password")
    assert token and restarted.profile_for(token) == "First"
    restarted.sign_out(first)
    assert pg_auth.profile_for(first) is None
    assert pg_auth.profile_for(second) == "Second"
    with pg_auth._connect() as db:
        db.execute("UPDATE bypass_sessions SET expires_at=0")
    assert pg_auth.profile_for(second) is None


def test_concurrent_duplicate_registration(pg_auth: PostgresAuth) -> None:
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(
            pool.map(lambda _: pg_auth.register_account("Same", "test-password"), range(2))
        )
    assert sum(token is not None for token in results) == 1


async def test_profile_survives_app_restart_with_empty_local_directory(
    pg_auth: PostgresAuth, tmp_path: Path
) -> None:
    url = os.environ["BYPASS_TEST_DATABASE_URL"]
    common = {
        "public_demo": True,
        "public_host": "demo.test",
        "demo_password": "reviewer-test-password",
    }
    original = create_app(settings=Settings(data_dir=tmp_path / "old", database_url=url, **common))
    async with AsyncClient(
        transport=ASGITransport(app=original), base_url="https://demo.test"
    ) as c:
        response = await c.post(
            "/register",
            data={
                "profile": "Persisted",
                "password": "persistent-password",
                "confirmation": "persistent-password",
            },
        )
        assert response.status_code == 303
        assert not (tmp_path / "old" / "auth" / "auth.sqlite3").exists()
        cookies = c.cookies
    restarted = create_app(settings=Settings(data_dir=tmp_path / "new", database_url=url, **common))
    async with AsyncClient(
        transport=ASGITransport(app=restarted), base_url="https://demo.test", cookies=cookies
    ) as c:
        assert 'data-profile="Persisted"' in (await c.get("/")).text
        await c.post("/logout")
        assert (
            await c.post("/login", data={"profile": "Persisted", "password": "persistent-password"})
        ).status_code == 303
        c.cookies.clear()
        page = await c.get("/register")
        assert "Профили сохраняются в постоянной базе" in page.text
        assert "Профили могут удалиться" not in page.text


def test_database_failures_redact_provider_details(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*args, **kwargs):
        assert kwargs["sslmode"] == "verify-full"
        raise psycopg.OperationalError("sensitive-provider-detail")

    monkeypatch.setattr(psycopg, "connect", fail)
    with pytest.raises(AuthDatabaseUnavailable) as error:
        PostgresAuth("postgresql://test:password@db.example.test/database")
    assert "sensitive-provider-detail" not in str(error.value)


def test_required_database_never_falls_back_to_empty_sqlite(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="DATABASE_URL is required"):
        create_app(settings=Settings(data_dir=tmp_path, require_database=True, database_url=""))
    assert not (tmp_path / "auth").exists()
