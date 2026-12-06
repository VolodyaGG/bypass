"""Registration, account boundaries and upgrading an existing auth database."""

import hashlib
import sqlite3
import time
from pathlib import Path

from httpx import ASGITransport, AsyncClient

from vpnforge.config import Settings
from vpnforge.local_auth import LocalAuth, _password_hash
from vpnforge.main import DeployJob, create_app


async def test_registration_and_job_isolation(tmp_path: Path) -> None:
    app = create_app(
        settings=Settings(
            data_dir=tmp_path,
            public_demo=True,
            public_host="demo.test",
            demo_password="test-reviewer-password",
        )
    )
    transport = ASGITransport(app=app)
    async with (
        AsyncClient(transport=transport, base_url="https://demo.test") as alice,
        AsyncClient(transport=transport, base_url="https://demo.test") as bob,
    ):
        assert 'href="/register"' in (await alice.get("/login")).text
        page = await alice.get("/register")
        assert 'name="confirmation"' in page.text
        assert 'action="/register"' in page.text
        fields = {"profile": "Alice", "password": "alice-password", "confirmation": "different"}
        response = await alice.post("/register", data=fields)
        assert response.status_code == 422
        assert 'action="/register"' in response.text
        fields["confirmation"] = fields["password"]
        assert (await alice.post("/register", data=fields)).status_code == 303
        assert 'data-profile="Alice"' in (await alice.get("/")).text
        assert (await bob.post("/register", data={**fields, "profile": "ALICE"})).status_code == 409
        assert (
            await bob.post("/login", data={"profile": "Alice", "password": "wrong-pass"})
        ).status_code == 401
        assert (await bob.post("/register", data={**fields, "profile": "Bob"})).status_code == 303
        assert 'data-profile="Bob"' in (await bob.get("/")).text
        job = DeployJob(job_id="a" * 32, owner="Alice")
        job.finish("success")
        app.state.ctx.jobs[job.job_id] = job
        assert (await bob.get(f"/api/deploy/stream/{job.job_id}")).status_code == 404
        assert (await bob.post(f"/api/deploy/cancel/{job.job_id}")).status_code == 404
        assert (await alice.get(f"/api/deploy/stream/{job.job_id}")).status_code == 200
        assert (
            await alice.post("/register", data=fields, headers={"Origin": "https://evil.test"})
        ).status_code == 403
        await alice.post("/logout")
        assert (await alice.get("/")).status_code == 303
        assert (await bob.get("/")).status_code == 200
        assert (
            await alice.post("/login", data={"profile": "ALICE", "password": "alice-password"})
        ).status_code == 303


def test_legacy_account_and_session_migration(tmp_path: Path) -> None:
    token = "a" * 43
    salt = b"migration-salt"
    with sqlite3.connect(tmp_path / "auth.sqlite3") as db:
        db.executescript("""
            CREATE TABLE account (id INTEGER PRIMARY KEY CHECK(id=1), profile TEXT,
                                  salt BLOB, password_hash BLOB);
            CREATE TABLE sessions (token_hash BLOB PRIMARY KEY, expires_at INTEGER);
        """)
        db.execute(
            "INSERT INTO account VALUES (1, ?, ?, ?)",
            ("Original", salt, _password_hash("original-password", salt)),
        )
        db.execute(
            "INSERT INTO sessions VALUES (?, ?)",
            (hashlib.sha256(token.encode()).digest(), int(time.time()) + 3600),
        )
    auth = LocalAuth(tmp_path)
    assert auth.profile_for(token) == "Original"
    assert auth.sign_in("original", "original-password") is not None
    assert auth.create_account("Blocked", "another-password") is None
    other = auth.register_account("Other", "another-password")
    assert other is not None and auth.profile_for(other) == "Other"
    assert LocalAuth(tmp_path).profile_for(token) == "Original"
