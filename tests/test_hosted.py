"""Hosted storage and execution safety; never connects to a real VPS."""

from __future__ import annotations

import json
import os
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from httpx import ASGITransport, AsyncClient

from vpnforge.client_manager import ClientManager
from vpnforge.config import Settings
from vpnforge.hosted_security import reject_templates, validate_connection
from vpnforge.main import create_app
from vpnforge.models import DeployRequest, ProtocolFlags, Secrets
from vpnforge.platform_store import LeaseLost, PlatformBusy, PlatformStore
from vpnforge.postgres_auth import PostgresAuth
from vpnforge.secrets_store import SecretsInvalid, SecretsNotFound


@pytest.fixture()
def platform() -> PlatformStore:
    url = os.environ.get("BYPASS_TEST_DATABASE_URL")
    if not url:
        pytest.skip("Requires an isolated PostgreSQL test database")
    auth = PostgresAuth(url)
    with auth._connect() as db:
        db.execute("TRUNCATE bypass_accounts RESTART IDENTITY CASCADE")
    assert auth.register_account("Alice", "alice-test-password")
    assert auth.register_account("Bob", "bob-test-password")
    return PlatformStore(auth, Fernet.generate_key().decode())


def test_cipher_binding() -> None:
    platform = PlatformStore(None, Fernet.generate_key().decode())  # type: ignore[arg-type]
    encrypted = platform.seal("Alice", "server", {"password": "hidden"})
    assert b"hidden" not in encrypted
    assert platform.unseal("ALICE", "server", encrypted) == {"password": "hidden"}
    for owner, resource in [("Bob", "server"), ("Alice", "other")]:
        with pytest.raises(SecretsInvalid):
            platform.unseal(owner, resource, encrypted)
    with pytest.raises(SecretsInvalid):
        platform.unseal("Alice", "server", b"broken")


def test_owned_servers_clients_rotation_and_restart(platform: PlatformStore) -> None:
    store = platform.scoped("Alice")
    store.save(Secrets(ip="1.2.3.4", protocols=ProtocolFlags(vless_reality=True)))
    manager = ClientManager(store)
    client = manager.add_client("1.2.3.4", "phone")
    assert platform.scoped("Bob").list_ips() == []
    with pytest.raises(SecretsNotFound):
        platform.scoped("Bob").load("1.2.3.4")
    assert platform.subscription(client.sub_token) is not None
    old_token = client.sub_token
    manager.rotate_all("1.2.3.4")
    assert platform.subscription(old_token) is None
    rotated = store.load("1.2.3.4").clients[0]
    assert platform.subscription(rotated.sub_token) is not None
    manager.disable_client("1.2.3.4", rotated.id)
    assert platform.subscription(rotated.sub_token) is None
    assert platform.scoped("alice").load("1.2.3.4").clients[0].disabled
    with platform.database._connect() as db:
        payload = bytes(db.execute("SELECT payload FROM bypass_servers").fetchone()[0])
        assert rotated.sub_token.encode() not in payload
        assert b'"clients"' not in payload


def test_concurrent_client_updates_are_atomic(platform: PlatformStore) -> None:
    platform.scoped("Alice").save(Secrets(ip="1.2.3.4"))

    def add(label: str) -> None:
        ClientManager(platform.scoped("Alice")).add_client("1.2.3.4", label)

    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(add, ["one", "two"]))
    assert len(platform.scoped("Alice").load("1.2.3.4").clients) == 2


def test_jobs_ownership_exclusion_and_expired_lease(platform: PlatformStore) -> None:
    job_id = uuid.uuid4().hex
    platform.claim("Alice", job_id, "real", "1.2.3.4", "worker")
    with pytest.raises(PlatformBusy):
        platform.claim("Bob", uuid.uuid4().hex, "demo", "5.6.7.8", "other")
    assert platform.job("Bob", job_id) is None
    assert platform.jobs("Bob") == []
    with pytest.raises(PlatformBusy):
        platform.scoped("Alice").save(Secrets(ip="1.2.3.4"))
    platform.scoped("Alice", job_id).save(Secrets(ip="1.2.3.4"))
    event = {"id": "1", "event": "log", "data": json.dumps({"line": "Started"})}
    platform.flush("Alice", job_id, "worker", "running", [event], None)
    assert platform.job("Alice", job_id)["events"] == [event]
    assert platform.job("Alice", job_id, 1)["events"] == []
    with platform.database._connect() as db:
        db.execute("UPDATE bypass_jobs SET lease_until=CURRENT_TIMESTAMP-INTERVAL '1 second'")
    record = platform.job("Alice", job_id)
    assert record["status"] == "interrupted"
    assert record["events"][-1]["event"] == "done"
    with pytest.raises(LeaseLost):
        platform.flush("Alice", job_id, "worker", "success", [], None)
    platform.claim("Bob", uuid.uuid4().hex, "demo", "5.6.7.8", "new")


def connection(ip: str = "1.2.3.4", **kwargs: object) -> DeployRequest:
    return DeployRequest.model_validate(
        {"ip": ip, "protocols": {"vless_reality": True}, "ssh_password": "test-password", **kwargs}
    )


def host_key(ip: str = "1.2.3.4") -> str:
    public = (
        ed25519.Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
    )
    return ip + " " + public.decode()


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "224.0.0.1"])
def test_private_targets_rejected(ip: str) -> None:
    with pytest.raises(ValueError):
        validate_connection(connection(ip), None, host_key(ip))


def test_credentials_paths_pinning_and_templates() -> None:
    validate_connection(connection(), None, host_key())
    for req, key, pin in [
        (connection(ssh_private_key_path="/etc/passwd"), None, host_key()),
        (connection(ssh_user="root ansible_connection=local"), None, host_key()),
        (connection(), b"invalid-key", host_key()),
        (connection(), None, host_key("5.6.7.8")),
        (connection(), None, ""),
    ]:
        with pytest.raises(ValueError):
            validate_connection(req, key, pin)
    with pytest.raises(ValueError):
        reject_templates({"nested": ["{{ lookup('env','SECRET') }}"]})


def test_hosted_fails_closed_without_database(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="requires PostgreSQL"):
        create_app(settings=Settings(data_dir=tmp_path, hosted=True))


async def test_hosted_registration_and_private_apis(
    platform: PlatformStore, tmp_path: Path
) -> None:
    settings = Settings(
        data_dir=tmp_path,
        hosted=True,
        public_host="hosted.test",
        database_url=os.environ["BYPASS_TEST_DATABASE_URL"],
        secrets_encryption_key=Fernet.generate_key().decode(),
    )
    app = create_app(settings=settings)
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="https://hosted.test"
    ) as client:
        assert (await client.get("/api/servers")).status_code == 401
        assert (
            await client.post(
                "/login", data={"profile": "Alice", "password": "alice-test-password"}
            )
        ).status_code == 303
        assert 'data-hosted="true"' in (await client.get("/")).text
        assert (await client.post("/api/deploy", data={"payload": "{}"})).status_code == 422
        assert (
            await client.post(
                "/api/deploy", data={"payload": connection("127.0.0.1").model_dump_json()}
            )
        ).status_code == 422
        assert (await client.get("/api/jobs")).json() == []
        assert (await client.get("/api/servers")).json() == []


async def test_worker_stops_on_lease_loss_and_persists_cancel(tmp_path: Path) -> None:
    import asyncio
    from types import SimpleNamespace

    from vpnforge.ansible_runner import AnsibleRunner
    from vpnforge.main import AppContext, DeployJob, _managed_job
    from vpnforge.secrets_store import SecretsStore

    class Persistence:
        def __init__(self):
            self.failed = False
            self.writes: list[str] = []

        def flush(self, owner, job_id, worker, status, events, error):
            if self.failed:
                raise LeaseLost("lost")
            self.writes.append(status)

    persistence = Persistence()
    ctx = AppContext(
        Settings(data_dir=tmp_path),
        SecretsStore(tmp_path),
        SimpleNamespace(),
        AnsibleRunner(tmp_path),
        lambda _: None,
    )
    ctx.platform = persistence  # type: ignore[assignment]
    job = DeployJob("first", owner="Alice")

    async def successful() -> None:
        job.emit("log", "Started")
        job.finish("success")

    await _managed_job(ctx, job, successful)
    assert persistence.writes[-1] == "success"

    stopped = asyncio.Event()
    started = asyncio.Event()

    async def ongoing() -> None:
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            stopped.set()

    persistence.failed = True
    interrupted = DeployJob("second", owner="Alice")
    await _managed_job(ctx, interrupted, ongoing)
    assert stopped.is_set()
    assert interrupted.status == "interrupted"
    persistence.failed = False
    stopped.clear()
    started.clear()
    cancelled = DeployJob("third", owner="Alice")
    task = asyncio.create_task(_managed_job(ctx, cancelled, ongoing))
    await started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert stopped.is_set() and persistence.writes[-1] == "cancelled"


def test_hosted_runner_excludes_cloud_credentials(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vpnforge.ansible_runner import AnsibleRunner

    monkeypatch.setenv("DATABASE_URL", "must-not-reach-child")
    monkeypatch.setenv("RENDER_API_KEY", "must-not-reach-child")
    monkeypatch.setenv("VPNFORGE_SECRETS_ENCRYPTION_KEY", "must-not-reach-child")
    env = AnsibleRunner(tmp_path, hosted=True)._build_env()
    assert not {"DATABASE_URL", "RENDER_API_KEY", "VPNFORGE_SECRETS_ENCRYPTION_KEY"} & env.keys()
    assert env["ANSIBLE_FORKS"] == "1"
    assert env["ANSIBLE_HOST_KEY_CHECKING"] == "True"


def test_saved_host_keys_are_owned_port_scoped_and_compare_on_change(
    platform: PlatformStore,
) -> None:
    from vpnforge.ssh_trust import HostKeyConflict

    first, replacement = host_key(), host_key()
    assert platform.host_key("Alice", "1.2.3.4", 22) is None
    platform.trust_host_key("Alice", "1.2.3.4", 22, first, None)
    assert platform.host_key("alice", "1.2.3.4", 22) == first
    assert platform.host_key("Bob", "1.2.3.4", 22) is None
    assert platform.host_key("Alice", "1.2.3.4", 2222) is None
    with pytest.raises(HostKeyConflict):
        platform.trust_host_key("Alice", "1.2.3.4", 22, replacement, None)
    platform.trust_host_key("Alice", "1.2.3.4", 22, replacement, first)
    assert platform.host_key("Alice", "1.2.3.4", 22) == replacement


async def test_host_key_confirmation_is_signed_and_account_scoped(
    platform: PlatformStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from cryptography.fernet import InvalidToken

    from vpnforge import ssh_trust

    settings = Settings(
        data_dir=tmp_path,
        hosted=True,
        public_host="hosted.test",
        database_url=os.environ["BYPASS_TEST_DATABASE_URL"],
        secrets_encryption_key=Fernet.generate_key().decode(),
    )
    app = create_app(settings=settings)
    current = [host_key()]

    async def scan(ip, port):
        assert ip == "1.2.3.4" and port == 22
        return current[0]

    monkeypatch.setattr(ssh_trust, "scan_host_key", scan)
    async with (
        AsyncClient(transport=ASGITransport(app=app), base_url="https://hosted.test") as alice,
        AsyncClient(transport=ASGITransport(app=app), base_url="https://hosted.test") as bob,
    ):
        await alice.post("/login", data={"profile": "Alice", "password": "alice-test-password"})
        await bob.post("/login", data={"profile": "Bob", "password": "bob-test-password"})
        target = {"ip": "1.2.3.4", "ssh_port": 22}
        first = (await alice.post("/api/ssh/inspect", json=target)).json()
        assert first["needs_confirmation"] and not first["changed"]
        assert app.state.ctx.platform.host_key("Alice", "1.2.3.4", 22) is None
        proof = {**target, "token": first["token"]}
        assert (await bob.post("/api/ssh/confirm", json=proof)).status_code == 422
        assert (await alice.post("/api/ssh/confirm", json=proof)).status_code == 200
        again = (await alice.post("/api/ssh/inspect", json=target)).json()
        assert not again["needs_confirmation"]
        current[0] = host_key()
        changed = (await alice.post("/api/ssh/inspect", json=target)).json()
        assert changed["changed"] and changed["needs_confirmation"]
        assert changed["previous_fingerprint"] == first["fingerprint"]
        assert (await alice.post("/api/ssh/confirm", json=proof)).status_code == 409
        assert (
            await alice.post("/api/ssh/confirm", json={**target, "token": changed["token"]})
        ).status_code == 200
        invalid = {**target, "token": "forged-proof"}
        assert (await alice.post("/api/ssh/confirm", json=invalid)).status_code == 422

        def expired(*args, **kwargs):
            raise InvalidToken

        monkeypatch.setattr(app.state.ctx.platform.cipher, "decrypt", expired)
        assert (await alice.post("/api/ssh/confirm", json=proof)).status_code == 422


async def test_job_finishing_during_flush_persists_its_final_status(tmp_path: Path) -> None:
    import asyncio
    import threading
    from types import SimpleNamespace

    from vpnforge.ansible_runner import AnsibleRunner
    from vpnforge.main import AppContext, DeployJob, _managed_job
    from vpnforge.secrets_store import SecretsStore

    loop = asyncio.get_running_loop()
    finish_now = asyncio.Event()
    runner_finished = threading.Event()
    writes = []

    class Persistence:
        def flush(self, owner, job_id, worker, status, events, error):
            writes.append((status, list(events)))
            if len(writes) == 1:
                loop.call_soon_threadsafe(finish_now.set)
                assert runner_finished.wait(timeout=5)

    store = SecretsStore(tmp_path)
    ctx = AppContext(
        Settings(data_dir=tmp_path),
        store,
        SimpleNamespace(),
        AnsibleRunner(tmp_path),
        lambda _: None,
    )
    ctx.platform = Persistence()  # type: ignore[assignment]
    job = DeployJob("race", owner="Alice")

    async def runner():
        job.status = "running"
        job.emit("log", "Started")
        await finish_now.wait()
        job.finish("success")
        runner_finished.set()

    await _managed_job(ctx, job, runner)
    assert [status for status, _ in writes] == ["running", "success"]
    assert writes[-1][1][-1]["event"] == "done"
