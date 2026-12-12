"""Owner-scoped encrypted server records and durable, leased deployment jobs."""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

from vpnforge.hosted_security import reject_templates
from vpnforge.models import Secrets
from vpnforge.postgres_auth import PostgresAuth
from vpnforge.secrets_store import SecretsInvalid, SecretsNotFound
from vpnforge.ssh_trust import HostKeyConflict, validate_host_key

ACTIVE = {"pending", "running"}
TERMINAL = {"success", "failed", "cancelled", "interrupted"}
LOCK_ID = 738137047


class PlatformBusy(Exception):
    """A deployment owns the slot or is changing this server's configuration."""


class LeaseLost(Exception):
    """A worker must stop because it no longer owns its deployment lease."""


class PlatformStore:
    def __init__(self, database: PostgresAuth, key: str) -> None:
        self.database = database
        try:
            self.cipher = Fernet(key.encode())
        except (ValueError, UnicodeError):
            raise ValueError("A valid SECRETS_ENCRYPTION_KEY is required for hosted mode") from None

    def seal(self, owner: str, resource: str, value: Any) -> bytes:
        return self.cipher.encrypt(
            json.dumps(
                {
                    "owner": owner.casefold(),
                    "resource": resource,
                    "value": value,
                },
                ensure_ascii=False,
            ).encode()
        )

    def unseal(self, owner: str, resource: str, data: bytes) -> Any:
        try:
            envelope = json.loads(self.cipher.decrypt(bytes(data)))
            if envelope["owner"] != owner.casefold() or envelope["resource"] != resource:
                raise SecretsInvalid("Encrypted record does not belong to this resource")
            return envelope["value"]
        except (InvalidToken, ValueError, KeyError, TypeError):
            raise SecretsInvalid("Cannot decrypt stored data; check the encryption key") from None

    def scoped(self, owner: str, job_id: str | None = None) -> OwnedSecretsStore:
        return OwnedSecretsStore(self, owner, job_id)

    def host_key(self, owner: str, ip: str, port: int) -> str | None:
        with self.database._connect() as db:
            row = db.execute(
                "SELECT payload FROM bypass_ssh_hosts WHERE owner_id="
                "(SELECT id FROM bypass_accounts WHERE profile_key=%s) AND ip=%s AND port=%s",
                (owner.casefold(), ip, port),
            ).fetchone()
        if row is None:
            return None
        value = self.unseal(owner, f"ssh:{ip}:{port}", row[0])
        return validate_host_key(ip, port, str(value))

    def trust_host_key(
        self,
        owner: str,
        ip: str,
        port: int,
        line: str,
        previous: str | None,
    ) -> None:
        line = validate_host_key(ip, port, line)
        with self.database._connect() as db:
            db.execute("SELECT pg_advisory_xact_lock(738137049)")
            row = db.execute(
                "SELECT payload FROM bypass_ssh_hosts WHERE owner_id="
                "(SELECT id FROM bypass_accounts WHERE profile_key=%s) AND ip=%s AND port=%s",
                (owner.casefold(), ip, port),
            ).fetchone()
            current = self.unseal(owner, f"ssh:{ip}:{port}", row[0]) if row else None
            if current != previous:
                raise HostKeyConflict("Ключ уже изменился. Повторите проверку сервера.")
            if row is None:
                count = db.execute(
                    "SELECT count(*), count(*) FILTER (WHERE owner_id="
                    "(SELECT id FROM bypass_accounts WHERE profile_key=%s)) FROM bypass_ssh_hosts",
                    (owner.casefold(),),
                ).fetchone()
                assert count is not None
                if count[0] >= 5000 or count[1] >= 100:
                    raise HostKeyConflict("Достигнут лимит сохранённых SSH-серверов.")
            db.execute(
                "INSERT INTO bypass_ssh_hosts (owner_id,ip,port,payload) "
                "SELECT id,%s,%s,%s FROM bypass_accounts WHERE profile_key=%s "
                "ON CONFLICT (owner_id,ip,port) DO UPDATE SET payload=EXCLUDED.payload",
                (ip, port, self.seal(owner, f"ssh:{ip}:{port}", line), owner.casefold()),
            )

    def subscription(self, token: str) -> tuple[Secrets, str] | None:
        if not 16 <= len(token) <= 256:
            return None
        digest = hashlib.sha256(token.encode()).digest()
        with self.database._connect() as db:
            row = db.execute(
                "SELECT a.profile, s.server_key, s.client_id FROM bypass_subscriptions s "
                "JOIN bypass_accounts a ON a.id=s.owner_id WHERE s.token_hash=%s",
                (digest,),
            ).fetchone()
        if row is None:
            return None
        return self.scoped(row[0]).load(row[1]), row[2]

    def _recover(self, db: Any) -> None:
        rows = db.execute(
            "SELECT j.job_id, a.profile FROM bypass_jobs j "
            "JOIN bypass_accounts a ON a.id=j.owner_id "
            "WHERE j.status IN ('pending','running') AND j.lease_until < CURRENT_TIMESTAMP "
            "FOR UPDATE OF j"
        ).fetchall()
        for job_id, owner in rows:
            message = "Связь с исполнителем потеряна. Проверьте VPS перед повторным запуском."
            sequence = db.execute(
                "SELECT COALESCE(MAX(event_id),0)+1 FROM bypass_job_events WHERE job_id=%s",
                (job_id,),
            ).fetchone()[0]
            event = {
                "id": str(sequence),
                "event": "done",
                "data": json.dumps(
                    {
                        "status": "interrupted",
                        "error": message,
                    },
                    ensure_ascii=False,
                ),
            }
            db.execute(
                "INSERT INTO bypass_job_events (job_id,event_id,payload) VALUES (%s,%s,%s)",
                (job_id, sequence, self.seal(owner, job_id, event)),
            )
            db.execute(
                "UPDATE bypass_jobs SET status='interrupted', error=%s, "
                "updated_at=CURRENT_TIMESTAMP "
                "WHERE job_id=%s",
                (message, job_id),
            )

    def claim(self, owner: str, job_id: str, kind: str, target: str, worker: str) -> None:
        with self.database._connect() as db:
            db.execute("SELECT pg_advisory_xact_lock(%s)", (LOCK_ID,))
            self._recover(db)
            if db.execute(
                "SELECT 1 FROM bypass_jobs WHERE status IN ('pending','running') LIMIT 1"
            ).fetchone():
                raise PlatformBusy("Другой запуск уже выполняется. Дождитесь его завершения.")
            # Bound total retained history on the free database.
            db.execute(
                "DELETE FROM bypass_jobs WHERE job_id IN (SELECT job_id FROM bypass_jobs "
                "ORDER BY created_at DESC OFFSET 99)"
            )
            row = db.execute(
                "INSERT INTO bypass_jobs (job_id,owner_id,kind,target,status,worker,lease_until) "
                "SELECT %s,id,%s,%s,'pending',%s,CURRENT_TIMESTAMP+INTERVAL '60 seconds' "
                "FROM bypass_accounts WHERE profile_key=%s RETURNING job_id",
                (job_id, kind, target, worker, owner.casefold()),
            ).fetchone()
            if row is None:
                raise SecretsNotFound("Profile not found")

    def flush(
        self,
        owner: str,
        job_id: str,
        worker: str,
        status: str,
        events: list[dict[str, str]],
        error: str | None,
    ) -> None:
        with self.database._connect() as db:
            row = db.execute(
                "UPDATE bypass_jobs SET status=%s,error=%s,updated_at=CURRENT_TIMESTAMP, "
                "lease_until=CURRENT_TIMESTAMP+INTERVAL '60 seconds' "
                "WHERE job_id=%s AND worker=%s AND status IN ('pending','running') "
                "AND lease_until > CURRENT_TIMESTAMP AND owner_id=(SELECT id FROM bypass_accounts "
                "WHERE profile_key=%s) RETURNING job_id",
                (status, error, job_id, worker, owner.casefold()),
            ).fetchone()
            if row is None:
                raise LeaseLost("Deployment lease expired")
            for event in events:
                db.execute(
                    "INSERT INTO bypass_job_events (job_id,event_id,payload) VALUES (%s,%s,%s)",
                    (job_id, int(event["id"]), self.seal(owner, job_id, event)),
                )

    def jobs(self, owner: str) -> list[dict[str, Any]]:
        with self.database._connect() as db:
            db.execute("SELECT pg_advisory_xact_lock(%s)", (LOCK_ID,))
            self._recover(db)
            rows = db.execute(
                "SELECT job_id,kind,target,status,error,created_at,updated_at FROM bypass_jobs "
                "WHERE owner_id=(SELECT id FROM bypass_accounts WHERE profile_key=%s) "
                "ORDER BY created_at DESC LIMIT 50",
                (owner.casefold(),),
            ).fetchall()
        names = ["job_id", "mode", "ip", "status", "error", "created_at", "updated_at"]
        return [
            dict(
                zip(
                    names,
                    [x.isoformat() if isinstance(x, datetime) else x for x in row],
                    strict=True,
                )
            )
            for row in rows
        ]

    def job(self, owner: str, job_id: str, after: int = 0) -> dict[str, Any] | None:
        with self.database._connect() as db:
            db.execute("SELECT pg_advisory_xact_lock(%s)", (LOCK_ID,))
            self._recover(db)
            row = db.execute(
                "SELECT status,error FROM bypass_jobs WHERE job_id=%s AND owner_id="
                "(SELECT id FROM bypass_accounts WHERE profile_key=%s)",
                (job_id, owner.casefold()),
            ).fetchone()
            if row is None:
                return None
            records = db.execute(
                "SELECT payload FROM bypass_job_events WHERE job_id=%s AND event_id>%s "
                "ORDER BY event_id",
                (job_id, after),
            ).fetchall()
        return {
            "status": row[0],
            "error": row[1],
            "events": [self.unseal(owner, job_id, r[0]) for r in records],
        }


class OwnedSecretsStore:
    def __init__(self, platform: PlatformStore, owner: str, job_id: str | None = None) -> None:
        self.platform = platform
        self.owner = owner
        self.job_id = job_id
        self._db: Any = None

    @contextmanager
    def connection(self) -> Iterator[Any]:
        if self._db is not None:
            yield self._db
        else:
            with self.platform.database._connect() as db:
                yield db

    @contextmanager
    def transaction(self, ip: str) -> Iterator[None]:
        if self._db is not None:
            yield
            return
        with self.connection() as db:
            db.execute("SELECT pg_advisory_xact_lock(%s)", (LOCK_ID,))
            self.platform._recover(db)
            if (
                self.job_id
                and db.execute(
                    "SELECT 1 FROM bypass_jobs WHERE job_id=%s AND status IN ('pending','running') "
                    "AND lease_until > CURRENT_TIMESTAMP AND owner_id="
                    "(SELECT id FROM bypass_accounts WHERE profile_key=%s)",
                    (self.job_id, self.owner.casefold()),
                ).fetchone()
                is None
            ):
                raise LeaseLost("Deployment no longer owns its server")
            db.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",
                (self.owner.casefold() + ":" + ip,),
            )
            busy = db.execute(
                "SELECT job_id FROM bypass_jobs WHERE target=%s AND owner_id="
                "(SELECT id FROM bypass_accounts WHERE profile_key=%s) "
                "AND status IN ('pending','running') AND job_id<>%s",
                (ip, self.owner.casefold(), self.job_id or ""),
            ).fetchone()
            if busy:
                raise PlatformBusy("Настройки сервера заняты выполняющимся заданием.")
            self._db = db
            try:
                yield
            finally:
                self._db = None

    def list_ips(self) -> list[str]:
        with self.connection() as db:
            return [
                r[0]
                for r in db.execute(
                    "SELECT server_key FROM bypass_servers WHERE owner_id="
                    "(SELECT id FROM bypass_accounts WHERE profile_key=%s) ORDER BY server_key",
                    (self.owner.casefold(),),
                ).fetchall()
            ]

    def exists(self, ip: str) -> bool:
        return ip in self.list_ips()

    def load(self, ip: str) -> Secrets:
        with self.connection() as db:
            row = db.execute(
                "SELECT payload FROM bypass_servers WHERE owner_id="
                "(SELECT id FROM bypass_accounts WHERE profile_key=%s) AND server_key=%s",
                (self.owner.casefold(), ip),
            ).fetchone()
        if row is None:
            raise SecretsNotFound("Server not found")
        return Secrets.model_validate(self.platform.unseal(self.owner, ip, row[0]))

    def save(self, value: Secrets) -> None:
        value.updated_at = datetime.now(UTC)
        raw = value.model_dump(mode="json")
        try:
            reject_templates(raw)
        except ValueError as exc:
            raise SecretsInvalid(str(exc)) from exc
        if len(json.dumps(raw).encode()) > 65536 or len(value.clients) > 100:
            raise SecretsInvalid("Server record is too large (maximum 100 clients)")
        payload = self.platform.seal(self.owner, value.ip, raw)
        with self.transaction(value.ip), self.connection() as db:
            db.execute("SELECT pg_advisory_xact_lock(738137048)")
            if not self.exists(value.ip):
                total = db.execute("SELECT count(*) FROM bypass_servers").fetchone()[0]
                if total >= 1000 or len(self.list_ips()) >= 20:
                    raise SecretsInvalid("Server storage limit reached")
            db.execute(
                "INSERT INTO bypass_servers (owner_id,server_key,payload) "
                "SELECT id,%s,%s FROM bypass_accounts WHERE profile_key=%s "
                "ON CONFLICT (owner_id,server_key) DO UPDATE SET payload=EXCLUDED.payload",
                (value.ip, payload, self.owner.casefold()),
            )
            db.execute(
                "DELETE FROM bypass_subscriptions WHERE owner_id="
                "(SELECT id FROM bypass_accounts WHERE profile_key=%s) AND server_key=%s",
                (self.owner.casefold(), value.ip),
            )
            for client in value.clients:
                if not client.disabled:
                    db.execute(
                        "INSERT INTO bypass_subscriptions "
                        "(token_hash,owner_id,server_key,client_id) "
                        "SELECT %s,id,%s,%s FROM bypass_accounts WHERE profile_key=%s",
                        (
                            hashlib.sha256(client.sub_token.encode()).digest(),
                            value.ip,
                            client.id,
                            self.owner.casefold(),
                        ),
                    )

    def export(self, ip: str) -> bytes:
        return self.load(ip).model_dump_json(indent=2).encode()

    def import_(self, ip: str, raw: bytes) -> Secrets:
        if len(raw) > 65536:
            raise SecretsInvalid("Import is too large")
        try:
            value = Secrets.model_validate_json(raw)
        except ValueError:
            raise SecretsInvalid("Invalid server configuration") from None
        if value.ip != ip:
            raise SecretsInvalid("Server address does not match import")
        self.save(value)
        return value

    def snapshot(self, ip: str, *, tag: str = "") -> str:
        value = self.load(ip)
        snapshot_id = uuid.uuid4().hex
        with self.transaction(ip), self.connection() as db:
            db.execute(
                "INSERT INTO bypass_server_snapshots (owner_id,server_key,snapshot_id,payload) "
                "SELECT id,%s,%s,%s FROM bypass_accounts WHERE profile_key=%s "
                "ON CONFLICT (owner_id,server_key) DO UPDATE SET "
                "snapshot_id=EXCLUDED.snapshot_id,payload=EXCLUDED.payload",
                (
                    ip,
                    snapshot_id,
                    self.platform.seal(self.owner, ip, value.model_dump(mode="json")),
                    self.owner.casefold(),
                ),
            )
        return snapshot_id
