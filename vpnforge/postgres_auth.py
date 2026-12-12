"""Persistent profile and session storage in PostgreSQL (including Neon)."""

from __future__ import annotations

import hmac
import secrets
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import psycopg
from psycopg.conninfo import conninfo_to_dict

from vpnforge.local_auth import SESSION_SECONDS, _password_hash, _session_hash


class AuthDatabaseUnavailable(RuntimeError):
    """The configured database could not complete an authentication operation."""


class PostgresAuth:
    def __init__(self, database_url: str, *, migration_url: str = "") -> None:
        self._url = database_url
        try:
            params = conninfo_to_dict(database_url)
        except psycopg.Error:
            raise ValueError("Invalid PostgreSQL connection configuration") from None
        self._tls = params.get("host") not in {"localhost", "127.0.0.1", "::1"}
        with self._connect(url=migration_url or database_url) as db:
            db.execute("SELECT pg_advisory_xact_lock(738137046)")
            db.execute(Path(__file__).with_name("auth_schema.sql").read_text())

    @contextmanager
    def _connect(self, *, url: str = "") -> Iterator[psycopg.Connection[tuple[Any, ...]]]:
        options: dict[str, Any] = {"connect_timeout": 15, "prepare_threshold": None}
        if self._tls:
            options.update(sslmode="verify-full", sslrootcert="system")
        try:
            with psycopg.connect(url or self._url, **options) as db:
                db.execute("SET LOCAL statement_timeout = '15s'")
                db.execute("SET LOCAL lock_timeout = '10s'")
                yield db
        except psycopg.Error:
            # Connection strings and provider error details must never reach logs.
            raise AuthDatabaseUnavailable("Authentication database unavailable") from None

    def configured(self) -> bool:
        with self._connect() as db:
            return db.execute("SELECT 1 FROM bypass_accounts LIMIT 1").fetchone() is not None

    def create_account(self, profile: str, password: str) -> str | None:
        return self.register_account(profile, password, single_account=True)

    def register_account(
        self, profile: str, password: str, *, single_account: bool = False
    ) -> str | None:
        salt = secrets.token_bytes(16)
        digest = _password_hash(password, salt)
        with self._connect() as db:
            db.execute("SELECT pg_advisory_xact_lock(738137046)")
            row = db.execute("SELECT count(*) FROM bypass_accounts").fetchone()
            assert row is not None
            if row[0] >= (1 if single_account else 1000):
                return None
            inserted = db.execute(
                "INSERT INTO bypass_accounts (profile, profile_key, salt, password_hash) "
                "VALUES (%s, %s, %s, %s) ON CONFLICT (profile_key) DO NOTHING RETURNING id",
                (profile, profile.casefold(), salt, digest),
            ).fetchone()
            if inserted is None:
                return None
            return self._new_session(db, inserted[0])

    def sign_in(self, profile: str, password: str) -> str | None:
        # Release the connection before expensive password hashing.
        with self._connect() as db:
            row = db.execute(
                "SELECT id, salt, password_hash FROM bypass_accounts WHERE profile_key = %s",
                (profile.casefold(),),
            ).fetchone()
        if row is None:
            return None
        account_id, salt, digest = row
        if not hmac.compare_digest(_password_hash(password, bytes(salt)), bytes(digest)):
            return None
        with self._connect() as db:
            return self._new_session(db, account_id)

    def _new_session(self, db: psycopg.Connection[tuple[Any, ...]], account_id: int) -> str:
        token = secrets.token_urlsafe(32)
        now = int(time.time())
        db.execute("DELETE FROM bypass_sessions WHERE expires_at <= %s", (now,))
        db.execute(
            "INSERT INTO bypass_sessions (token_hash, expires_at, account_id) VALUES (%s, %s, %s)",
            (_session_hash(token), now + SESSION_SECONDS, account_id),
        )
        return token

    def profile_for(self, token: str) -> str | None:
        if len(token) != 43:
            return None
        with self._connect() as db:
            row = db.execute(
                "SELECT a.profile FROM bypass_accounts a "
                "JOIN bypass_sessions s ON a.id=s.account_id "
                "WHERE s.token_hash=%s AND s.expires_at>%s",
                (_session_hash(token), int(time.time())),
            ).fetchone()
            return str(row[0]) if row else None

    def sign_out(self, token: str) -> None:
        if len(token) == 43:
            with self._connect() as db:
                db.execute(
                    "DELETE FROM bypass_sessions WHERE token_hash=%s", (_session_hash(token),)
                )
