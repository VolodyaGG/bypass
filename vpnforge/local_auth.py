"""Password authentication with isolated sessions and legacy profile migration."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sqlite3
import time
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path

SESSION_COOKIE = "bypass_session"
SESSION_SECONDS = 7 * 24 * 60 * 60
MIN_PASSWORD_LENGTH = 8


def _password_hash(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=2**17, r=8, p=1, maxmem=160 * 1024**2
    )


def _session_hash(token: str) -> bytes:
    return hashlib.sha256(token.encode("utf-8")).digest()


class LocalAuth:
    def __init__(self, directory: Path) -> None:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory.chmod(0o700)
        self.path = directory / "auth.sqlite3"
        os.close(os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600))
        self.path.chmod(0o600)
        with self._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS accounts (
                    id INTEGER PRIMARY KEY,
                    profile TEXT NOT NULL,
                    profile_key TEXT NOT NULL UNIQUE,
                    salt BLOB NOT NULL,
                    password_hash BLOB NOT NULL
                );
                CREATE TABLE IF NOT EXISTS sessions (
                    token_hash BLOB PRIMARY KEY,
                    expires_at INTEGER NOT NULL,
                    account_id INTEGER NOT NULL DEFAULT 1 REFERENCES accounts(id)
                );
            """)
            # Keep the original account and live cookies when upgrading an existing volume.
            if db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='account'"
            ).fetchone():
                for account_id, profile, salt, digest in db.execute(
                    "SELECT id, profile, salt, password_hash FROM account"
                ).fetchall():
                    db.execute(
                        "INSERT OR IGNORE INTO accounts VALUES (?, ?, ?, ?, ?)",
                        (account_id, profile, profile.casefold(), salt, digest),
                    )
                columns = {row[1] for row in db.execute("PRAGMA table_info(sessions)")}
                if "account_id" not in columns:
                    db.execute(
                        "ALTER TABLE sessions ADD COLUMN account_id INTEGER NOT NULL DEFAULT 1"
                    )
                db.execute("DROP TABLE account")

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        with closing(sqlite3.connect(self.path)) as db, db:
            yield db

    def configured(self) -> bool:
        with self._connect() as db:
            return db.execute("SELECT 1 FROM accounts LIMIT 1").fetchone() is not None

    def create_account(self, profile: str, password: str) -> str | None:
        return self.register_account(profile, password, single_account=True)

    def register_account(
        self, profile: str, password: str, *, single_account: bool = False
    ) -> str | None:
        salt = secrets.token_bytes(16)
        digest = _password_hash(password, salt)
        with self._connect() as db:
            # Serialize the count/insert so concurrent registrations respect the limit.
            db.execute("BEGIN IMMEDIATE")
            count = db.execute("SELECT count(*) FROM accounts").fetchone()[0]
            if count >= (1 if single_account else 1000):
                return None
            inserted = db.execute(
                "INSERT OR IGNORE INTO accounts (profile, profile_key, salt, password_hash) "
                "VALUES (?, ?, ?, ?)",
                (profile, profile.casefold(), salt, digest),
            )
            if inserted.rowcount != 1:
                return None
            assert inserted.lastrowid is not None
            return self._new_session(db, inserted.lastrowid)

    def sign_in(self, profile: str, password: str) -> str | None:
        with self._connect() as db:
            row = db.execute(
                "SELECT id, salt, password_hash FROM accounts WHERE profile_key = ?",
                (profile.casefold(),),
            ).fetchone()
            if row is None:
                return None
            account_id, salt, digest = row
            password_matches = hmac.compare_digest(_password_hash(password, salt), digest)
            if not password_matches:
                return None
            return self._new_session(db, account_id)

    def _new_session(self, db: sqlite3.Connection, account_id: int) -> str:
        token = secrets.token_urlsafe(32)
        now = int(time.time())
        db.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
        db.execute(
            "INSERT INTO sessions (token_hash, expires_at, account_id) VALUES (?, ?, ?)",
            (_session_hash(token), now + SESSION_SECONDS, account_id),
        )
        return token

    def profile_for(self, token: str) -> str | None:
        if len(token) != 43:
            return None
        with self._connect() as db:
            row = db.execute(
                """SELECT accounts.profile FROM accounts JOIN sessions
                   ON accounts.id = sessions.account_id
                   WHERE token_hash = ? AND expires_at > ?""",
                (_session_hash(token), int(time.time())),
            ).fetchone()
            return str(row[0]) if row is not None else None

    def sign_out(self, token: str) -> None:
        if len(token) == 43:
            with self._connect() as db:
                db.execute("DELETE FROM sessions WHERE token_hash = ?", (_session_hash(token),))
