"""Example application-owned, single-host storage shared by local workers.

Pass a private absolute database path on a filesystem that supports SQLite locks.
Use separate files for different services. This module is not a library backend.
"""

import json
import sqlite3
import time
from contextlib import closing
from dataclasses import asdict
from pathlib import Path

from daylily_auth_cognito.browser import Transaction
from daylily_auth_cognito.sessions import Session, Subject


class Store:
    def __init__(self, path: Path):
        if not path.is_absolute():
            raise ValueError("Provide an absolute path under a private application directory")
        self.path = path
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, data TEXT, expiry INTEGER)")
            db.execute("CREATE TABLE IF NOT EXISTS logins (id TEXT PRIMARY KEY, data TEXT, expiry INTEGER)")

    def put(self, key: str, transaction: Transaction) -> None:
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DELETE FROM logins WHERE expiry <= ?", (int(time.time()),))
            db.execute(
                "INSERT INTO logins VALUES (?, ?, ?)",
                (
                    key,
                    json.dumps(asdict(transaction)),
                    transaction.expires_at,
                ),
            )

    def take(self, key: str) -> Transaction | None:
        with closing(sqlite3.connect(self.path)) as db, db:
            row = db.execute("DELETE FROM logins WHERE id = ? RETURNING data", (key,)).fetchone()
        if row is None:
            return None
        payload = json.loads(row[0])
        payload["provider"] = tuple(payload["provider"])
        return Transaction(**payload)

    def create(self, key: str, record: Session) -> None:
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DELETE FROM sessions WHERE expiry <= ?", (int(time.time()),))
            db.execute(
                "INSERT INTO sessions VALUES (?, ?, ?)",
                (
                    key,
                    json.dumps(asdict(record)),
                    record.expires_at,
                ),
            )

    def get(self, key: str) -> Session | None:
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute(
                "SELECT data FROM sessions WHERE id = ? AND expiry > ?",
                (key, int(time.time())),
            ).fetchone()
        if row is None:
            return None
        payload = json.loads(row[0])
        payload["identity"] = Subject(**payload["identity"])
        return Session(**payload)

    def rotate(self, old_key: str, new_key: str, record: Session) -> bool:
        with closing(sqlite3.connect(self.path)) as db, db:
            changed = db.execute(
                "UPDATE sessions SET id = ?, data = ?, expiry = ? WHERE id = ? AND expiry > ?",
                (new_key, json.dumps(asdict(record)), record.expires_at, old_key, int(time.time())),
            )
            return changed.rowcount == 1

    def delete(self, key: str) -> None:
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DELETE FROM sessions WHERE id = ?", (key,))
