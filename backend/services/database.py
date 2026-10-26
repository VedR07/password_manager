"""SQLite storage. Only ciphertext, nonces, KDF parameters and non-secret
settings are ever written here - never a PIN, key or plaintext credential."""

import sqlite3
from contextlib import contextmanager
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS vault (
    id                 INTEGER PRIMARY KEY CHECK (id = 1),
    kdf_algorithm      TEXT    NOT NULL,
    kdf_iterations     INTEGER NOT NULL,
    salt               BLOB    NOT NULL,
    wrapped_key_nonce  BLOB    NOT NULL,
    wrapped_key        BLOB    NOT NULL,   -- vault key encrypted with the PIN-derived KEK
    failed_attempts    INTEGER NOT NULL DEFAULT 0,
    lockout_until      REAL    NOT NULL DEFAULT 0,
    created_at         TEXT    NOT NULL,
    updated_at         TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS credentials (
    id          TEXT PRIMARY KEY,
    nonce       BLOB NOT NULL,
    ciphertext  BLOB NOT NULL,             -- AES-256-GCM(vault key, JSON payload, AAD = id)
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    id                 INTEGER PRIMARY KEY CHECK (id = 1),
    theme              TEXT    NOT NULL DEFAULT 'system',
    auto_lock_seconds  INTEGER NOT NULL DEFAULT 300,
    lock_on_hide       INTEGER NOT NULL DEFAULT 0,
    clipboard_seconds  INTEGER NOT NULL DEFAULT 30,
    max_attempts       INTEGER NOT NULL DEFAULT 5
);

INSERT OR IGNORE INTO settings (id) VALUES (1);
"""


class DatabaseError(Exception):
    """Raised when the database cannot be read or written."""


class Database:
    def __init__(self, path: str):
        self.path = path
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as conn:
            conn.executescript(SCHEMA)

    @contextmanager
    def connect(self):
        try:
            conn = sqlite3.connect(self.path, timeout=10)
        except sqlite3.Error as exc:
            raise DatabaseError("could not open database") from exc
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except sqlite3.Error as exc:
            conn.rollback()
            raise DatabaseError("database operation failed") from exc
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
