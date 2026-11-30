"""Dual-mode database backend: SQLite (local dev) or PostgreSQL (production).

Set DATABASE_URL to a Postgres connection string (e.g. from Render) for
production. Leave it unset to use a local SQLite file at DATABASE_PATH.

The public interface — Database.connect() yielding a conn with execute() —
is identical for both backends so every service file is unchanged.
"""

import re
import sqlite3
from contextlib import contextmanager
from pathlib import Path

try:
    import psycopg2
    import psycopg2.extras
except ImportError:  # pragma: no cover
    psycopg2 = None  # type: ignore[assignment]

# ---------------------------------------------------------------------------
# SQLite schema (unchanged from original)
# ---------------------------------------------------------------------------
SQLITE_SCHEMA = """\
CREATE TABLE IF NOT EXISTS vault (
    id                 INTEGER PRIMARY KEY CHECK (id = 1),
    kdf_algorithm      TEXT    NOT NULL,
    kdf_iterations     INTEGER NOT NULL,
    salt               BLOB    NOT NULL,
    wrapped_key_nonce  BLOB    NOT NULL,
    wrapped_key        BLOB    NOT NULL,
    failed_attempts    INTEGER NOT NULL DEFAULT 0,
    lockout_until      REAL    NOT NULL DEFAULT 0,
    created_at         TEXT    NOT NULL,
    updated_at         TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS credentials (
    id          TEXT PRIMARY KEY,
    nonce       BLOB NOT NULL,
    ciphertext  BLOB NOT NULL,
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

# ---------------------------------------------------------------------------
# PostgreSQL schema (BYTEA instead of BLOB, ON CONFLICT DO NOTHING instead of
# INSERT OR IGNORE, DOUBLE PRECISION instead of REAL)
# ---------------------------------------------------------------------------
PG_SCHEMA = [
    """\
    CREATE TABLE IF NOT EXISTS vault (
        id                 INTEGER          PRIMARY KEY CHECK (id = 1),
        kdf_algorithm      TEXT             NOT NULL,
        kdf_iterations     INTEGER          NOT NULL,
        salt               BYTEA            NOT NULL,
        wrapped_key_nonce  BYTEA            NOT NULL,
        wrapped_key        BYTEA            NOT NULL,
        failed_attempts    INTEGER          NOT NULL DEFAULT 0,
        lockout_until      DOUBLE PRECISION NOT NULL DEFAULT 0,
        created_at         TEXT             NOT NULL,
        updated_at         TEXT             NOT NULL
    )""",
    """\
    CREATE TABLE IF NOT EXISTS credentials (
        id          TEXT  PRIMARY KEY,
        nonce       BYTEA NOT NULL,
        ciphertext  BYTEA NOT NULL,
        created_at  TEXT  NOT NULL,
        updated_at  TEXT  NOT NULL
    )""",
    """\
    CREATE TABLE IF NOT EXISTS settings (
        id                 INTEGER PRIMARY KEY CHECK (id = 1),
        theme              TEXT    NOT NULL DEFAULT 'system',
        auto_lock_seconds  INTEGER NOT NULL DEFAULT 300,
        lock_on_hide       INTEGER NOT NULL DEFAULT 0,
        clipboard_seconds  INTEGER NOT NULL DEFAULT 30,
        max_attempts       INTEGER NOT NULL DEFAULT 5
    )""",
    "INSERT INTO settings (id) VALUES (1) ON CONFLICT DO NOTHING",
]

# ---------------------------------------------------------------------------
# PostgreSQL compatibility helpers
# ---------------------------------------------------------------------------
_NAMED_RE = re.compile(r":(\w+)")


def _to_pg_sql(sql: str, params) -> str:
    """Translate SQLite-style placeholders to psycopg2 format.

    - ``?``      (positional) → ``%s``
    - ``:name``  (named)      → ``%(name)s``
    """
    if isinstance(params, dict):
        return _NAMED_RE.sub(r"%(\1)s", sql)
    return sql.replace("?", "%s")


class _PgRow:
    """Dict-like row; converts BYTEA memoryview values to plain bytes so the
    crypto services receive the same type they would from SQLite (bytes)."""

    __slots__ = ("_d",)

    def __init__(self, mapping):
        self._d = {
            k: bytes(v) if isinstance(v, memoryview) else v
            for k, v in mapping.items()
        }

    def __getitem__(self, key):
        return self._d[key]

    def __contains__(self, key):
        return key in self._d

    def keys(self):
        return self._d.keys()


class _PgResult:
    """Mimics sqlite3.Cursor: holds the result of one psycopg2 execute call."""

    __slots__ = ("_cur", "rowcount")

    def __init__(self, cur):
        self._cur = cur
        self.rowcount: int = cur.rowcount

    def fetchone(self):
        row = self._cur.fetchone()
        return _PgRow(row) if row else None

    def fetchall(self):
        return [_PgRow(r) for r in self._cur.fetchall()]


class _PgConn:
    """Wraps a psycopg2 connection with a sqlite3-compatible execute() API.

    Each execute() call opens a fresh cursor so results are always isolated,
    matching sqlite3's behaviour.
    """

    __slots__ = ("_raw",)

    def __init__(self, raw):
        self._raw = raw

    def execute(self, sql: str, params=None) -> _PgResult:
        cur = self._raw.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        pg_sql = _to_pg_sql(sql, params) if params is not None else sql
        cur.execute(pg_sql, params)
        return _PgResult(cur)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

class DatabaseError(Exception):
    """Raised when the database cannot be read or written."""


class Database:
    """Thin storage wrapper.

    Pass *url* (a Postgres DSN) for production, or *path* (a file path) for
    local SQLite development. If neither is provided, an in-memory SQLite DB
    is used (useful in tests).
    """

    def __init__(self, path: str = ":memory:", *, url: str = ""):
        self._url = url or ""
        self._path = path

        if self._url and psycopg2 is None:
            raise RuntimeError(
                "psycopg2 is not installed; cannot connect to PostgreSQL. "
                "Add psycopg2-binary to requirements.txt."
            )

        if not self._url and path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)

        self._init_schema()

    @property
    def _is_pg(self) -> bool:
        return bool(self._url)

    @property
    def path(self) -> str:
        """SQLite file path (None when using PostgreSQL)."""
        return self._path

    # ---------------------------------------------------------------- schema

    def _init_schema(self) -> None:
        if self._is_pg:
            try:
                raw = psycopg2.connect(self._url)
                with raw:
                    cur = raw.cursor()
                    for stmt in PG_SCHEMA:
                        cur.execute(stmt)
                raw.close()
            except psycopg2.Error as exc:
                raise DatabaseError("could not initialise PostgreSQL schema") from exc
        else:
            with self._sqlite_connect() as conn:
                conn.executescript(SQLITE_SCHEMA)

    # ------------------------------------------------------------- connect()

    @contextmanager
    def _sqlite_connect(self):
        try:
            raw = sqlite3.connect(self._path, timeout=10)
        except sqlite3.Error as exc:
            raise DatabaseError("could not open database") from exc
        raw.row_factory = sqlite3.Row
        try:
            yield raw
            raw.commit()
        except sqlite3.Error as exc:
            raw.rollback()
            raise DatabaseError("database operation failed") from exc
        except Exception:
            raw.rollback()
            raise
        finally:
            raw.close()

    @contextmanager
    def _pg_connect(self):
        try:
            raw = psycopg2.connect(self._url)
        except psycopg2.Error as exc:
            raise DatabaseError("could not connect to PostgreSQL") from exc
        wrapper = _PgConn(raw)
        try:
            yield wrapper
            raw.commit()
        except psycopg2.Error as exc:
            raw.rollback()
            raise DatabaseError("database operation failed") from exc
        except Exception:
            raw.rollback()
            raise
        finally:
            raw.close()

    @contextmanager
    def connect(self):
        """Context manager that yields a connection-like object.

        The yielded object exposes ``execute(sql, params=None)`` which returns
        a cursor-like result with ``fetchone()``, ``fetchall()``, and
        ``rowcount`` — identical to the sqlite3 interface used by services.
        """
        if self._is_pg:
            with self._pg_connect() as conn:
                yield conn
        else:
            with self._sqlite_connect() as conn:
                yield conn
