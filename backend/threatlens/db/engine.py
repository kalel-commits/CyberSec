"""One small wrapper over SQLite (local runs, tests) and Postgres (production, `DATABASE_URL`).

SQL is written once, with `?` placeholders and syntax both databases accept
(`INSERT ... ON CONFLICT (...) DO UPDATE SET x = excluded.x`, TEXT, INTEGER). On Postgres the
placeholders are rewritten to `%s`, so SQL text must not otherwise contain `?` or `%`: pass values as
parameters instead.
"""
from __future__ import annotations

import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Any, Iterator, Literal, Sequence
from urllib.parse import parse_qsl, urlsplit, urlunsplit

# Hosts where TLS isn't required: this machine and the docker-compose service name.
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "postgres"}
CONNECT_TIMEOUT_S = 10
POOL_TIMEOUT_S = 10      # longest a request waits for a free connection
PING_TIMEOUT_S = 3       # the health check answers fast, even when the database doesn't
MAX_LIFETIME_S = 300     # recycle connections regularly (free Postgres plans drop idle ones)


class DatabaseError(RuntimeError):
    """The database can't be used. The message never contains a password."""


def database_url(settings: Any) -> str:
    """`DATABASE_URL` if set, else a SQLite file in the data directory."""
    return settings.database_url or f"sqlite:///{settings.data_dir / 'threatlens.db'}"


def redact_url(url: str) -> str:
    """The URL with its password replaced by `***`, safe to log or show.

    Doesn't trust URL parsing: a password with an unencoded `/` or `#` splits in the wrong place, so everything
    between `://` and the last `@` is treated as user info. Anything that isn't a URL is not echoed at all.
    """
    scheme, sep, rest = url.partition("://")
    if not sep:
        return "<database setting in an unsupported form, not shown>"
    if "@" not in rest:
        return url
    userinfo, _, hostpart = rest.rpartition("@")
    user = userinfo.split(":", 1)[0]
    return f"{scheme}://{user}:***@{hostpart}"


def normalize_postgres_url(url: str) -> str:
    """Accept the Heroku-style `postgres://` scheme and require TLS for any non-local host."""
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://"):]
    parts = urlsplit(url)
    has_sslmode = any(k == "sslmode" for k, _ in parse_qsl(parts.query))
    if parts.hostname not in LOCAL_HOSTS and parts.hostname is not None and not has_sslmode:
        url = urlunsplit(parts._replace(query=parts.query + ("&" if parts.query else "") + "sslmode=require"))
    return url


class Tx:
    """A connection inside one transaction; same three methods as `Database`."""

    def __init__(self, conn: Any, dialect: str):
        self._conn, self._dialect = conn, dialect

    def _sql(self, sql: str) -> str:
        if self._dialect == "postgres":
            assert "%" not in sql, "pass values as parameters, not inside SQL text"
            return sql.replace("?", "%s")
        return sql

    def execute(self, sql: str, params: Sequence = ()) -> int:
        return self._conn.execute(self._sql(sql), tuple(params)).rowcount

    def fetchone(self, sql: str, params: Sequence = ()) -> tuple | None:
        row = self._conn.execute(self._sql(sql), tuple(params)).fetchone()
        return tuple(row) if row is not None else None

    def fetchall(self, sql: str, params: Sequence = ()) -> list[tuple]:
        return [tuple(r) for r in self._conn.execute(self._sql(sql), tuple(params)).fetchall()]


class Database:
    def __init__(self, url: str, pool_max: int = 4):
        self._pool = None
        if url.startswith("sqlite:///"):
            self.dialect: Literal["sqlite", "postgres"] = "sqlite"
            self._path = Path(url[len("sqlite:///"):])
            self._path.parent.mkdir(parents=True, exist_ok=True)
        elif url.startswith(("postgresql://", "postgres://")):
            self.dialect = "postgres"
            self._open_pool(url, pool_max)
        else:
            raise DatabaseError(f"Unsupported database URL {redact_url(url)!r}: use sqlite:/// or postgresql://")

    def _open_pool(self, url: str, pool_max: int) -> None:
        from psycopg_pool import ConnectionPool

        pool = None
        try:
            # check: test each connection before handing it out, so one dropped while idle is replaced
            # instead of failing the request.
            pool = ConnectionPool(normalize_postgres_url(url), min_size=1, max_size=pool_max, open=True,
                                  kwargs={"autocommit": True, "connect_timeout": CONNECT_TIMEOUT_S},
                                  check=ConnectionPool.check_connection, timeout=POOL_TIMEOUT_S,
                                  max_lifetime=MAX_LIFETIME_S, name="threatlens")
            pool.wait(timeout=CONNECT_TIMEOUT_S)
        except Exception as exc:
            if pool is not None:
                pool.close()
            # `from None`: the driver's own message and traceback can echo the connection string.
            raise DatabaseError(f"Cannot connect to database {redact_url(url)}: {type(exc).__name__}") from None
        self._pool = pool

    @contextmanager
    def transaction(self) -> Iterator[Tx]:
        """Everything inside commits together, or not at all if the block raises."""
        if self.dialect == "sqlite":
            with closing(sqlite3.connect(self._path, isolation_level=None, timeout=5)) as conn:
                conn.execute("PRAGMA foreign_keys = ON")
                conn.execute("BEGIN")
                try:
                    yield Tx(conn, self.dialect)
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise
                conn.execute("COMMIT")
        else:
            with self._pool.connection() as conn, conn.transaction():
                yield Tx(conn, self.dialect)

    def execute(self, sql: str, params: Sequence = ()) -> int:
        with self.transaction() as tx:
            return tx.execute(sql, params)

    def fetchone(self, sql: str, params: Sequence = ()) -> tuple | None:
        with self.transaction() as tx:
            return tx.fetchone(sql, params)

    def fetchall(self, sql: str, params: Sequence = ()) -> list[tuple]:
        with self.transaction() as tx:
            return tx.fetchall(sql, params)

    def ping(self) -> bool:
        """True if the database answers within a few seconds."""
        try:
            if self.dialect == "sqlite":
                return self.fetchone("SELECT 1") == (1,)
            with self._pool.connection(timeout=PING_TIMEOUT_S) as conn:
                return tuple(conn.execute("SELECT 1").fetchone()) == (1,)
        except Exception:
            return False

    def size_bytes(self) -> int | None:
        """How much space the database uses, or None if it can't tell."""
        try:
            if self.dialect == "sqlite":
                pages = self.fetchone("PRAGMA page_count")[0]
                return int(pages) * int(self.fetchone("PRAGMA page_size")[0])
            return int(self.fetchone("SELECT pg_database_size(current_database())")[0])
        except Exception:
            return None

    def close(self) -> None:
        if self._pool is not None:
            self._pool.close()
            self._pool = None
