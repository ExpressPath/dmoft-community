from __future__ import annotations

import os
import sqlite3
import sys
import time
from collections.abc import Iterator, MutableSet
from contextlib import closing
from pathlib import Path

from dmoft.errors import ReplayError


class ReplayCache:
    """Persistent single-use cache for authenticated sessions and request nonces."""

    def __init__(self, database_path: Path, *, maximum_entries: int = 10_000) -> None:
        if maximum_entries <= 0:
            raise ValueError("maximum_entries must be positive")
        self.database_path = Path(database_path).resolve(strict=False)
        self.maximum_entries = maximum_entries
        if not self.database_path.parent.is_dir():
            raise FileNotFoundError(
                f"replay-cache directory does not exist: {self.database_path.parent}"
            )
        self._initialize()

    def is_consumed(
        self,
        *,
        session_id: bytes | None = None,
        request_nonce: bytes | None = None,
        replay_token: bytes | None = None,
        now: int | None = None,
    ) -> bool:
        if session_id is None and request_nonce is None and replay_token is None:
            raise ValueError("a session ID, request nonce, or replay token is required")
        if session_id is not None:
            _validate_identifier(session_id, 16, "session ID")
        if request_nonce is not None:
            _validate_identifier(request_nonce, 32, "request nonce")
        if replay_token is not None:
            _validate_identifier(replay_token, 32, "replay token")
        current_time = int(time.time()) if now is None else now
        clauses: list[str] = []
        parameters: list[object] = [current_time]
        if session_id is not None:
            clauses.append("session_id = ?")
            parameters.append(session_id)
        if request_nonce is not None:
            clauses.append("request_nonce = ?")
            parameters.append(request_nonce)
        if replay_token is not None:
            clauses.append("replay_token = ?")
            parameters.append(replay_token)
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT 1 FROM consumed_sessions "
                "WHERE expires_at > ? AND (" + " OR ".join(clauses) + ") LIMIT 1",
                parameters,
            ).fetchone()
        return row is not None

    def consume(
        self,
        *,
        session_id: bytes,
        request_nonce: bytes,
        expires_at: int,
        replay_token: bytes | None = None,
        now: int | None = None,
    ) -> None:
        _validate_identifier(session_id, 16, "session ID")
        _validate_identifier(request_nonce, 32, "request nonce")
        if replay_token is not None:
            _validate_identifier(replay_token, 32, "replay token")
        current_time = int(time.time()) if now is None else now
        if expires_at <= current_time:
            raise ReplayError("cannot consume an already expired session")
        with closing(self._connect()) as connection:
            try:
                connection.execute("BEGIN IMMEDIATE")
                connection.execute(
                    "DELETE FROM consumed_sessions WHERE expires_at <= ?", (current_time,)
                )
                if connection.execute(
                    "SELECT 1 FROM consumed_sessions "
                    "WHERE session_id = ? OR request_nonce = ? "
                    "OR (? IS NOT NULL AND replay_token = ?) LIMIT 1",
                    (session_id, request_nonce, replay_token, replay_token),
                ).fetchone():
                    raise ReplayError("session ID or receiver request nonce was already consumed")
                row = connection.execute("SELECT COUNT(*) FROM consumed_sessions").fetchone()
                entry_count = int(row[0]) if row is not None else 0
                if entry_count >= self.maximum_entries:
                    raise ReplayError("replay cache is full of unexpired entries")
                connection.execute(
                    "INSERT INTO consumed_sessions "
                    "(session_id, request_nonce, replay_token, consumed_at, expires_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (session_id, request_nonce, replay_token, current_time, expires_at),
                )
                connection.commit()
            except ReplayError:
                connection.rollback()
                raise
            except sqlite3.IntegrityError as error:
                connection.rollback()
                raise ReplayError(
                    "session ID or receiver request nonce was already consumed"
                ) from error

    def _initialize(self) -> None:
        with closing(self._connect()) as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS consumed_sessions ("
                "session_id BLOB NOT NULL UNIQUE CHECK(length(session_id) = 16),"
                "request_nonce BLOB NOT NULL UNIQUE CHECK(length(request_nonce) = 32),"
                "replay_token BLOB CHECK(replay_token IS NULL OR length(replay_token) = 32),"
                "consumed_at INTEGER NOT NULL,"
                "expires_at INTEGER NOT NULL)"
            )
            columns = {
                str(row[1])
                for row in connection.execute("PRAGMA table_info(consumed_sessions)").fetchall()
            }
            if "replay_token" not in columns:
                connection.execute(
                    "ALTER TABLE consumed_sessions ADD COLUMN replay_token BLOB "
                    "CHECK(replay_token IS NULL OR length(replay_token) = 32)"
                )
            connection.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS consumed_sessions_replay_token "
                "ON consumed_sessions(replay_token) WHERE replay_token IS NOT NULL"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS consumed_sessions_expiry "
                "ON consumed_sessions(expires_at)"
            )

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.database_path, timeout=5.0, isolation_level=None)
        connection.execute("PRAGMA busy_timeout = 5000")
        connection.execute("PRAGMA journal_mode = WAL")
        connection.execute("PRAGMA synchronous = FULL")
        return connection

    @property
    def protected_paths(self) -> frozenset[Path]:
        """Exact SQLite paths that authenticated output must never replace."""

        return frozenset(
            Path(f"{self.database_path}{suffix}") for suffix in ("", "-wal", "-shm", "-journal")
        )


def default_replay_database_path() -> Path:
    """Return the platform's private per-user replay-cache location."""

    if os.name == "nt":
        configured = os.environ.get("LOCALAPPDATA")
        candidate = Path(configured) if configured else Path.home() / "AppData" / "Local"
        if not candidate.is_absolute():
            candidate = Path.home() / "AppData" / "Local"
        state_directory = candidate / "DMOFT"
    elif sys.platform == "darwin":
        state_directory = Path.home() / "Library" / "Application Support" / "DMOFT"
    else:
        configured = os.environ.get("XDG_STATE_HOME")
        candidate = Path(configured) if configured else Path.home() / ".local" / "state"
        if not candidate.is_absolute():
            candidate = Path.home() / ".local" / "state"
        state_directory = candidate / "dmoft"
    return (state_directory / "replay.sqlite3").resolve(strict=False)


def create_default_replay_cache(*, maximum_entries: int = 10_000) -> ReplayCache:
    """Create a replay cache in a private directory outside received-file locations."""

    database_path = default_replay_database_path()
    database_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name != "nt":
        database_path.parent.chmod(0o700)
    cache = ReplayCache(database_path, maximum_entries=maximum_entries)
    if os.name != "nt":
        cache.database_path.chmod(0o600)
    return cache


def _validate_identifier(value: bytes, length: int, name: str) -> None:
    if not isinstance(value, bytes) or len(value) != length:
        raise ValueError(f"{name} must be exactly {length} bytes")


class PersistentReplayTokenSet(MutableSet[bytes]):
    """One-session MutableSet adapter consumed by the secure-container decoder."""

    def __init__(
        self,
        cache: ReplayCache,
        *,
        session_id: bytes,
        request_nonce: bytes,
        expires_at: int,
        now: int | None = None,
    ) -> None:
        _validate_identifier(session_id, 16, "session ID")
        _validate_identifier(request_nonce, 32, "request nonce")
        self.cache = cache
        self.session_id = session_id
        self.request_nonce = request_nonce
        self.expires_at = expires_at
        self.now = now

    def __contains__(self, value: object) -> bool:
        return isinstance(value, bytes) and self.cache.is_consumed(
            replay_token=value,
            now=self.now,
        )

    def add(self, value: bytes) -> None:
        self.cache.consume(
            session_id=self.session_id,
            request_nonce=self.request_nonce,
            replay_token=value,
            expires_at=self.expires_at,
            now=self.now,
        )

    def discard(self, value: bytes) -> None:
        raise ReplayError("consumed replay tokens cannot be removed")

    def __iter__(self) -> Iterator[bytes]:
        return iter(())

    def __len__(self) -> int:
        return 0
