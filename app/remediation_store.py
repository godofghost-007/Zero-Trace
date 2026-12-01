"""Durable, owner-scoped storage for the Intel Guard remediation queue.

The queue used to live in browser ``localStorage``, which meant a refresh in a
different browser lost every script and the server never saw the work. This
store keeps the queue on the engine so refresh, audit, and run history are real.

Only JSON payloads are stored. Execution state is written by the API layer; this
module never runs anything.
"""

from __future__ import annotations

from contextlib import contextmanager
import json
from pathlib import Path
import sqlite3
from threading import RLock
from typing import Any, Iterator


class RemediationStore:
    """SQLite-backed remediation queue with per-owner isolation."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = RLock()
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA busy_timeout=5000")
        return connection

    @contextmanager
    def _session(self) -> Iterator[sqlite3.Connection]:
        connection = self._connect()
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _initialize(self) -> None:
        with self._lock, self._session() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS remediation_items (
                    remediation_id TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    payload TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS remediation_owner_idx
                    ON remediation_items (owner_id, updated_at);
                """
            )

    def ping(self) -> bool:
        try:
            with self._session() as connection:
                connection.execute("SELECT 1").fetchone()
            return True
        except sqlite3.Error:
            return False

    def save(self, item: dict[str, Any]) -> None:
        payload = json.dumps(item, sort_keys=True, default=str)
        with self._lock, self._session() as connection:
            connection.execute(
                """
                INSERT INTO remediation_items
                    (remediation_id, owner_id, status, updated_at, payload)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(remediation_id) DO UPDATE SET
                    status = excluded.status,
                    updated_at = excluded.updated_at,
                    payload = excluded.payload
                """,
                (
                    str(item["remediationId"]),
                    str(item["ownerId"]),
                    str(item["status"]),
                    str(item["updatedAt"]),
                    payload,
                ),
            )

    def get(self, remediation_id: str) -> dict[str, Any] | None:
        with self._session() as connection:
            row = connection.execute(
                "SELECT payload FROM remediation_items WHERE remediation_id = ?",
                (remediation_id,),
            ).fetchone()
        if row is None:
            return None
        return json.loads(row["payload"])

    def list_for_owner(
        self,
        owner_id: str,
        *,
        from_date: str | None = None,
        to_date: str | None = None,
        day: str | None = None,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        with self._session() as connection:
            rows = connection.execute(
                """
                SELECT payload FROM remediation_items
                WHERE owner_id = ?
                ORDER BY updated_at DESC
                LIMIT ?
                """,
                (owner_id, max(1, min(limit, 2000))),
            ).fetchall()
        items = [json.loads(row["payload"]) for row in rows]
        if day:
            items = [
                item for item in items
                if str(item.get("createdAt", "")).startswith(day)
            ]
        if from_date:
            items = [
                item for item in items
                if str(item.get("createdAt", "")) >= from_date
            ]
        if to_date:
            items = [
                item for item in items
                if str(item.get("createdAt", "")) <= to_date + "T23:59:59"
            ]
        return items

    def delete(self, remediation_id: str, owner_id: str) -> bool:
        with self._lock, self._session() as connection:
            cursor = connection.execute(
                """
                DELETE FROM remediation_items
                WHERE remediation_id = ? AND owner_id = ?
                """,
                (remediation_id, owner_id),
            )
            return cursor.rowcount > 0

    def count(self) -> int:
        with self._session() as connection:
            row = connection.execute(
                "SELECT COUNT(*) AS total FROM remediation_items"
            ).fetchone()
        return int(row["total"]) if row is not None else 0
