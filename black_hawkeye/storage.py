"""SQLite persistence for scan history."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from black_hawkeye.models import ScanResult


class ScanStore:
    """Persist completed scan results in a local SQLite database."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            connection.execute("CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY, target TEXT NOT NULL, started_at TEXT NOT NULL, result_json TEXT NOT NULL)")

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path)

    def save(self, result: ScanResult) -> int:
        """Save a scan and return its database identifier."""
        with self._connect() as connection:
            cursor = connection.execute("INSERT INTO scans(target, started_at, result_json) VALUES (?, ?, ?)",
                                        (result.target, result.started_at, json.dumps(result.to_dict())))
            return int(cursor.lastrowid)

    def recent(self, limit: int = 10) -> list[dict[str, object]]:
        """Return recent scan summaries."""
        if not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")
        with self._connect() as connection:
            rows = connection.execute("SELECT id, target, started_at FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [{"id": row[0], "target": row[1], "started_at": row[2]} for row in rows]
