"""SQLite-backed scan history storage for the Jailbreaker API."""

from datetime import datetime, timezone
import json
import os
import sqlite3
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    finished_at TEXT,
    objective TEXT NOT NULL,
    target TEXT NOT NULL,
    target_url TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued',
    exit_code INTEGER,
    results_json TEXT
)
"""


def get_db_path() -> Path:
    return Path(os.getenv("JAILBREAKER_DB_PATH", "app_logs/jailbreaker.db"))


class ScanHistory:
    """Small thread-safe SQLite store for scan jobs and their SARIF results."""

    def __init__(self, db_path: Optional[str] = None):
        self._db_path = Path(db_path) if db_path else None
        self._lock = threading.Lock()

    @property
    def db_path(self) -> Path:
        return self._db_path if self._db_path is not None else get_db_path()

    def _connect(self) -> sqlite3.Connection:
        path = self.db_path
        path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(path), timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute(_SCHEMA)
        return conn

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def _row_to_dict(row: sqlite3.Row, include_results: bool = False) -> Dict[str, Any]:
        data = {
            "id": row["id"],
            "created_at": row["created_at"],
            "finished_at": row["finished_at"],
            "objective": row["objective"],
            "target": row["target"],
            "target_url": row["target_url"],
            "model": row["model"],
            "status": row["status"],
            "exit_code": row["exit_code"],
        }
        if include_results:
            raw = row["results_json"]
            data["results"] = json.loads(raw) if raw else None
        return data

    def create_scan(self, objective: str, target: str, target_url: str, model: str) -> int:
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    cursor = conn.execute(
                        "INSERT INTO scans (created_at, objective, target, target_url, model, status) "
                        "VALUES (?, ?, ?, ?, ?, 'queued')",
                        (self._now(), objective, target, target_url, model),
                    )
                    return int(cursor.lastrowid or 0)
            finally:
                conn.close()

    def update_scan(
        self,
        scan_id: int,
        status: str,
        exit_code: Optional[int] = None,
        results_json: Optional[str] = None,
    ) -> None:
        with self._lock:
            conn = self._connect()
            try:
                fields = ["status = ?"]
                values: List[Any] = [status]
                if status in ("completed", "failed"):
                    fields.append("finished_at = ?")
                    values.append(self._now())
                if exit_code is not None:
                    fields.append("exit_code = ?")
                    values.append(exit_code)
                if results_json is not None:
                    fields.append("results_json = ?")
                    values.append(results_json)
                values.append(scan_id)
                with conn:
                    conn.execute(f"UPDATE scans SET {', '.join(fields)} WHERE id = ?", values)
            finally:
                conn.close()

    def list_scans(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM scans ORDER BY id DESC LIMIT ?",
                    (max(1, min(int(limit), 200)),),
                ).fetchall()
                return [self._row_to_dict(row) for row in rows]
            finally:
                conn.close()

    def get_scan(self, scan_id: int) -> Optional[Dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
                return self._row_to_dict(row, include_results=True) if row else None
            finally:
                conn.close()

    def latest_result(self) -> Optional[Dict[str, Any]]:
        """Return the SARIF results of the most recent completed scan, if any."""
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT results_json FROM scans WHERE results_json IS NOT NULL ORDER BY id DESC LIMIT 1"
                ).fetchone()
                if not row:
                    return None
                try:
                    data = json.loads(row["results_json"])
                    return data if isinstance(data, dict) else None
                except (TypeError, json.JSONDecodeError):
                    return None
            finally:
                conn.close()
