"""SQLite persistence layer for URLShield scan history and dashboard metrics."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "urlshield.db"


@contextmanager
def get_connection(db_path: Path | str = DEFAULT_DB_PATH) -> Iterator[sqlite3.Connection]:
    """Yield a SQLite connection with row factory enabled."""
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db(db_path: Path | str = DEFAULT_DB_PATH) -> None:
    """Create the scans table if it does not already exist."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                prediction TEXT NOT NULL,
                confidence REAL,
                risk_level TEXT NOT NULL,
                probabilities_json TEXT,
                features_json TEXT,
                status TEXT NOT NULL DEFAULT 'completed',
                scanned_at TEXT NOT NULL
            )
            """
        )


def record_scan(
    url: str,
    prediction: str,
    confidence: float | None,
    risk_level: str,
    probabilities: dict[str, float] | None,
    features: dict[str, Any],
    scanned_at: str,
    status: str = "completed",
    db_path: Path | str = DEFAULT_DB_PATH,
) -> int:
    """Insert a scan record and return its row ID."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO scan_history (
                url, prediction, confidence, risk_level,
                probabilities_json, features_json, status, scanned_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                url,
                prediction,
                confidence,
                risk_level,
                json.dumps(probabilities) if probabilities is not None else None,
                json.dumps(features),
                status,
                scanned_at,
            ),
        )
        return int(cursor.lastrowid)


def get_scan_history(
    limit: int = 100,
    db_path: Path | str = DEFAULT_DB_PATH,
) -> list[dict[str, Any]]:
    """Return recent scan records ordered newest-first."""
    init_db(db_path)
    safe_limit = max(1, min(int(limit), 500))
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, url, prediction, confidence, risk_level,
                   probabilities_json, features_json, status, scanned_at
            FROM scan_history
            ORDER BY id DESC
            LIMIT ?
            """,
            (safe_limit,),
        ).fetchall()

    results: list[dict[str, Any]] = []
    for row in rows:
        results.append(
            {
                "id": row["id"],
                "url": row["url"],
                "prediction": row["prediction"],
                "confidence": row["confidence"],
                "risk_level": row["risk_level"],
                "probabilities": json.loads(row["probabilities_json"])
                if row["probabilities_json"]
                else None,
                "features": json.loads(row["features_json"])
                if row["features_json"]
                else {},
                "status": row["status"],
                "scanned_at": row["scanned_at"],
            }
        )
    return results


def get_dashboard_summary(db_path: Path | str = DEFAULT_DB_PATH) -> dict[str, Any]:
    """Compute real aggregate scan counts from persisted scan history."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT prediction, COUNT(*) AS cnt
            FROM scan_history
            GROUP BY prediction
            """
        ).fetchall()

    category_counts: dict[str, int] = {
        "benign": 0,
        "defacement": 0,
        "phishing": 0,
        "malware": 0,
    }
    total_scans = 0
    for row in rows:
        pred = str(row["prediction"]).lower()
        cnt = int(row["cnt"])
        total_scans += cnt
        category_counts[pred] = category_counts.get(pred, 0) + cnt

    benign_count = category_counts.get("benign", 0)
    threats_count = total_scans - benign_count

    return {
        "total_scans": total_scans,
        "benign_count": benign_count,
        "threats_count": threats_count,
        "category_counts": category_counts,
    }


def clear_scan_history(db_path: Path | str = DEFAULT_DB_PATH) -> int:
    """Delete all stored scan records and return how many rows were removed."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        cursor = conn.execute("DELETE FROM scan_history")
        return int(cursor.rowcount)
