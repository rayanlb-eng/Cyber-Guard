"""Shared SQLite event writer and reader for the Target Lab."""

import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone

from flask import current_app


def record_event(event_type, source, description, metadata=None):
    """Compatibility entry point that uses the centralized collector."""
    from cyberguard.logs.collector import collect_event

    return collect_event(event_type, source, description, metadata)


def insert_event(event_type, source, description, metadata, occurred_at=None):
    """Persist one normalized event and return its identifier."""
    serialized_metadata = json.dumps(metadata, ensure_ascii=False, allow_nan=False)
    timestamp = occurred_at or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    with closing(sqlite3.connect(current_app.config["DATABASE_PATH"])) as connection:
        with connection:
            cursor = connection.execute(
                """INSERT INTO target_lab_events
                   (event_type, source, description, occurred_at, metadata_json)
                   VALUES (?, ?, ?, ?, ?)""",
                (event_type, source, description, timestamp, serialized_metadata),
            )
            return cursor.lastrowid


def get_event(event_id):
    with closing(sqlite3.connect(current_app.config["DATABASE_PATH"])) as connection:
        connection.row_factory = sqlite3.Row
        row = connection.execute(
            """SELECT id, event_type, source, description, occurred_at, metadata_json
               FROM target_lab_events WHERE id = ?""",
            (event_id,),
        ).fetchone()
    return _decode_event(row) if row else None


def get_recent_events(limit=50, event_type=None):
    """Return recent events with metadata decoded for display/consumers."""
    with closing(sqlite3.connect(current_app.config["DATABASE_PATH"])) as connection:
        connection.row_factory = sqlite3.Row
        if event_type:
            rows = connection.execute(
                """SELECT id, event_type, source, description, occurred_at, metadata_json
                   FROM target_lab_events WHERE event_type = ? ORDER BY id DESC LIMIT ?""",
                (event_type, limit),
            ).fetchall()
        else:
            rows = connection.execute(
                """SELECT id, event_type, source, description, occurred_at, metadata_json
                   FROM target_lab_events ORDER BY id DESC LIMIT ?""",
                (limit,),
            ).fetchall()
    return [_decode_event(row) for row in rows]


def get_events_since(event_type, timestamp):
    with closing(sqlite3.connect(current_app.config["DATABASE_PATH"])) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            """SELECT id, event_type, source, description, occurred_at, metadata_json
               FROM target_lab_events
               WHERE event_type = ? AND occurred_at >= ? ORDER BY id""",
            (event_type, timestamp),
        ).fetchall()
    return [_decode_event(row) for row in rows]


def get_dashboard_event_summary():
    with closing(sqlite3.connect(current_app.config["DATABASE_PATH"])) as connection:
        row = connection.execute(
            """SELECT COUNT(*),
                      SUM(CASE WHEN event_type = 'simulation_xss' THEN 1 ELSE 0 END),
                      SUM(CASE WHEN event_type = 'simulation_mitm' THEN 1 ELSE 0 END),
                      SUM(CASE WHEN event_type = 'simulation_dos_request' THEN 1 ELSE 0 END)
               FROM target_lab_events"""
        ).fetchone()
    return {
        "total": row[0],
        "xss": row[1] or 0,
        "mitm": row[2] or 0,
        "dos": row[3] or 0,
    }


def _decode_event(row):
    return {
        "id": row["id"],
        "event_type": row["event_type"],
        "source": row["source"],
        "description": row["description"],
        "occurred_at": row["occurred_at"],
        "metadata": json.loads(row["metadata_json"]),
    }
