"""Traceable protections currently applied to local HTML responses."""

import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone

from flask import current_app


def record_protection_action(threat_type, action, result, metadata=None):
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    details = json.dumps(metadata or {}, ensure_ascii=False, allow_nan=False)
    with closing(sqlite3.connect(current_app.config["DATABASE_PATH"])) as connection:
        with connection:
            cursor = connection.execute(
                """INSERT INTO protection_actions
                   (threat_type, action, occurred_at, result, metadata_json)
                   VALUES (?, ?, ?, ?, ?)""",
                (threat_type, action, timestamp, result, details),
            )
            return cursor.lastrowid


def get_protection_summary():
    with closing(sqlite3.connect(current_app.config["DATABASE_PATH"])) as connection:
        count = connection.execute("SELECT COUNT(*) FROM protection_actions").fetchone()[0]
    return {"total": count}


def get_recent_protection_actions(limit=8):
    with closing(sqlite3.connect(current_app.config["DATABASE_PATH"])) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            """SELECT id, threat_type, action, occurred_at, result, metadata_json
               FROM protection_actions ORDER BY id DESC LIMIT ?""",
            (limit,),
        ).fetchall()
    return [
        {
            "id": row["id"],
            "threat_type": row["threat_type"],
            "action": row["action"],
            "occurred_at": row["occurred_at"],
            "result": row["result"],
            "metadata": json.loads(row["metadata_json"]),
        }
        for row in rows
    ]
