"""SQLite-backed alert creation, filtering, status changes, and history."""

import sqlite3
from contextlib import closing
from datetime import datetime, timezone

from flask import current_app

ALERT_STATUSES = {"new", "in_progress", "resolved"}
FILTER_STATUSES = ALERT_STATUSES | {"open"}
ALERT_SEVERITIES = {"low", "medium", "high", "critical"}


def create_or_update_alert(rule, event_ids, description, fingerprint):
    """Create one deduplicated alert and associate every triggering event."""
    if not event_ids:
        raise ValueError("An alert must reference at least one event.")
    now = _utc_timestamp()
    with closing(_connect()) as connection:
        with connection:
            cursor = connection.execute(
                """INSERT OR IGNORE INTO alerts
                   (title, severity, status, created_at, rule_id, rule_name,
                    event_type, description, fingerprint, updated_at)
                   VALUES (?, ?, 'new', ?, ?, ?, ?, ?, ?, ?)""",
                (rule["name"], rule["severity"], now, rule["id"], rule["name"],
                 rule["event_type"], description, fingerprint, now),
            )
            created = cursor.rowcount == 1
            row = connection.execute(
                "SELECT id FROM alerts WHERE fingerprint = ?", (fingerprint,)
            ).fetchone()
            alert_id = row[0]
            if created:
                connection.execute(
                    """INSERT INTO alert_status_history
                       (alert_id, previous_status, new_status, changed_at)
                       VALUES (?, NULL, 'new', ?)""",
                    (alert_id, now),
                )
            connection.executemany(
                "INSERT OR IGNORE INTO alert_events(alert_id, event_id) VALUES (?, ?)",
                [(alert_id, event_id) for event_id in event_ids],
            )
    return alert_id, created


def list_alerts(severity=None, status=None, limit=100):
    clauses = []
    parameters = []
    if severity:
        clauses.append("severity = ?")
        parameters.append(severity)
    if status:
        clauses.append("status = ?")
        parameters.append(status)
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with closing(_connect()) as connection:
        rows = connection.execute(
            f"""SELECT id, title, severity, status, created_at, rule_id,
                       rule_name, event_type, description, updated_at
                FROM alerts {where_sql} ORDER BY id DESC LIMIT ?""",
            (*parameters, limit),
        ).fetchall()
        return [_serialize_alert(connection, row) for row in rows]


def get_alert_summary():
    with closing(_connect()) as connection:
        total = connection.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        severity_counts = dict(
            connection.execute("SELECT severity, COUNT(*) FROM alerts GROUP BY severity").fetchall()
        )
        status_counts = dict(
            connection.execute("SELECT status, COUNT(*) FROM alerts GROUP BY status").fetchall()
        )
    return {
        "total": total,
        "by_severity": {severity: severity_counts.get(severity, 0)
                        for severity in sorted(ALERT_SEVERITIES)},
        "by_status": {status: status_counts.get(status, 0)
                      for status in ("new", "in_progress", "resolved", "open")},
    }


def get_alert(alert_id):
    with closing(_connect()) as connection:
        row = connection.execute(
            """SELECT id, title, severity, status, created_at, rule_id,
                      rule_name, event_type, description, updated_at
               FROM alerts WHERE id = ?""",
            (alert_id,),
        ).fetchone()
        return _serialize_alert(connection, row) if row else None


def update_alert_status(alert_id, new_status):
    if new_status not in ALERT_STATUSES:
        raise ValueError("status must be new, in_progress, or resolved.")
    now = _utc_timestamp()
    with closing(_connect()) as connection:
        with connection:
            row = connection.execute(
                "SELECT status FROM alerts WHERE id = ?", (alert_id,)
            ).fetchone()
            if row is None:
                return None
            previous_status = row[0]
            if previous_status != new_status:
                connection.execute(
                    "UPDATE alerts SET status = ?, updated_at = ? WHERE id = ?",
                    (new_status, now, alert_id),
                )
                connection.execute(
                    """INSERT INTO alert_status_history
                       (alert_id, previous_status, new_status, changed_at)
                       VALUES (?, ?, ?, ?)""",
                    (alert_id, previous_status, new_status, now),
                )
            row = connection.execute(
                """SELECT id, title, severity, status, created_at, rule_id,
                          rule_name, event_type, description, updated_at
                   FROM alerts WHERE id = ?""",
                (alert_id,),
            ).fetchone()
            return _serialize_alert(connection, row)


def get_alert_history(alert_id):
    with closing(_connect()) as connection:
        exists = connection.execute("SELECT 1 FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not exists:
            return None
        rows = connection.execute(
            """SELECT id, previous_status, new_status AS status, changed_at
               FROM alert_status_history WHERE alert_id = ? ORDER BY id""",
            (alert_id,),
        ).fetchall()
    return [
        {"id": row[0], "previous_status": row[1], "status": row[2], "changed_at": row[3]}
        for row in rows
    ]


def _serialize_alert(connection, row):
    event_rows = connection.execute(
        "SELECT event_id FROM alert_events WHERE alert_id = ? ORDER BY event_id",
        (row[0],),
    ).fetchall()
    return {
        "id": row[0],
        "title": row[1],
        "severity": row[2],
        "status": row[3],
        "created_at": row[4],
        "rule_id": row[5],
        "rule_name": row[6],
        "event_type": row[7],
        "description": row[8] or row[1],
        "updated_at": row[9],
        "event_ids": [event_row[0] for event_row in event_rows],
    }


def _connect():
    connection = sqlite3.connect(current_app.config["DATABASE_PATH"])
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def _utc_timestamp():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
