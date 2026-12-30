"""SQLite connection helpers and initial schema setup."""

import sqlite3
from contextlib import closing
from pathlib import Path


def initialize_database(database_path):
    path = Path(database_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as connection:
        with connection:
            connection.execute(
                """CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    category TEXT NOT NULL,
                    message TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )"""
            )
            connection.execute(
                """CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'open',
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    rule_id TEXT,
                    rule_name TEXT,
                    event_type TEXT,
                    description TEXT,
                    fingerprint TEXT,
                    updated_at TEXT
                )"""
            )
            connection.execute(
                """CREATE TABLE IF NOT EXISTS target_lab_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    source TEXT NOT NULL,
                    description TEXT NOT NULL,
                    occurred_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    metadata_json TEXT NOT NULL DEFAULT '{}'
                )"""
            )
            _ensure_alert_columns(connection)
            connection.execute(
                """CREATE TABLE IF NOT EXISTS alert_events (
                    alert_id INTEGER NOT NULL REFERENCES alerts(id),
                    event_id INTEGER NOT NULL REFERENCES target_lab_events(id),
                    PRIMARY KEY (alert_id, event_id)
                )"""
            )
            connection.execute(
                """CREATE TABLE IF NOT EXISTS alert_status_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_id INTEGER NOT NULL REFERENCES alerts(id),
                    previous_status TEXT,
                    new_status TEXT NOT NULL,
                    changed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )"""
            )
            connection.execute(
                """CREATE TABLE IF NOT EXISTS protection_actions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    threat_type TEXT NOT NULL,
                    action TEXT NOT NULL,
                    occurred_at TEXT NOT NULL,
                    result TEXT NOT NULL,
                    metadata_json TEXT NOT NULL DEFAULT '{}'
                )"""
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_target_lab_events_time "
                "ON target_lab_events(occurred_at DESC, id DESC)"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_target_lab_events_type_time "
                "ON target_lab_events(event_type, occurred_at DESC)"
            )
            connection.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_fingerprint "
                "ON alerts(fingerprint) WHERE fingerprint IS NOT NULL"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_alerts_severity_status "
                "ON alerts(severity, status, created_at DESC)"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_protection_actions_time "
                "ON protection_actions(occurred_at DESC, id DESC)"
            )


def _ensure_alert_columns(connection):
    existing_columns = {
        row[1] for row in connection.execute("PRAGMA table_info(alerts)").fetchall()
    }
    required_columns = {
        "rule_id": "TEXT",
        "rule_name": "TEXT",
        "event_type": "TEXT",
        "description": "TEXT",
        "fingerprint": "TEXT",
        "updated_at": "TEXT",
    }
    for column_name, column_type in required_columns.items():
        if column_name not in existing_columns:
            connection.execute(f"ALTER TABLE alerts ADD COLUMN {column_name} {column_type}")
