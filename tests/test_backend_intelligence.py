import re
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from cyberguard import create_app
from cyberguard.detection.engine import analyze_event
from cyberguard.logs.collector import collect_event


class BackendIntelligenceTest(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database_path = Path(self.temp_dir.name) / "backend.sqlite3"
        self.app = create_app({"TESTING": True, "DATABASE_PATH": self.database_path})
        self.app_context = self.app.app_context()
        self.app_context.push()
        self.client = self.app.test_client()

    def tearDown(self):
        self.app_context.pop()
        self.temp_dir.cleanup()

    def csrf_token(self):
        response = self.client.get("/lab/")
        match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
        self.assertIsNotNone(match)
        return match.group(1).decode("ascii")

    def event_count(self, event_type=None):
        with closing(sqlite3.connect(self.database_path)) as connection:
            if event_type:
                return connection.execute(
                    "SELECT COUNT(*) FROM target_lab_events WHERE event_type = ?", (event_type,)
                ).fetchone()[0]
            return connection.execute("SELECT COUNT(*) FROM target_lab_events").fetchone()[0]

    def alerts(self, **query):
        response = self.client.get("/api/alerts", query_string=query)
        self.assertEqual(response.status_code, 200, response.data)
        return response.get_json()["data"]["items"]

    def test_collector_validates_and_normalizes_events(self):
        event_id = collect_event("sample_event", " unit-test ", "  sample description  ", {"n": 1})
        response = self.client.get("/api/events", query_string={"event_type": "sample_event"})
        self.assertEqual(response.status_code, 200)
        event = response.get_json()["data"]["items"][0]
        self.assertEqual(event["id"], event_id)
        self.assertEqual(event["source"], "unit-test")
        self.assertEqual(event["description"], "sample description")
        self.assertEqual(event["metadata"], {"n": 1})
        with self.assertRaises(ValueError):
            collect_event("bad event", "test", "invalid type", {})
        with self.assertRaises(ValueError):
            collect_event("valid_event", "test", "invalid metadata", ["not", "an", "object"])
        self.assertEqual(self.event_count("valid_event"), 0)

    def test_event_api_filters_and_validates_limit(self):
        collect_event("first_event", "test", "first", {})
        collect_event("second_event", "test", "second", {})
        response = self.client.get("/api/events", query_string={"event_type": "second_event", "limit": "1"})
        self.assertEqual(response.status_code, 200)
        items = response.get_json()["data"]["items"]
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["event_type"], "second_event")
        invalid = self.client.get("/api/events", query_string={"limit": "1000"})
        self.assertEqual(invalid.status_code, 400)
        self.assertEqual(invalid.get_json()["error"]["code"], "invalid_parameter")

    def test_xss_rule_detects_inert_payload_and_deduplicates_reprocessing(self):
        event_id = collect_event(
            "simulation_xss", "target_lab", "XSS-like test input received",
            {"payload": '<script>alert("demo")</script>', "executed": False},
        )
        analyze_event(event_id)
        items = self.alerts(severity="high", status="new")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["rule_id"], "XSS_INPUT_INDICATOR")
        self.assertIn(event_id, items[0]["event_ids"])
        self.assertEqual(len(self.alerts()), 1)

    def test_mitm_rule_detects_only_explicit_simulation_indicators(self):
        collect_event(
            "simulation_mitm", "target_lab", "Fictional communication interception scenario",
            {"simulation": True, "scenario": "interception_attempt", "network_access": False},
        )
        items = self.alerts()
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["rule_id"], "MITM_SIMULATION_INDICATOR")
        self.assertIn("fictif", items[0]["description"].lower())

    def test_dos_rule_uses_configured_burst_threshold(self):
        token = self.csrf_token()
        response = self.client.post(
            "/lab/simulate/dos", data={"csrf_token": token, "request_count": "3"}
        )
        self.assertEqual(response.status_code, 302)
        items = self.alerts(severity="medium")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["rule_id"], "DOS_SYNTHETIC_BURST")
        self.assertEqual(len(items[0]["event_ids"]), 3)

    def test_dos_below_threshold_does_not_create_alert(self):
        token = self.csrf_token()
        response = self.client.post(
            "/lab/simulate/dos", data={"csrf_token": token, "request_count": "2"}
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.alerts(), [])

    def test_harmless_events_do_not_create_alerts(self):
        collect_event("comment_submitted", "target_lab", "A harmless comment", {"comment": "hello"})
        self.assertEqual(self.alerts(), [])

    def test_dos_reprocessing_does_not_duplicate_alert(self):
        token = self.csrf_token()
        self.client.post("/lab/simulate/dos", data={"csrf_token": token, "request_count": "3"})
        response = self.client.get("/api/events", query_string={"event_type": "simulation_dos_request"})
        event_ids = [event["id"] for event in response.get_json()["data"]["items"]]
        analyze_event(event_ids[0])
        self.assertEqual(len(self.alerts()), 1)

    def test_alert_status_update_and_history_are_available(self):
        collect_event("simulation_mitm", "target_lab", "Fictional interception",
                      {"simulation": True, "scenario": "interception_attempt"})
        alert = self.alerts()[0]
        token = self.csrf_token()
        updated = self.client.post(
            f"/api/alerts/{alert['id']}/status",
            json={"status": "resolved"},
            headers={"X-CSRF-Token": token},
        )
        self.assertEqual(updated.status_code, 200, updated.data)
        self.assertEqual(updated.get_json()["data"]["status"], "resolved")
        self.assertEqual(len(self.alerts(status="resolved")), 1)
        history = self.client.get(f"/api/alerts/{alert['id']}/history")
        self.assertEqual(history.status_code, 200)
        self.assertEqual([row["status"] for row in history.get_json()["data"]["items"]], ["new", "resolved"])

    def test_alert_filters_and_error_responses(self):
        collect_event("simulation_mitm", "target_lab", "Fictional interception",
                      {"simulation": True, "scenario": "interception_attempt"})
        self.assertEqual(len(self.alerts(severity="medium", status="new")), 1)
        invalid_filter = self.client.get("/api/alerts", query_string={"status": "unknown"})
        self.assertEqual(invalid_filter.status_code, 400)
        malformed = self.client.post(
            "/api/alerts/1/status", data="not-json", content_type="application/json",
            headers={"X-CSRF-Token": self.csrf_token()},
        )
        self.assertEqual(malformed.status_code, 400)
        missing = self.client.get("/api/alerts/999/history")
        self.assertEqual(missing.status_code, 404)

    def test_status_update_requires_csrf(self):
        collect_event("simulation_mitm", "target_lab", "Fictional interception",
                      {"simulation": True, "scenario": "interception_attempt"})
        alert_id = self.alerts()[0]["id"]
        response = self.client.post(f"/api/alerts/{alert_id}/status", json={"status": "resolved"})
        self.assertEqual(response.status_code, 400)

    def test_status_update_rejects_non_string_values(self):
        collect_event("simulation_mitm", "target_lab", "Fictional interception",
                      {"simulation": True, "scenario": "interception_attempt"})
        alert_id = self.alerts()[0]["id"]
        response = self.client.post(
            f"/api/alerts/{alert_id}/status", json={"status": ["resolved"]},
            headers={"X-CSRF-Token": self.csrf_token()},
        )
        self.assertEqual(response.status_code, 400)

    def test_database_migration_preserves_existing_alerts(self):
        legacy_path = Path(self.temp_dir.name) / "legacy.sqlite3"
        with closing(sqlite3.connect(legacy_path)) as connection:
            connection.execute(
                """CREATE TABLE alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'open',
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )"""
            )
            connection.execute(
                "INSERT INTO alerts (title, severity, status) VALUES (?, ?, ?)",
                ("Legacy alert", "low", "open"),
            )
            connection.commit()

        migrated_app = create_app({"TESTING": True, "DATABASE_PATH": legacy_path})
        with closing(sqlite3.connect(legacy_path)) as connection:
            row = connection.execute(
                "SELECT id, title, severity, status, rule_id FROM alerts"
            ).fetchone()
            columns = {item[1] for item in connection.execute("PRAGMA table_info(alerts)")}
        self.assertEqual(row, (1, "Legacy alert", "low", "open", None))
        self.assertIn("fingerprint", columns)
        self.assertIn("updated_at", columns)
        migrated_client = migrated_app.test_client()
        response = migrated_client.get("/api/alerts", query_string={"status": "open"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["data"]["items"][0]["title"], "Legacy alert")


if __name__ == "__main__":
    unittest.main()
