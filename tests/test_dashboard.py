import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from cyberguard import create_app
from cyberguard.logs.collector import collect_event


class DashboardPageTest(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        database_path = Path(self.temp_dir.name) / "test.sqlite3"
        self.app = create_app({"TESTING": True, "DATABASE_PATH": database_path})
        self.app_context = self.app.app_context()
        self.app_context.push()
        self.client = self.app.test_client()

    def tearDown(self):
        self.app_context.pop()
        self.temp_dir.cleanup()

    def test_homepage_renders_dashboard(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"CyberGuard Dashboard", response.data)
        self.assertIn(b"LIVE LOCAL DATA", response.data)
        self.assertIn(b"Attack Simulation", response.data)

    def test_dashboard_uses_strict_local_content_security_policy(self):
        response = self.client.get("/")
        policy = response.headers["Content-Security-Policy"]
        self.assertIn("script-src 'self'", policy)
        self.assertIn("style-src 'self'", policy)
        self.assertIn("object-src 'none'", policy)
        self.assertNotIn("'unsafe-inline'", policy)
        self.assertNotIn("style=", response.get_data(as_text=True))

    def test_dashboard_empty_counts_come_from_database(self):
        response = self.client.get("/")
        page = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn('data-total-events="0"', page)
        self.assertIn('data-xss-events="0"', page)
        self.assertIn('data-total-alerts="0"', page)
        self.assertIn('data-protection-actions="1"', page)
        self.assertIn("Aucune alerte enregistrée", page)

    def test_dashboard_displays_real_events_and_alerts(self):
        event_id = collect_event(
            "simulation_xss", "target_lab", "XSS-like test string received",
            {"payload": "<script>demo</script>", "executed": False, "simulation": True},
        )
        response = self.client.get("/")
        page = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn('data-total-events="1"', page)
        self.assertIn('data-xss-events="1"', page)
        self.assertIn('data-total-alerts="1"', page)
        self.assertIn('data-protection-actions="1"', page)
        self.assertIn("Indicateur XSS dans une entrée", page)
        self.assertIn(f"{event_id}", page)
        self.assertIn("XSS-like test string received", page)

    def test_dashboard_status_controls_include_csrf_and_api_target(self):
        collect_event(
            "simulation_mitm", "target_lab", "Fictional interception",
            {"simulation": True, "scenario": "interception_attempt"},
        )
        page = self.client.get("/").get_data(as_text=True)
        self.assertIn("X-CSRF-Token", page)
        self.assertIn("/api/alerts/1/status", page)
        self.assertIn("in_progress", page)

    def test_session_cookie_uses_documented_browser_flags(self):
        response = self.client.get("/")
        cookie = response.headers["Set-Cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)

    def test_output_safeguard_action_is_saved_in_sqlite(self):
        self.client.get("/")
        with closing(sqlite3.connect(self.app.config["DATABASE_PATH"])) as connection:
            row = connection.execute(
                "SELECT threat_type, action, result FROM protection_actions"
            ).fetchone()
        self.assertEqual(row, ("XSS", "contextual_output_encoding_and_csp", "applied"))


if __name__ == "__main__":
    unittest.main()
