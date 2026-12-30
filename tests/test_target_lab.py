import re
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from cyberguard import create_app


class TargetLabTest(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database_path = Path(self.temp_dir.name) / "test.sqlite3"
        self.app = create_app({"TESTING": True, "DATABASE_PATH": self.database_path})
        self.client = self.app.test_client()

    def tearDown(self):
        self.temp_dir.cleanup()

    def csrf_token(self, page="/"):
        response = self.client.get(f"/lab{page}")
        match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
        self.assertIsNotNone(match)
        return match.group(1).decode("ascii")

    def events(self, event_type=None):
        with closing(sqlite3.connect(self.database_path)) as connection:
            if event_type:
                return connection.execute(
                    "SELECT id, event_type, source, description, metadata_json "
                    "FROM target_lab_events WHERE event_type = ? ORDER BY id",
                    (event_type,),
                ).fetchall()
            return connection.execute("SELECT COUNT(*) FROM target_lab_events").fetchone()[0]

    def test_lab_home_records_page_visit(self):
        response = self.client.get("/lab/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Target Lab", response.data)
        self.assertIn(b"ENVIRONNEMENT LOCAL", response.data)
        self.assertEqual(len(self.events("page_visit")), 1)

    def test_demo_login_records_event_without_real_account(self):
        token = self.csrf_token("/login")
        response = self.client.post("/lab/login", data={"csrf_token": token, "username": "Etudiant"})
        self.assertEqual(response.status_code, 302)
        event = self.events("demo_login")[0]
        self.assertEqual(event[2], "target_lab")
        self.assertIn('"account": "demo_only"', event[4])

    def test_xss_like_text_is_stored_but_html_escaped(self):
        token = self.csrf_token()
        payload = '<script>alert("demo")</script>'
        response = self.client.post("/lab/simulate/xss", data={"csrf_token": token, "payload": payload})
        self.assertEqual(response.status_code, 302)
        activity_response = self.client.get("/lab/activity")
        self.assertIn(b"&lt;script&gt;", activity_response.data)
        self.assertNotIn(payload.encode(), activity_response.data)
        self.assertIn('"executed": false', self.events("simulation_xss")[0][4])

    def test_activity_page_explains_immediate_rule_analysis(self):
        response = self.client.get("/lab/activity")
        page = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("analysé immédiatement par les règles locales", page)
        self.assertNotIn("ne déclenche aucune détection", page)

    def test_mitm_is_only_a_fictional_event(self):
        token = self.csrf_token()
        response = self.client.post("/lab/simulate/mitm", data={"csrf_token": token})
        self.assertEqual(response.status_code, 302)
        event = self.events("simulation_mitm")[0]
        self.assertIn('"network_access": false', event[4])

    def test_dos_simulation_is_capped_and_invalid_count_is_rejected(self):
        token = self.csrf_token()
        rejected = self.client.post(
            "/lab/simulate/dos", data={"csrf_token": token, "request_count": "6"}
        )
        self.assertEqual(rejected.status_code, 302)
        self.assertEqual(len(self.events("simulation_dos_request")), 0)

        accepted = self.client.post(
            "/lab/simulate/dos", data={"csrf_token": token, "request_count": "5"}
        )
        self.assertEqual(accepted.status_code, 302)
        events = self.events("simulation_dos_request")
        self.assertEqual(len(events), 5)
        self.assertTrue(all('"network_access": false' in event[4] for event in events))

    def test_comment_rejects_missing_csrf_token(self):
        response = self.client.post("/lab/comments", data={"comment": "test"})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(len(self.events("comment_submitted")), 0)


if __name__ == "__main__":
    unittest.main()
