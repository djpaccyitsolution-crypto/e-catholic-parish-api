import json
import os
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import app


class ParishAPITest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.TemporaryDirectory()
        app.DATABASE_PATH = os.path.join(cls.temp_dir.name, "test.db")
        app.TOKEN_SECRET = "test-only-secret-that-is-at-least-32-characters-long"
        os.environ["ADMIN_EMAIL"] = "admin@example.test"
        os.environ["ADMIN_PASSWORD"] = "test-admin-password-123"
        app.init_db()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), app.APIHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.server.server_port}"
        cls.token = cls.request_json(
            "POST", "/api/auth/login",
            {"email": "admin@example.test", "password": "test-admin-password-123"},
        )[1]["access_token"]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)
        cls.temp_dir.cleanup()
        os.environ.pop("ADMIN_EMAIL", None)
        os.environ.pop("ADMIN_PASSWORD", None)

    @classmethod
    def request_json(cls, method, path, payload=None, token=None):
        headers = {}
        data = None
        if payload is not None:
            data = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = f"Bearer {token}"
        request = Request(cls.base_url + path, data=data, headers=headers, method=method)
        try:
            with urlopen(request) as response:
                body = response.read()
                return response.status, json.loads(body) if body else None
        except HTTPError as exc:
            body = exc.read()
            return exc.code, json.loads(body) if body else None

    def test_auth_required_and_login(self):
        status, _ = self.request_json("GET", "/api/parishioners")
        self.assertEqual(status, 401)
        status, body = self.request_json("GET", "/api/me", token=self.token)
        self.assertEqual(status, 200)
        self.assertEqual(body["role"], "admin")
        self.assertNotIn("password_hash", body)

    def test_parishioner_crud_and_validation(self):
        status, person = self.request_json("POST", "/api/parishioners", {
            "first_name": "Marie", "last_name": "Uwimana", "email": "marie@example.test",
        }, self.token)
        self.assertEqual(status, 201)
        person_id = person["id"]
        status, listing = self.request_json("GET", "/api/parishioners?limit=10", token=self.token)
        self.assertEqual(status, 200)
        self.assertEqual(listing["pagination"]["total"], 1)
        status, updated = self.request_json("PATCH", f"/api/parishioners/{person_id}", {"phone": "+250700000000"}, self.token)
        self.assertEqual(status, 200)
        self.assertEqual(updated["phone"], "+250700000000")
        status, _ = self.request_json("POST", "/api/parishioners", {"first_name": "Bad", "last_name": "Date", "date_of_birth": "yesterday"}, self.token)
        self.assertEqual(status, 400)
        status, _ = self.request_json("DELETE", f"/api/parishioners/{person_id}", token=self.token)
        self.assertEqual(status, 204)

    def test_event_and_sacrament_relationship_and_delete_constraint(self):
        status, person = self.request_json("POST", "/api/parishioners", {"first_name": "Jean", "last_name": "Mugabo"}, self.token)
        self.assertEqual(status, 201)
        status, event = self.request_json("POST", "/api/events", {
            "title": "Sunday Mass", "starts_at": "2026-12-20T08:00:00+02:00", "location": "Parish hall",
        }, self.token)
        self.assertEqual(status, 201)
        self.assertEqual(event["starts_at"], "2026-12-20T06:00:00+00:00")
        status, sacrament = self.request_json("POST", "/api/sacraments", {
            "parishioner_id": person["id"], "sacrament_type": "baptism", "celebrated_on": "2026-12-01",
        }, self.token)
        self.assertEqual(status, 201)
        status, _ = self.request_json("DELETE", f"/api/parishioners/{person['id']}", token=self.token)
        self.assertEqual(status, 409)
        status, _ = self.request_json("DELETE", f"/api/sacraments/{sacrament['id']}", token=self.token)
        self.assertEqual(status, 204)
        status, _ = self.request_json("DELETE", f"/api/parishioners/{person['id']}", token=self.token)
        self.assertEqual(status, 204)

    def test_openapi_and_health_are_public(self):
        status, health = self.request_json("GET", "/health")
        self.assertEqual((status, health["status"]), (200, "ok"))
        status, spec = self.request_json("GET", "/openapi.json")
        self.assertEqual(status, 200)
        self.assertIn("/api/sacraments/{id}", spec["paths"])

    def test_admin_can_create_secretary_and_secretary_cannot_delete(self):
        status, user = self.request_json("POST", "/api/users", {
            "email": "secretary@example.test",
            "password": "test-secretary-password-123",
            "role": "secretary",
        }, self.token)
        self.assertEqual(status, 201)
        self.assertNotIn("password_hash", user)
        status, login = self.request_json("POST", "/api/auth/login", {
            "email": "secretary@example.test",
            "password": "test-secretary-password-123",
        })
        self.assertEqual(status, 200)
        secretary_token = login["access_token"]
        status, person = self.request_json("POST", "/api/parishioners", {
            "first_name": "Aline", "last_name": "Niyonsenga",
        }, secretary_token)
        self.assertEqual(status, 201)
        status, _ = self.request_json("DELETE", f"/api/parishioners/{person['id']}", token=secretary_token)
        self.assertEqual(status, 403)
        status, _ = self.request_json("DELETE", f"/api/parishioners/{person['id']}", token=self.token)
        self.assertEqual(status, 204)


if __name__ == "__main__":
    unittest.main()
