import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import app as app_module


class AuthenticationTestSuite(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        app_module.app.config.update(
            TESTING=True,
            SECRET_KEY="test-secret-key-that-is-long-enough",
            DATABASE=str(Path(self.temp_dir.name) / "test.sqlite3"),
            SESSION_COOKIE_SECURE=False,
        )
        app_module.init_db()
        self.client = app_module.app.test_client()

    def tearDown(self):
        self.temp_dir.cleanup()

    def csrf_token(self):
        with self.client.session_transaction() as session:
            session["_csrf_token"] = "test-csrf-token"
        return "test-csrf-token"

    def register(self, username="alice", email="alice@example.com", password="correct-horse-battery"):
        token = self.csrf_token()
        return self.client.post(
            "/register",
            data={
                "csrf_token": token,
                "username": username,
                "email": email,
                "password": password,
                "confirm_password": password,
            },
            follow_redirects=True,
        )

    def test_account_page_renders(self):
        response = self.client.get("/account")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Create account", response.data)

    def test_registration_hashes_password_and_logs_user_in(self):
        response = self.register()
        self.assertEqual(response.status_code, 200)
        with sqlite3.connect(app_module.app.config["DATABASE"]) as db:
            row = db.execute(
                "SELECT username, email, password_hash FROM users WHERE username = ?",
                ("alice",),
            ).fetchone()
        self.assertEqual(row[0], "alice")
        self.assertEqual(row[1], "alice@example.com")
        self.assertNotEqual(row[2], "correct-horse-battery")
        self.assertTrue(row[2].startswith("scrypt:"))
        self.assertEqual(self.client.get("/api/me").get_json()["authenticated"], True)

    def test_registration_requires_csrf(self):
        response = self.client.post(
            "/register",
            data={
                "username": "alice", "email": "alice@example.com",
                "password": "correct-horse-battery",
                "confirm_password": "correct-horse-battery",
            },
        )
        self.assertEqual(response.status_code, 400)

    def test_duplicate_email_is_rejected(self):
        self.register()
        response = self.register(username="alice2", email="alice@example.com")
        with sqlite3.connect(app_module.app.config["DATABASE"]) as db:
            count = db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        self.assertEqual(count, 1)
        self.assertEqual(response.status_code, 200)

    def test_login_and_logout(self):
        self.register()
        token = self.csrf_token()
        self.client.post("/logout", data={"csrf_token": token}, follow_redirects=True)
        self.assertFalse(self.client.get("/api/me").get_json()["authenticated"])

        token = self.csrf_token()
        response = self.client.post(
            "/login",
            data={
                "csrf_token": token,
                "identity": "alice@example.com",
                "password": "correct-horse-battery",
            },
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(self.client.get("/api/me").get_json()["authenticated"])

    def test_bad_password_does_not_authenticate(self):
        self.register()
        token = self.csrf_token()
        self.client.post("/logout", data={"csrf_token": token})
        token = self.csrf_token()
        self.client.post(
            "/login",
            data={"csrf_token": token, "identity": "alice", "password": "wrong-password"},
        )
        self.assertFalse(self.client.get("/api/me").get_json()["authenticated"])

    def test_history_is_private_and_requires_login(self):
        self.assertEqual(self.client.get("/api/history").status_code, 401)
        self.register()
        with app_module.app.app_context():
            app_module.save_scan_history(
                1,
                {
                    "url": "https://example.com",
                    "prediction": "Legitimate",
                    "risk_level": "Low Risk",
                    "confidence": 99.0,
                },
            )
        history = self.client.get("/api/history")
        self.assertEqual(history.status_code, 200)
        self.assertEqual(len(history.get_json()["history"]), 1)
        self.assertEqual(history.get_json()["history"][0]["url"], "https://example.com")

    def test_authenticated_prediction_requires_csrf_and_saves_history(self):
        self.register()
        with patch.object(
            app_module, "classify_url",
            return_value={
                "url": "https://example.com", "prediction": "Legitimate",
                "risk_level": "Low Risk", "confidence": 99.0,
            },
        ):
            blocked = self.client.post("/predict", json={"url": "https://example.com"})
            self.assertEqual(blocked.status_code, 400)

            token = self.csrf_token()
            response = self.client.post(
                "/predict",
                json={"url": "https://example.com"},
                headers={"X-CSRF-Token": token},
            )
            self.assertEqual(response.status_code, 200)
        history = self.client.get("/api/history").get_json()["history"]
        self.assertEqual(len(history), 1)

    def test_history_clear_requires_csrf(self):
        self.register()
        self.assertEqual(self.client.delete("/api/history").status_code, 400)
        token = self.csrf_token()
        response = self.client.delete("/api/history", headers={"X-CSRF-Token": token})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.client.get("/api/history").get_json()["history"], [])


if __name__ == "__main__":
    unittest.main()

    def test_users_cannot_read_each_others_history(self):
        self.register(username="alice", email="alice@example.com")
        with app_module.app.app_context():
            app_module.save_scan_history(1, {
                "url": "https://alice.example",
                "prediction": "Legitimate",
                "risk_level": "Low Risk",
                "confidence": 99.0,
            })

        second_client = app_module.app.test_client()
        with second_client.session_transaction() as session:
            session["_csrf_token"] = "bob-csrf"
        response = second_client.post("/register", data={
            "csrf_token": "bob-csrf",
            "username": "bob",
            "email": "bob@example.com",
            "password": "another-correct-horse",
            "confirm_password": "another-correct-horse",
        })
        self.assertIn(response.status_code, (302, 303))
        self.assertEqual(second_client.get("/api/history").get_json()["history"], [])
