import sys
import unittest
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parents[1]))

from app import app


class AuthTests(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()
        self.client.get("/logout")

    def test_register_and_login_flow(self):
        register_response = self.client.post(
            "/register",
            data={"username": "alice", "password": "secret123", "confirm_password": "secret123"},
            follow_redirects=True,
        )
        self.assertIn(b"Login", register_response.get_data(as_text=True))

        login_response = self.client.post(
            "/login",
            data={"username": "alice", "password": "secret123"},
            follow_redirects=True,
        )
        self.assertIn(b"Check now", login_response.get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()
