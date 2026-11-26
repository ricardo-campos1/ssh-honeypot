import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest

import paramiko

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import honeypot  # noqa: E402


class CleanTests(unittest.TestCase):
    def test_bytes_are_decoded(self):
        self.assertEqual(honeypot.clean(b"root"), "root")

    def test_bad_bytes_do_not_crash(self):
        self.assertEqual(honeypot.clean(b"ro\xffot"), "ro\ufffdot")

    def test_long_values_are_cut(self):
        self.assertEqual(len(honeypot.clean("a" * 10000)), honeypot.MAX_FIELD_LENGTH)

    def test_none_stays_none(self):
        self.assertIsNone(honeypot.clean(None))


class EventLogTests(unittest.TestCase):
    def test_one_json_object_per_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "events.jsonl")
            log = honeypot.EventLog(path)
            log.write("auth", username="root", password="line1\nline2")
            log.write("disconnect", auth_attempts=1)
            with open(path, encoding="utf-8") as f:
                lines = f.read().splitlines()
            self.assertEqual(len(lines), 2)
            first = json.loads(lines[0])
            self.assertEqual(first["event"], "auth")
            # A newline inside a password must not split the record.
            self.assertEqual(first["password"], "line1\nline2")
            self.assertTrue(first["ts"].endswith("Z"))


class LiveHoneypotTests(unittest.TestCase):
    """Start the honeypot on a free local port and log in to it with paramiko."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.log_path = os.path.join(self.tmp.name, "honeypot.jsonl")
        key_path = os.path.join(self.tmp.name, "host_key")
        self.pot = honeypot.Honeypot("127.0.0.1", 0, self.log_path, key_path)
        self.port = self.pot.bind()
        self.thread = threading.Thread(target=self.pot.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.pot.stop()
        self.thread.join(timeout=5)
        self.tmp.cleanup()

    def events(self, wait_for="disconnect", timeout=10):
        """Read the log, waiting until the event we expect has been written."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            if os.path.exists(self.log_path):
                with open(self.log_path, encoding="utf-8") as f:
                    events = [json.loads(line) for line in f if line.strip()]
                if any(e["event"] == wait_for for e in events):
                    return events
            time.sleep(0.1)
        self.fail(f"no {wait_for} event within {timeout}s")

    def try_password(self, username, password):
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                "127.0.0.1", port=self.port, username=username, password=password,
                look_for_keys=False, allow_agent=False, timeout=5,
            )
        finally:
            client.close()

    def test_password_login_is_rejected_and_logged(self):
        with self.assertRaises(paramiko.AuthenticationException):
            self.try_password("root", "hunter2")

        events = self.events()
        kinds = [e["event"] for e in events]
        self.assertEqual(kinds[0], "connect")
        self.assertIn("client_version", kinds)
        self.assertEqual(kinds[-1], "disconnect")

        version = next(e for e in events if e["event"] == "client_version")
        self.assertTrue(version["client_version"].startswith("SSH-2.0-paramiko"))

        auth = [e for e in events if e["event"] == "auth" and e["method"] == "password"]
        self.assertEqual(len(auth), 1)
        self.assertEqual(auth[0]["username"], "root")
        self.assertEqual(auth[0]["password"], "hunter2")
        self.assertEqual(auth[0]["src_ip"], "127.0.0.1")

        # Every event from one connection shares a session id.
        self.assertEqual(len({e["session"] for e in events}), 1)

    def test_server_shows_fake_openssh_banner(self):
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as s:
            banner = s.recv(256).decode().strip()
        self.assertEqual(banner, honeypot.DEFAULT_BANNER)

    def test_scanner_that_hangs_up_is_logged(self):
        with socket.create_connection(("127.0.0.1", self.port), timeout=5):
            pass
        kinds = [e["event"] for e in self.events()]
        self.assertEqual(kinds[0], "connect")
        self.assertEqual(kinds[-1], "disconnect")
        self.assertNotIn("auth", kinds)

    def test_host_key_is_reused_between_runs(self):
        key_path = os.path.join(self.tmp.name, "host_key")
        first = honeypot.load_host_key(key_path).get_fingerprint()
        second = honeypot.load_host_key(key_path).get_fingerprint()
        self.assertEqual(first, second)


if __name__ == "__main__":
    unittest.main()