import os
import re
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import report  # noqa: E402

SAMPLE = os.path.join(os.path.dirname(__file__), "..", "sample_logs", "honeypot.jsonl")

# The same pattern auth-log-parser uses for a failed password line, so the
# export is checked against what that tool actually reads.
AUTH_LOG_PARSER_FAILED_RE = re.compile(
    r"^(?P<timestamp>\w{3}\s+\d{1,2} \d{2}:\d{2}:\d{2}) (?P<host>\S+) sshd\[\d+\]: "
    r"Failed password for (?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+) port \d+"
)


class SummaryTests(unittest.TestCase):
    def setUp(self):
        self.summary = report.summarize(report.load_events(SAMPLE))

    def test_totals(self):
        self.assertEqual(self.summary["connections"], 6)
        self.assertEqual(self.summary["unique_ips"], 4)
        self.assertEqual(self.summary["auth_attempts"], 20)
        self.assertEqual(self.summary["password_attempts"], 19)
        self.assertEqual(self.summary["publickey_attempts"], 1)

    def test_top_username_and_password(self):
        self.assertEqual(self.summary["usernames"].most_common(1)[0], ("root", 8))
        self.assertEqual(self.summary["passwords"].most_common(1)[0], ("123456", 3))

    def test_client_versions(self):
        self.assertEqual(self.summary["client_versions"]["SSH-2.0-libssh_0.10.6"], 2)

    def test_bad_lines_are_skipped(self):
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as f:
            f.write('{"event": "connect", "src_ip": "192.0.2.1"}\nnot json\n\n')
            path = f.name
        try:
            self.assertEqual(len(report.load_events(path)), 1)
        finally:
            os.unlink(path)


class AuthLogExportTests(unittest.TestCase):
    def event(self, **overrides):
        e = {
            "ts": "2026-11-02T09:05:07.250Z", "event": "auth", "session": "3f9a1c07",
            "src_ip": "192.168.56.20", "src_port": 50143, "method": "password",
            "username": "admin", "password": "admin",
        }
        e.update(overrides)
        return e

    def test_line_matches_auth_log_parser(self):
        line = report.to_authlog_line(self.event())
        m = AUTH_LOG_PARSER_FAILED_RE.match(line)
        self.assertIsNotNone(m, line)
        self.assertEqual(m["timestamp"], "Nov  2 09:05:07")
        self.assertEqual(m["user"], "admin")
        self.assertEqual(m["ip"], "192.168.56.20")
        self.assertEqual(m["invalid"], "invalid user ")

    def test_root_is_a_real_account(self):
        m = AUTH_LOG_PARSER_FAILED_RE.match(report.to_authlog_line(self.event(username="root")))
        self.assertIsNone(m["invalid"])

    def test_username_with_space_still_parses(self):
        m = AUTH_LOG_PARSER_FAILED_RE.match(report.to_authlog_line(self.event(username="bad user")))
        self.assertEqual(m["user"], "bad_user")

    def test_only_password_attempts_are_exported(self):
        events = report.load_events(SAMPLE)
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "auth.log")
            count = report.write_authlog(events, out)
            with open(out, encoding="utf-8") as f:
                lines = f.read().splitlines()
        self.assertEqual(count, 19)
        self.assertTrue(all(AUTH_LOG_PARSER_FAILED_RE.match(line) for line in lines))


if __name__ == "__main__":
    unittest.main()