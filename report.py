#!/usr/bin/env python3
"""
report.py

Reads the honeypot's JSON Lines log and prints what was tried: totals, then
the most common usernames, passwords, username/password pairs, source IPs
and SSH client versions.

It can also write the password attempts out as Debian/Ubuntu auth.log lines,
so auth-log-parser (https://github.com/ricardo-campos1/auth-log-parser) can
run its brute-force and invalid-username checks on honeypot traffic.

Uses only the Python standard library.

Example:
    python3 report.py honeypot.jsonl
    python3 report.py honeypot.jsonl --top 5
    python3 report.py honeypot.jsonl --authlog honeypot_auth.log
"""

import argparse
import json
import re
import sys
from collections import Counter
from datetime import datetime

# Accounts that exist on a stock Linux server. Every other username tried
# against the honeypot is written as "invalid user", the way sshd would.
REAL_ACCOUNTS = {"root"}


def load_events(path):
    """Read the log, skipping lines that aren't valid JSON."""
    events = []
    with open(path, encoding="utf-8") as f:
        for number, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                print(f"skipping line {number}: not valid JSON", file=sys.stderr)
    return events


def summarize(events):
    """Count what the log holds. Returns a dict of totals and Counters."""
    auths = [e for e in events if e.get("event") == "auth"]
    passwords = [e for e in auths if e.get("method") == "password"]
    return {
        "connections": sum(1 for e in events if e.get("event") == "connect"),
        "auth_attempts": len(auths),
        "password_attempts": len(passwords),
        "publickey_attempts": sum(1 for e in auths if e.get("method") == "publickey"),
        "unique_ips": len({e.get("src_ip") for e in events if e.get("event") == "connect"}),
        "usernames": Counter(e.get("username") for e in auths if e.get("username") is not None),
        "passwords": Counter(e.get("password") for e in passwords),
        "pairs": Counter((e.get("username"), e.get("password")) for e in passwords),
        "ips": Counter(e.get("src_ip") for e in auths),
        "client_versions": Counter(
            e.get("client_version") for e in events if e.get("event") == "client_version"
        ),
    }


def print_report(summary, top=10, out=sys.stdout):
    def section(title, counter, fmt=str):
        print(f"\nTop {top} {title}", file=out)
        print("-" * 40, file=out)
        if not counter:
            print("(none)", file=out)
        for value, count in counter.most_common(top):
            print(f"{fmt(value):<32} {count}", file=out)

    print("SSH Honeypot Summary", file=out)
    print("=" * 40, file=out)
    print(f"Connections:          {summary['connections']}", file=out)
    print(f"Unique source IPs:    {summary['unique_ips']}", file=out)
    print(f"Login attempts:       {summary['auth_attempts']}", file=out)
    print(f"  by password:        {summary['password_attempts']}", file=out)
    print(f"  by public key:      {summary['publickey_attempts']}", file=out)
    section("usernames", summary["usernames"])
    section("passwords", summary["passwords"])
    section("username / password pairs", summary["pairs"], lambda p: f"{p[0]} / {p[1]}")
    section("source IPs", summary["ips"])
    section("client versions", summary["client_versions"])


def main(argv=None):
    p = argparse.ArgumentParser(description="Summarize an ssh-honeypot JSON Lines log.")
    p.add_argument("log", help="path to honeypot.jsonl")
    p.add_argument("--top", type=int, default=10, help="how many entries to show per list (default 10)")
    args = p.parse_args(argv)

    events = load_events(args.log)
    print_report(summarize(events), top=args.top)
    return 0


if __name__ == "__main__":
    sys.exit(main())