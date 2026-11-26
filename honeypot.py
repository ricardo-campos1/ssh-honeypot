#!/usr/bin/env python3
"""
ssh-honeypot

A small, low-interaction SSH honeypot. It speaks enough of the SSH protocol
to receive login attempts, rejects every one of them, and records what the
client tried to a JSON Lines file (one JSON object per line):

  - when a connection opens, and from which IP and port
  - the client's SSH version string (for example "SSH-2.0-libssh_0.9.6")
  - every username and password tried, and the type and fingerprint of any
    public key offered
  - when the connection closes, how long it lasted and how many attempts it made

No login ever succeeds and no shell or command is ever run, so there is
nothing behind it for an attacker to reach.

Run it in a lab VM, never on a machine with real SSH or real data on it.

Example:
    python3 honeypot.py                         # 127.0.0.1:2222, honeypot.jsonl
    python3 honeypot.py --host 192.168.56.10 --port 2222   # inside a lab VM
"""

import argparse
import json
import logging
import socket
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import paramiko

# What the server says it is when a client connects. Real scanners look at
# this banner, so it copies a common Ubuntu OpenSSH version.
DEFAULT_BANNER = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"

# Limits that keep one noisy client from filling the disk or using up the VM.
MAX_FIELD_LENGTH = 256        # longest username or password we store
MAX_AUTH_ATTEMPTS = 6         # attempts per connection before we hang up
MAX_CONNECTIONS = 50          # connections handled at the same time
CONNECTION_TIMEOUT = 30       # seconds a connection may stay open

log = logging.getLogger("honeypot")


def utc_now():
    """Current time as an ISO 8601 string in UTC, e.g. 2026-11-28T14:02:11.123Z."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def clean(value):
    """Make an attacker-supplied value safe to store.

    Bytes are decoded (bad bytes become U+FFFD), and anything longer than
    MAX_FIELD_LENGTH is cut off. json.dumps escapes newlines and quotes, so a
    value can never break out of its line in the log file.
    """
    if value is None:
        return None
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    value = str(value)
    if len(value) > MAX_FIELD_LENGTH:
        value = value[:MAX_FIELD_LENGTH]
    return value


class EventLog:
    """Appends events to a JSON Lines file. Safe to call from many threads."""

    def __init__(self, path):
        self.path = Path(path)
        self._lock = threading.Lock()

    def write(self, event, **fields):
        record = {"ts": utc_now(), "event": event}
        record.update(fields)
        line = json.dumps(record, ensure_ascii=False)
        with self._lock:
            with self.path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
        return record