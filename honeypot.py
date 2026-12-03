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


class HoneypotServer(paramiko.ServerInterface):
    """Answers paramiko's questions about one connection.

    Every check_auth_* method logs the attempt and returns AUTH_FAILED, so
    the client is never let in. Channels (shells, commands, port forwards)
    are always refused.
    """

    def __init__(self, events, session, src_ip, src_port):
        self.events = events
        self.session = session
        self.src_ip = src_ip
        self.src_port = src_port
        self.attempts = 0

    def _log_auth(self, method, username, **extra):
        self.attempts += 1
        self.events.write(
            "auth",
            session=self.session,
            src_ip=self.src_ip,
            src_port=self.src_port,
            method=method,
            username=clean(username),
            **extra,
        )

    def get_allowed_auths(self, username):
        # Offer both, so we also see clients that try keys first.
        return "password,publickey"

    def check_auth_none(self, username):
        # Every SSH client asks "can I log in with no password?" first, to
        # learn which methods are allowed. It isn't a real guess, so skip it.
        return paramiko.AUTH_FAILED

    def check_auth_password(self, username, password):
        self._log_auth("password", username, password=clean(password))
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        self._log_auth(
            "publickey",
            username,
            key_type=key.get_name(),
            key_fingerprint=key.fingerprint,
        )
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED


def load_host_key(path):
    """Load the server's host key, or make one the first time it runs.

    The key is what a client sees as the server's fingerprint. Keeping the
    same key between runs stops repeat visitors from noticing it changed.
    It is not your real SSH host key and must not be one.
    """
    path = Path(path)
    if path.exists():
        return paramiko.RSAKey(filename=str(path))
    key = paramiko.RSAKey.generate(2048)
    key.write_private_key_file(str(path))
    path.chmod(0o600)
    log.info("created new host key at %s", path)
    return key

def handle_connection(client, address, host_key, events, banner):
    """Run one SSH conversation from start to finish, then close it."""
    src_ip, src_port = address[0], address[1]
    session = uuid.uuid4().hex[:8]
    started = time.monotonic()
    events.write("connect", session=session, src_ip=src_ip, src_port=src_port)

    server = HoneypotServer(events, session, src_ip, src_port)
    transport = None
    try:
        client.settimeout(CONNECTION_TIMEOUT)
        transport = paramiko.Transport(client)
        transport.local_version = banner
        transport.add_server_key(host_key)
        transport.start_server(server=server)

        # remote_version is only known once the handshake has started.
        events.write(
            "client_version",
            session=session,
            src_ip=src_ip,
            client_version=clean(transport.remote_version),
        )

        # Wait until the client gives up, runs out of attempts, or times out.
        deadline = started + CONNECTION_TIMEOUT
        while transport.is_active() and time.monotonic() < deadline:
            if server.attempts >= MAX_AUTH_ATTEMPTS:
                break
            time.sleep(0.2)
    except (paramiko.SSHException, EOFError, OSError) as exc:
        # Port scanners often connect and hang up without speaking SSH.
        events.write("error", session=session, src_ip=src_ip, error=clean(type(exc).__name__))
    finally:
        if transport is not None:
            transport.close()
        client.close()
        events.write(
            "disconnect",
            session=session,
            src_ip=src_ip,
            auth_attempts=server.attempts,
            duration_s=round(time.monotonic() - started, 2),
        )


class Honeypot:
    """Listens on a port and hands each connection to its own thread."""

    def __init__(self, host, port, log_path, key_path, banner=DEFAULT_BANNER):
        self.host = host
        self.port = port
        self.events = EventLog(log_path)
        self.host_key = load_host_key(key_path)
        self.banner = banner
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self._stop = threading.Event()
        self.sock = None

    def bind(self):
        """Open the listening socket. Port 0 picks a free port (used by tests)."""
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((self.host, self.port))
        self.sock.listen(100)
        self.sock.settimeout(1.0)
        self.port = self.sock.getsockname()[1]
        return self.port

    def serve_forever(self):
        if self.sock is None:
            self.bind()
        log.info("listening on %s:%d, logging to %s", self.host, self.port, self.events.path)
        while not self._stop.is_set():
            try:
                client, address = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if not self._slots.acquire(blocking=False):
                # Too busy: drop the connection rather than queue it.
                client.close()
                continue
            threading.Thread(
                target=self._run, args=(client, address), daemon=True
            ).start()

    def _run(self, client, address):
        try:
            handle_connection(client, address, self.host_key, self.events, self.banner)
        finally:
            self._slots.release()

    def stop(self):
        self._stop.set()
        if self.sock is not None:
            self.sock.close()


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="Low-interaction SSH honeypot that logs login attempts to JSON Lines.")
    p.add_argument("--host", default="127.0.0.1",
                   help="address to listen on (default 127.0.0.1; in a lab VM, use its host-only IP)")
    p.add_argument("--port", type=int, default=2222, help="port to listen on (default 2222)")
    p.add_argument("--log", default="honeypot.jsonl", help="JSON Lines file to append events to")
    p.add_argument("--key", default="honeypot_host_key", help="host key file (created if missing)")
    p.add_argument("--banner", default=DEFAULT_BANNER, help="SSH version string the server shows")
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    # paramiko logs a traceback for every scanner that hangs up early; keep it quiet.
    logging.getLogger("paramiko").setLevel(logging.CRITICAL)
    if args.port < 1024:
        log.warning("ports below 1024 need root; run as a normal user on a high port instead")
    pot = Honeypot(args.host, args.port, args.log, args.key, args.banner)
    try:
        pot.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        pot.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())