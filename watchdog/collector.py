"""Independent HTTPS receiver for endpoint evidence and silence alerts."""

import hmac
import ipaddress
import json
import logging
import os
import re
import socket
import socketserver
import sqlite3
import ssl
import stat
import tempfile
import threading
from contextlib import closing, contextmanager
from pathlib import Path
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

from . import backups, notifications, offhost, store
from .backup_job import private_file
from .common import write_json
from .rollback import backup_database, copy_regular, trusted_directory

STATE_NAME = "telemetry.sqlite3"
CHECK_SECONDS = 5
MAX_ENDPOINTS = 256
SCHEMA = """
CREATE TABLE IF NOT EXISTS endpoints (
    name TEXT PRIMARY KEY, enrolled_at REAL NOT NULL, last_report REAL,
    last_sent INTEGER, last_heartbeat REAL, boot_id TEXT, silent_at REAL
);
CREATE TABLE IF NOT EXISTS received_events (
    endpoint TEXT NOT NULL, event_id TEXT NOT NULL, at REAL NOT NULL, received_at REAL NOT NULL,
    severity TEXT NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL, detail TEXT NOT NULL, subject TEXT NOT NULL,
    PRIMARY KEY (endpoint, event_id)
);
CREATE INDEX IF NOT EXISTS received_event_time ON received_events(received_at);
"""


def configuration(path):
    data = offhost.read_settings(path, {"listen", "port", "certificate", "private_key", "endpoints"},
                                 {"silence_seconds", "retention_days", "email_alerts"})
    if not isinstance(data["listen"], str):
        raise ValueError("Collector listen address must be a numeric IP address")
    listen = ipaddress.ip_address(data["listen"])
    for field, default, low, high in (("port", None, 1024, 65535), ("silence_seconds", 180, 30, 86400),
                                      ("retention_days", 30, 1, 365)):
        value = data.get(field, default)
        if type(value) is not int or not low <= value <= high:
            raise ValueError(f"Invalid collector {field}")
        data[field] = value
    endpoints = data["endpoints"]
    if not isinstance(endpoints, dict) or not 1 <= len(endpoints) <= MAX_ENDPOINTS:
        raise ValueError("Configure between 1 and 256 collector endpoints")
    keys = {}
    for endpoint, key_file in endpoints.items():
        if not offhost.ENDPOINT.fullmatch(endpoint):
            raise ValueError("Invalid off-host endpoint name")
        keys[endpoint] = offhost.read_key(offhost.filename(path.parent, key_file))
    if len(set(keys.values())) != len(keys):
        raise ValueError("Each enrolled endpoint requires a different credential")
    certificate = offhost.filename(path.parent, data["certificate"])
    private_key = offhost.filename(path.parent, data["private_key"])
    with private_file(private_key):
        pass
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(certificate, private_key, password=lambda: b"")
    email = notifications.configuration(data.get("email_alerts"), path.parent)
    if email:
        email["details_hint"] = "Run off-host status on the AI Watchdog collector for details."
    return listen, data["port"], keys, tls, data["silence_seconds"], data["retention_days"], email


def initialize(database, names, email, now):
    store.initialize(database)
    with store.connect(database) as db:
        db.executescript(SCHEMA)
        db.execute("BEGIN IMMEDIATE")
        db.executemany("INSERT OR IGNORE INTO endpoints(name,enrolled_at) VALUES (?,?)",
                       ((endpoint, now) for endpoint in names))
        db.executemany("DELETE FROM endpoints WHERE name=?",
                       ((row["name"],) for row in db.execute("SELECT name FROM endpoints").fetchall()
                        if row["name"] not in names))
        notifications.prepare(db, email)


def receive(database, endpoint, packet, now):
    with store.connect(database) as db:
        db.execute("BEGIN IMMEDIATE")
        state = db.execute("SELECT last_sent,silent_at FROM endpoints WHERE name=?", (endpoint,)).fetchone()
        if state is None or (state["last_sent"] is not None and packet["sent_at"] <= state["last_sent"]):
            return False
        db.executemany(
            "INSERT OR IGNORE INTO received_events "
            "(endpoint,event_id,at,received_at,severity,kind,title,detail,subject) VALUES (?,?,?,?,?,?,?,?,?)",
            ((endpoint, row["id"], row["at"], now, row["severity"], row["kind"], row["title"], row["detail"], row["subject"])
             for row in packet["events"]),
        )
        db.execute("UPDATE endpoints SET last_sent=?,last_report=? WHERE name=?", (packet["sent_at"], now, endpoint))
        recovered = packet["boot_id"] is not None and state["silent_at"] is not None
        if packet["boot_id"] is not None:
            db.execute("UPDATE endpoints SET last_heartbeat=?,boot_id=?,silent_at=NULL WHERE name=?",
                       (now, packet["boot_id"], endpoint))
        if recovered:
            store.event(db, now, "info", "offhost", "Endpoint heartbeat recovered: " + endpoint, subject=endpoint)
    if recovered:
        logging.info("Endpoint heartbeat recovered: %s", endpoint)
    return True


def check_silence(database, now, threshold):
    with store.connect(database) as db:
        db.execute("BEGIN IMMEDIATE")
        silent = [row["name"] for row in db.execute(
            "SELECT name FROM endpoints WHERE silent_at IS NULL AND coalesce(last_heartbeat,enrolled_at) <= ?",
            (now - threshold,),
        )]
        for name in silent:
            db.execute("UPDATE endpoints SET silent_at=? WHERE name=?", (now, name))
            store.event(db, now, "high", "offhost", "Endpoint heartbeat missing: " + name,
                        f"No fresh heartbeat received for at least {threshold} seconds.", name)
    for name in silent:
        logging.warning("Endpoint heartbeat missing: %s", name)


def status(database, limit):
    with store.connect(database) as db:
        db.execute("BEGIN")
        hosts = [dict(row) for row in db.execute(
            "SELECT name,enrolled_at,last_report,last_heartbeat,boot_id,silent_at FROM endpoints ORDER BY name"
        )]
        for host in hosts:
            host["status"] = ("silent" if host["silent_at"] is not None else
                              "waiting" if host["last_heartbeat"] is None else "reporting")
        return {
            "endpoints": hosts,
            "events": [dict(row) for row in db.execute(
                "SELECT * FROM received_events ORDER BY received_at DESC,rowid DESC LIMIT ?", (limit,),
            )],
            "alerts": [dict(row) for row in db.execute(
                "SELECT * FROM events WHERE kind='offhost' ORDER BY id DESC LIMIT ?", (limit,),
            )],
            "pending_alert_emails": db.execute("SELECT count(*) FROM email_outbox").fetchone()[0],
        }


def migration_owner(directory):
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077 or os.geteuid() not in {0, info.st_uid}:
        raise ValueError("Use private collector directories owned by the service account")
    return info.st_uid, info.st_gid


def database_file(path, owner):
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != owner or metadata.st_mode & 0o077:
        raise ValueError("Use an existing private collector database owned by its directory owner")


def sync_path(path, flags=0):
    fd = os.open(path, os.O_RDONLY | flags)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextmanager
def install_database(destination):
    destination_owner = migration_owner(destination)
    installed = destination / STATE_NAME
    work_parent = destination
    if os.geteuid() == 0 and destination_owner[0] != 0:
        work_parent = destination.parent
        trusted_directory(work_parent)
    with offhost.exclusive(destination, "collector.lock", owner=destination_owner):
        if any(os.path.lexists(str(installed) + suffix) for suffix in ("", "-wal", "-shm", "-journal")):
            raise ValueError("The destination already has collector database files")
        with tempfile.TemporaryDirectory(dir=work_parent, prefix=".collector-state-") as work:
            staged = Path(work) / STATE_NAME
            yield staged
            if os.geteuid() == 0:
                os.chown(staged, *destination_owner)
            sync_path(staged)
            os.link(staged, installed, follow_symlinks=False)
            sync_path(destination, os.O_DIRECTORY)


def verify_collector_tables(path):
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        for table in ("endpoints", "received_events", "events", "email_outbox"):
            db.execute(f"SELECT 1 FROM {table} LIMIT 1")


def migrate(source, destination):
    source_owner = migration_owner(source)
    if source.resolve() == destination.resolve():
        raise ValueError("Use a separate destination directory")
    original = source / STATE_NAME
    with offhost.exclusive(source, "collector.lock", owner=source_owner), install_database(destination) as staged:
        database_file(original, source_owner[0])
        # Copy the stopped database and its WAL under the service lock.
        backup_database(original, staged)
        verify_collector_tables(staged)


def verify_snapshot(database, expected):
    if backups.checksum(database) != expected:
        raise ValueError("Collector backup checksum mismatch")
    backups.verify_database(database)
    verify_collector_tables(database)


def backup_collector(source, destination):
    started_at = time.time()
    backups.private_directory(source)
    original = source / STATE_NAME
    database_file(original, os.geteuid())
    deadline = time.monotonic() + 60

    def check_deadline(_status, _remaining, _total):
        if time.monotonic() >= deadline:
            raise TimeoutError("Timed out taking a consistent collector snapshot")

    destination.mkdir(mode=0o700)
    snapshot = destination / STATE_NAME
    manifest = destination / backups.MANIFEST
    try:
        with tempfile.TemporaryDirectory(dir=destination) as work:
            staged = Path(work) / STATE_NAME
            staged.touch(mode=0o600, exist_ok=False)
            # SQLite reads a consistent view of the live database, including committed WAL pages.
            with store.connect(original, read_only=True) as live, closing(sqlite3.connect(staged)) as copy:
                live.backup(copy, pages=256, progress=check_deadline, sleep=0.05)
                copy.execute("PRAGMA journal_mode=DELETE")
            backups.verify_database(staged)
            verify_collector_tables(staged)
            sync_path(staged)
            os.link(staged, snapshot, follow_symlinks=False)
        write_json(manifest, {"version": 1, "kind": "off-host-collector", "at": max(started_at, time.time()),
                              "started_at": started_at,
                              "database": backups.checksum(snapshot)})
        sync_path(destination, os.O_DIRECTORY)
        sync_path(destination.parent, os.O_DIRECTORY)
    except (OSError, ValueError, sqlite3.Error, KeyboardInterrupt):
        manifest.unlink(missing_ok=True)
        snapshot.unlink(missing_ok=True)
        destination.rmdir()
        raise


def collector_backup_manifest(directory):
    backups.private_directory(directory)
    with private_file(directory / backups.MANIFEST) as stream:
        raw = stream.read(4097)
    if len(raw) > 4096:
        raise ValueError("Collector backup manifest is too large")
    manifest = json.loads(raw)
    if (not isinstance(manifest, dict) or type(manifest.get("version")) is not int or manifest["version"] != 1
            or manifest.get("kind") != "off-host-collector"):
        raise ValueError("Unsupported or malformed collector backup manifest")
    if "started_at" in manifest:
        started_at, completed_at = manifest["started_at"], manifest.get("at")
        if (type(started_at) not in (int, float) or type(completed_at) not in (int, float)
                or not 0 < started_at <= completed_at < float("inf")):
            raise ValueError("Collector backup manifest has invalid snapshot timestamps")
    entry = manifest.get("database")
    if (not isinstance(entry, dict) or set(entry) != {"bytes", "sha256"} or type(entry["bytes"]) is not int
            or entry["bytes"] < 1 or not isinstance(entry["sha256"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", entry["sha256"])):
        raise ValueError("Collector backup manifest is missing a valid database checksum")
    return manifest


def verify_collector_backup(directory):
    manifest = collector_backup_manifest(directory)
    database = directory / STATE_NAME
    database_file(database, os.geteuid())
    verify_snapshot(database, manifest["database"])


def restore_collector(source, destination):
    manifest = collector_backup_manifest(source)
    with install_database(destination) as staged:
        metadata = copy_regular(source / STATE_NAME, staged)
        if metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077:
            raise ValueError("Use a private collector backup database owned by this account")
        verify_snapshot(staged, manifest["database"])
    return manifest.get("started_at")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass  # Request data and credentials do not belong in the service journal.

    def reply(self, code):
        self.send_response_only(code)
        if code != 204:
            self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        endpoint = self.path.removeprefix(offhost.ROUTE)
        if not self.path.startswith(offhost.ROUTE) or not offhost.ENDPOINT.fullmatch(endpoint):
            self.reply(404)
            return
        key = self.server.keys.get(endpoint)
        authorization = self.headers.get_all("Authorization", [])
        authorized = (key is not None and len(authorization) == 1 and authorization[0].isascii()
                      and hmac.compare_digest(authorization[0], "Bearer " + key))
        length = self.headers.get_all("Content-Length", [])
        if (len(length) != 1 or not re.fullmatch(r"[0-9]{1,7}", length[0])
                or not 0 < int(length[0]) <= offhost.MAX_BODY or self.headers.get("Transfer-Encoding") is not None):
            self.reply(400)
            return
        if self.headers.get_content_type() != "application/json":
            self.reply(415)
            return
        deadline = time.monotonic() + offhost.REQUEST_TIMEOUT
        remaining = int(length[0])
        body = bytearray()
        while remaining:
            chunk = self.rfile.read1(remaining)
            if not chunk or time.monotonic() > deadline:
                self.reply(408)
                return
            if authorized:
                body.extend(chunk)
            remaining -= len(chunk)
        if not authorized:
            self.reply(403)
            return
        now = time.time()
        try:
            packet = offhost.validate_payload(body, now)
        except (ValueError, RecursionError):
            self.reply(400)
            return
        try:
            accepted = receive(self.server.database, endpoint, packet, now)
        except sqlite3.Error:
            logging.exception("Unable to store an off-host report")
            self.reply(503)
            return
        self.reply(204 if accepted else 409)


class Server(socketserver.ThreadingMixIn, HTTPServer):
    daemon_threads = True

    def __init__(self, listen, port, database, keys, tls, threshold, retention_days):
        self.address_family = socket.AF_INET6 if listen.version == 6 else socket.AF_INET
        self.database, self.keys, self.tls = database, keys, tls
        self.threshold, self.retention_days = threshold, retention_days
        self.next_check = self.next_cleanup = 0
        self.slots = threading.BoundedSemaphore(16)
        super().__init__((str(listen), port), Handler)

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            request.settimeout(offhost.REQUEST_TIMEOUT)
            with self.tls.wrap_socket(request, server_side=True) as secured:
                self.finish_request(secured, address)
        except OSError:
            pass
        finally:
            request.close()
            self.slots.release()

    def service_actions(self):
        monotonic = time.monotonic()
        if monotonic < self.next_check:
            return
        self.next_check = monotonic + CHECK_SECONDS
        now = time.time()
        try:
            check_silence(self.database, now, self.threshold)
            if monotonic >= self.next_cleanup:
                with store.connect(self.database) as db:
                    cutoff = now - self.retention_days * 86400
                    db.execute("DELETE FROM received_events WHERE received_at < ?", (cutoff,))
                    store.expire(db, now, self.retention_days)
                self.next_cleanup = monotonic + 3600
        except sqlite3.Error:
            logging.exception("Off-host collector maintenance failed")


def email_worker(stop, database, settings):
    while not stop.wait(CHECK_SECONDS):
        try:
            notifications.deliver(database, settings, time.time())
        except sqlite3.Error:
            logging.exception("Collector email queue unavailable")


def serve(directory, config):
    listen, port, keys, tls, threshold, retention, email = configuration(config)
    with offhost.exclusive(directory, "collector.lock"):
        database = directory / STATE_NAME
        with Server(listen, port, database, keys, tls, threshold, retention) as server:
            initialize(database, keys, email, time.time())
            stop = threading.Event()
            if email:
                threading.Thread(target=email_worker, args=(stop, database, email), daemon=True).start()
            try:
                logging.info("Off-host collector ready for %d endpoints", len(keys))
                server.serve_forever()
            finally:
                stop.set()
