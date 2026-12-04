"""Send high-severity endpoint evidence to a TLS-verified collector."""

import fcntl
import http.client
import json
import logging
import math
import os
import re
import sqlite3
import ssl
import time
from contextlib import contextmanager
from urllib.parse import urlsplit

from . import responder, store
from .backup_job import private_file
from .common import BOOT_ID, uptime

VERSION = 1
ENDPOINT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
EVENT_ID = re.compile(r"[0-9a-f]{32}")
BOOT = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
SEVERITIES = {"high", "critical"}
EVENT_FIELDS = {"kind": 100, "title": 256, "detail": 4096, "subject": 512}
BATCH = 32
REPLAY_LIMIT = 256
MAX_BODY = 1024 * 1024
REQUEST_TIMEOUT = 8
ROUTE = "/v1/endpoints/"
TICKS = 1_000_000_000
SENDER_STATUS = "offhost_sender_status"
DESTINATION = "offhost_destination"
HISTORY_CHOICES = {"new-only", "backfill"}
EXCLUDED = 2  # Keep skipped rows out of the queue until their local events expire.
EMPTY_STATUS = {"last_attempt_at": None, "last_success_at": None, "last_failure_reason": None}


class EnrollmentRequired(ValueError):
    pass


@contextmanager
def exclusive(directory, name, *, owner=None):
    path = directory / name
    flags = os.O_WRONLY | os.O_NOFOLLOW
    needs_owner = False
    if owner is None or os.geteuid() != 0:
        fd = os.open(path, flags | os.O_CREAT, 0o600)
    else:
        try:
            fd = os.open(path, flags | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            fd = os.open(path, flags)
        else:
            needs_owner = True
    with os.fdopen(fd, "wb") as stream:
        if needs_owner:
            os.fchown(fd, *owner)
        if owner is not None and os.fstat(fd).st_uid != owner[0]:
            raise ValueError("Collector lock ownership does not match its state directory")
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("An off-host process already uses this state") from None
        yield


def read_settings(path, required, optional=()):
    with private_file(path) as stream:
        raw = stream.read(64 * 1024 + 1)
    if len(raw) > 64 * 1024:
        raise ValueError("Off-host configuration exceeds the size limit")
    data = json.loads(raw)
    if not isinstance(data, dict) or not required <= data.keys() or data.keys() - required - set(optional):
        raise ValueError("Invalid off-host configuration fields")
    return data


def filename(directory, value):
    if not isinstance(value, str) or not value or len(value) > 1024 or "\x00" in value:
        raise ValueError("Invalid off-host configuration filename")
    return directory / value


def read_key(path):
    with private_file(path) as stream:
        data = stream.read(129).strip()
    if not re.fullmatch(rb"[a-fA-F0-9]{64}", data):
        raise ValueError("Off-host credentials must contain 32 random bytes encoded as 64 hexadecimal characters")
    return data.decode("ascii").lower()


def sender_settings(path):
    data = read_settings(path, {"endpoint", "url", "key_file"}, {"ca_file", "history"})
    endpoint, url = data["endpoint"], data["url"]
    if not isinstance(endpoint, str) or not ENDPOINT.fullmatch(endpoint):
        raise ValueError("Invalid off-host endpoint name")
    if not isinstance(url, str) or not url or len(url) > 512 or not url.isprintable() or any(c.isspace() for c in url):
        raise ValueError("Invalid off-host collector URL")
    parsed = urlsplit(url)
    port = 443 if parsed.port is None else parsed.port
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.path not in {"", "/"} or parsed.query or parsed.fragment or not 1 <= port <= 65535):
        raise ValueError("Use an HTTPS collector origin without credentials or a path")
    history = data.get("history")
    if "history" in data and (not isinstance(history, str) or history not in HISTORY_CHOICES):
        raise ValueError('Set sender history to "new-only" or "backfill"')
    key_file = filename(path.parent, data["key_file"])
    ca = filename(path.parent, data["ca_file"]) if "ca_file" in data else None
    return [parsed.hostname, port, endpoint], key_file, ca, history


def valid_text(value, limit):
    if not isinstance(value, str) or len(value) > limit:
        return False
    try:
        value.encode("utf-8")
    except UnicodeError:
        return False
    return True


def validate_payload(raw, now):
    packet = json.loads(raw.decode("utf-8"))
    if (not isinstance(packet, dict) or packet.keys() != {"version", "sent_at", "boot_id", "events"}
            or type(packet["version"]) is not int or packet["version"] != VERSION):
        raise ValueError("Invalid off-host report")
    sent, boot, events = packet["sent_at"], packet["boot_id"], packet["events"]
    if (type(sent) is not int or not int((now - 120) * TICKS) <= sent <= int((now + 30) * TICKS)
            or (boot is not None and (not isinstance(boot, str) or not BOOT.fullmatch(boot)))
            or not isinstance(events, list) or len(events) > BATCH or (boot is None and not events)):
        raise ValueError("Invalid or expired off-host report")
    seen = set()
    for event in events:
        if not isinstance(event, dict) or event.keys() != {"id", "at", "severity", *EVENT_FIELDS}:
            raise ValueError("Invalid off-host event")
        identity, at = event["id"], event["at"]
        if (not isinstance(identity, str) or not EVENT_ID.fullmatch(identity) or identity in seen
                or type(at) not in (int, float) or not 0 <= at <= 253402300799 or not math.isfinite(at)
                or not isinstance(event["severity"], str) or event["severity"] not in SEVERITIES
                or any(not valid_text(event[key], limit) for key, limit in EVENT_FIELDS.items())):
            raise ValueError("Invalid off-host event")
        seen.add(identity)
    return packet


def pending(db, destination, history):
    db.execute("BEGIN IMMEDIATE")
    if store.property_get(db, DESTINATION) != destination:
        if history == "new-only":
            db.execute(
                "INSERT INTO offhost_delivery(event_id,delivered) SELECT id,? FROM events "
                "WHERE severity IN ('high','critical') "
                "ON CONFLICT(event_id) DO UPDATE SET delivered=excluded.delivered, acknowledged_at=NULL", (EXCLUDED,),
            )
        elif history == "backfill":
            db.execute("UPDATE offhost_delivery SET delivered=0, acknowledged_at=NULL")
        else:
            raise EnrollmentRequired('Set sender history to "new-only" or "backfill" before enrolling this destination')
        store.property_set(db, DESTINATION, destination)
    db.execute(
        "INSERT INTO offhost_delivery(event_id) SELECT id FROM events "
        "WHERE severity IN ('high','critical') AND NOT EXISTS "
        "(SELECT 1 FROM offhost_delivery WHERE event_id=events.id) ORDER BY id LIMIT ?", (BATCH,),
    )
    return [dict(row) for row in db.execute(
        "SELECT d.export_id AS id,e.at,e.severity,e.kind,e.title,e.detail,e.subject "
        "FROM offhost_delivery d JOIN events e ON e.id=d.event_id "
        "WHERE d.delivered=0 ORDER BY d.event_id LIMIT ?", (BATCH,),
    )]


def monitor_database(directory):
    database = directory / "monitor.sqlite3"
    if not database.is_file():
        raise ValueError("Endpoint monitor database is missing")
    return database


def event_totals(db, *, pending_only):
    query = "SELECT count(*), min(e.at) FROM events e WHERE e.severity IN ('high','critical')"
    if pending_only and db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='offhost_delivery'"
    ).fetchone():
        query += " AND NOT EXISTS (SELECT 1 FROM offhost_delivery d WHERE d.event_id=e.id AND d.delivered<>0)"
    count, oldest = db.execute(query).fetchone()
    return count, None if oldest is None else max(0.0, time.time() - oldest)


def enrollment_preview(directory, config):
    destination, _, _, history = sender_settings(config)
    with store.connect(monitor_database(directory), read_only=True) as db:
        db.execute("BEGIN")
        required = store.property_get(db, DESTINATION) != destination
        count, age = event_totals(db, pending_only=False)
        choices = {"new-only": 0, "backfill": count} if required else None
        queued = choices.get(history) if required else event_totals(db, pending_only=True)[0]
    return {
        "endpoint": destination[2], "enrollment_required": required, "history": history,
        "retained_events": count, "oldest_retained_age_seconds": age,
        "initial_queue_by_history": choices, "pending_events": queued,
    }


def sender_status(directory):
    database = monitor_database(directory)
    with store.connect(database, read_only=True) as db:
        db.execute("BEGIN")
        status = store.property_get(db, SENDER_STATUS, EMPTY_STATUS)
        count, age = event_totals(db, pending_only=True)
    return {**status, "pending_events": count, "oldest_pending_age_seconds": age}


def transmit(host, port, endpoint, key, ca, packet):
    context = ssl.create_default_context(cafile=ca)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    body = json.dumps(packet, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
    connection = http.client.HTTPSConnection(host, port, timeout=REQUEST_TIMEOUT, context=context)
    try:
        connection.request("POST", ROUTE + endpoint, body,
                           {"Authorization": "Bearer " + key, "Content-Type": "application/json"})
        if connection.getresponse().status != 204:
            raise ValueError("Off-host collector did not accept the report")
    except http.client.HTTPException:
        raise ValueError("Invalid response from off-host collector") from None
    finally:
        connection.close()


def delivery_failure(error):
    if isinstance(error, ssl.SSLCertVerificationError):
        return "Collector TLS certificate verification failed"
    if isinstance(error, ssl.SSLError):
        return "Collector TLS handshake failed"
    if isinstance(error, TimeoutError):
        return "Collector connection or response timed out"
    if isinstance(error, ValueError):
        return "Collector rejected the report or returned an invalid response"
    return "Collector connection or delivery failed"


def send_events(destination, key, ca, boot, events):
    for event in events:
        for field, limit in EVENT_FIELDS.items():
            event[field] = event[field][:limit].encode("utf-8", "replace").decode("utf-8")
    packet = {"version": VERSION, "sent_at": time.time_ns(), "boot_id": boot, "events": events}
    transmit(*destination, key, ca, packet)


def replay(directory, config, since, limit, after_id, *, include_undated=False):
    if not 0 < since <= time.time():
        raise ValueError("Replay cutoff must be a positive Unix timestamp at or before the current time")
    if not 1 <= limit <= REPLAY_LIMIT or not 0 <= after_id < 2**63:
        raise ValueError(f"Use a replay limit between 1 and {REPLAY_LIMIT} and a valid nonnegative event cursor")
    database = monitor_database(directory)
    with exclusive(directory, "offhost-send.lock"):
        store.initialize(database)
        destination, key_file, ca, _ = sender_settings(config)
        with store.connect(database, read_only=True) as db:
            db.execute("BEGIN")
            if store.property_get(db, DESTINATION) != destination:
                raise EnrollmentRequired("Replay requires the sender's existing enrolled collector destination")
            selected = db.execute(
                "SELECT d.event_id AS cursor,d.export_id AS id,e.at,e.severity,e.kind,e.title,e.detail,e.subject "
                "FROM offhost_delivery d JOIN events e ON e.id=d.event_id "
                "WHERE d.delivered=1 AND d.event_id>? AND e.severity IN ('high','critical') "
                "AND (d.acknowledged_at>=? OR (? AND d.acknowledged_at IS NULL)) "
                "ORDER BY d.event_id LIMIT ?", (after_id, since, include_undated, limit + 1),
            ).fetchall()
        next_after_id = selected[limit - 1]["cursor"] if len(selected) > limit else None
        events = [dict(row) for row in selected[:limit]]
        if events:
            key = read_key(key_file)
            for event in events:
                del event["cursor"]
            for start in range(0, len(events), BATCH):
                send_events(destination, key, ca, None, events[start:start + BATCH])
        return {"events": len(events), "next_after_id": next_after_id}


def send(directory, runtime, settings, config):
    database = monitor_database(directory)
    with exclusive(directory, "offhost-send.lock"):
        store.initialize(database)
        with store.connect(database) as db:
            status = {**store.property_get(db, SENDER_STATUS, EMPTY_STATUS), "last_attempt_at": time.time()}
            store.property_set(db, SENDER_STATUS, status)
        failure = "Sender settings or credentials could not be loaded"
        try:
            destination, key_file, ca, history = sender_settings(config)
            key = read_key(key_file)
            failure = "Sender delivery state could not be updated"
            with store.connect(database) as db:
                events = pending(db, destination, history)
            try:
                responder.heartbeat(os.geteuid(), uptime(), settings, runtime=runtime)
                boot = BOOT_ID
            except (OSError, ValueError, RecursionError):
                boot = None
            if boot is None and not events:
                return {"heartbeat": False, "events": 0}
            try:
                send_events(destination, key, ca, boot, events)
            except (OSError, ValueError, RecursionError) as error:
                failure = delivery_failure(error)
                raise
            with store.connect(database) as db:
                acknowledged_at = time.time()
                db.executemany("UPDATE offhost_delivery SET delivered=1, acknowledged_at=? WHERE export_id=?",
                               ((acknowledged_at, event["id"]) for event in events))
                store.property_set(db, SENDER_STATUS,
                                   {**status, "last_success_at": acknowledged_at, "last_failure_reason": None})
        except (OSError, ValueError, RecursionError, sqlite3.Error) as error:
            if isinstance(error, EnrollmentRequired):
                failure = str(error)
            try:
                with store.connect(database) as db:
                    store.property_set(db, SENDER_STATUS, {**status, "last_failure_reason": failure})
            except sqlite3.Error:
                logging.warning("Unable to record off-host sender failure")
            raise
        return {"heartbeat": boot is not None, "events": len(events)}
