import ipaddress
import json
import shutil
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from watchdog import collector, collector_backup_job, offhost, store
from watchdog.common import BOOT_ID, uptime, write_json

NOW = 1_800_000_000
EVENT = {"id": "c" * 32, "at": NOW, "severity": "critical", "kind": "integrity",
         "title": "Protected file changed", "detail": "Synthetic evidence", "subject": "/fixture"}


def packet(at, *, boot=BOOT_ID, events=()):
    return {"version": 1, "sent_at": int(at * offhost.TICKS), "boot_id": boot, "events": list(events)}


class OffHostTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.database = self.root / collector.STATE_NAME
        collector.initialize(self.database, {"a", "b"}, None, NOW)

    def test_never_seen_silence_restart_and_recovery(self):
        collector.receive(self.database, "a", packet(NOW + 20), NOW + 20)
        collector.check_silence(self.database, NOW + 30, 30)
        collector.initialize(self.database, {"a", "b"}, None, NOW + 31)
        collector.check_silence(self.database, NOW + 32, 30)
        state = collector.status(self.database, 10)
        self.assertEqual(["reporting", "silent"], [row["status"] for row in state["endpoints"]])
        self.assertEqual(["Endpoint heartbeat missing: b"], [row["title"] for row in state["alerts"]])
        collector.receive(self.database, "b", packet(NOW + 35), NOW + 35)
        state = collector.status(self.database, 10)
        self.assertEqual("reporting", state["endpoints"][1]["status"])
        self.assertEqual("Endpoint heartbeat recovered: b", state["alerts"][0]["title"])
        collector.initialize(self.database, {"b"}, None, NOW + 36)
        self.assertEqual(["b"], [row["name"] for row in collector.status(self.database, 10)["endpoints"]])

    def test_events_without_heartbeat_do_not_clear_silence_and_replays_do_not_advance_it(self):
        report = packet(NOW, events=[EVENT])
        self.assertTrue(collector.receive(self.database, "a", report, NOW))
        self.assertFalse(collector.receive(self.database, "a", report, NOW + 25))
        collector.check_silence(self.database, NOW + 30, 30)
        self.assertTrue(collector.receive(self.database, "a", packet(NOW + 40, boot=None, events=[EVENT]), NOW + 40))
        state = collector.status(self.database, 10)
        self.assertEqual(NOW + 40, state["endpoints"][0]["last_report"])
        self.assertEqual(NOW, state["endpoints"][0]["last_heartbeat"])
        self.assertEqual("silent", state["endpoints"][0]["status"])
        self.assertEqual(1, len(state["events"]))
        self.assertEqual(NOW, state["events"][0]["received_at"])

    def test_silence_uses_existing_email_outbox(self):
        email = {"recipient": "to@example.com", "sender": "from@example.com", "host": "localhost",
                 "port": 587, "minimum_severity": "high"}
        collector.initialize(self.database, {"a"}, email, NOW)
        collector.check_silence(self.database, NOW + 30, 30)
        collector.check_silence(self.database, NOW + 40, 30)
        self.assertEqual(1, collector.status(self.database, 10)["pending_alert_emails"])

    def test_collector_migration_preserves_history_and_replay_state(self):
        self.database.chmod(0o600)
        destination = self.root / "persistent"
        destination.mkdir(mode=0o700)
        report = packet(NOW, events=[EVENT])
        self.assertTrue(collector.receive(self.database, "a", report, NOW))
        collector.check_silence(self.database, NOW + 40, 30)
        with offhost.exclusive(self.root, "collector.lock"):
            with self.assertRaisesRegex(ValueError, "already uses this state"):
                collector.migrate(self.root, destination)

        collector.migrate(self.root, destination)
        copied = destination / collector.STATE_NAME
        self.assertEqual(collector.status(self.database, 10), collector.status(copied, 10))
        self.assertFalse(collector.receive(copied, "a", report, NOW + 41))
        self.assertTrue(collector.receive(copied, "a", packet(NOW + 42, events=[EVENT]), NOW + 42))
        self.assertEqual(1, len(collector.status(copied, 10)["events"]))
        with self.assertRaisesRegex(ValueError, "already has collector database"):
            collector.migrate(self.root, destination)

    def test_scheduled_collector_backup_retains_last_good_snapshot_on_failure(self):
        self.database.chmod(0o600)
        root = self.root / "scheduled"
        root.mkdir(mode=0o700)
        first = collector_backup_job.run(self.root, root, keep=1)
        good = collector_backup_job.status(root)
        self.assertIsNone(good["last_error"])
        unrelated = root / "unrelated"
        unrelated.write_text("keep")
        linked = root / ("collector-" + "9" * 20 + "-" + "a" * 16)
        linked.symlink_to(first, target_is_directory=True)

        with patch.object(collector, "verify_collector_backup", side_effect=ValueError("Invalid snapshot")):
            with self.assertRaisesRegex(ValueError, "Invalid snapshot"):
                collector_backup_job.run(self.root, root, keep=1)
        failed = collector_backup_job.status(root)
        self.assertEqual(failed["last_success_at"], good["last_success_at"])
        self.assertEqual(failed["last_snapshot"], first.name)
        self.assertEqual(failed["last_error"], "Invalid snapshot")
        collector.verify_collector_backup(first)

        second = collector_backup_job.run(self.root, root, keep=1)
        self.assertFalse(first.exists())
        self.assertEqual(unrelated.read_text(), "keep")
        self.assertTrue(linked.is_symlink())
        self.assertIsNone(collector_backup_job.status(root)["last_error"])
        self.assertEqual(collector_backup_job.status(root)["last_snapshot"], second.name)
        collector.verify_collector_backup(second)

    def test_online_collector_backup_restores_committed_wal_and_rejects_corruption(self):
        self.database.chmod(0o600)
        report = packet(NOW + 20, events=[EVENT])
        backup = self.root / "snapshot"
        restored = self.root / "restored"
        restored.mkdir(mode=0o700)
        with offhost.exclusive(self.root, "collector.lock"), store.connect(self.database) as writer:
            writer.execute("PRAGMA wal_autocheckpoint=0")
            self.assertTrue(collector.receive(self.database, "a", report, NOW + 20))
            collector.check_silence(self.database, NOW + 60, 30)
            before = collector.status(self.database, 10)
            writer.execute("UPDATE endpoints SET enrolled_at=0")
            self.assertTrue(self.database.with_suffix(".sqlite3-wal").is_file())
            collector.backup_collector(self.root, backup)
            with self.assertRaises(FileExistsError):
                collector.backup_collector(self.root, backup)
            writer.rollback()

        collector.verify_collector_backup(backup)
        with offhost.exclusive(restored, "collector.lock"):
            with self.assertRaisesRegex(ValueError, "already uses"):
                collector.restore_collector(backup, restored)
        collector.restore_collector(backup, restored)
        database = restored / collector.STATE_NAME
        self.assertEqual(before, collector.status(database, 10))
        self.assertFalse(collector.receive(database, "a", report, NOW + 61))
        self.assertTrue(collector.receive(database, "a", packet(NOW + 62, events=[EVENT]), NOW + 62))
        self.assertEqual(len(collector.status(database, 10)["events"]), 1)
        with self.assertRaisesRegex(ValueError, "already has collector database"):
            collector.restore_collector(backup, restored)

        with (backup / collector.STATE_NAME).open("ab") as snapshot:
            snapshot.write(b"corruption")
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            collector.verify_collector_backup(backup)
        rejected = self.root / "rejected"
        rejected.mkdir(mode=0o700)
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            collector.restore_collector(backup, rejected)
        self.assertFalse((rejected / collector.STATE_NAME).exists())

    def test_payload_rejects_expired_malformed_or_low_severity_evidence(self):
        for report in (packet(NOW - 121), packet(NOW + 31), packet(NOW, boot=None),
                       packet(NOW, events=[EVENT, EVENT]), packet(NOW, events=[{**EVENT, "severity": "medium"}]),
                       packet(NOW, events=[{**EVENT, "title": "\ud800"}]), {**packet(NOW), "version": True}):
            with self.subTest(report=report):
                with self.assertRaises(ValueError):
                    offhost.validate_payload(json.dumps(report).encode(), NOW)
        self.assertEqual(packet(NOW, events=[EVENT]),
                         offhost.validate_payload(json.dumps(packet(NOW, events=[EVENT])).encode(), NOW))

    def test_local_event_id_reuse_gets_a_new_export_id(self):
        db = self.root / "monitor.sqlite3"
        store.initialize(db)
        with store.connect(db) as connection:
            first = store.event(connection, NOW, "high", "unit", "First")
        with store.connect(db) as connection:
            initial, = offhost.pending(connection, ["localhost", 8443, "a"], "backfill")
        with store.connect(db) as connection:
            connection.execute("DELETE FROM events")
            second = store.event(connection, NOW, "high", "unit", "Second")
        with store.connect(db) as connection:
            replacement, = offhost.pending(connection, ["localhost", 8443, "a"], None)
        self.assertEqual(first, second)
        self.assertNotEqual(initial["id"], replacement["id"])

    def test_sender_status_reads_legacy_and_unregistered_events_without_writing(self):
        database = self.root / "monitor.sqlite3"
        store.initialize(database)
        with store.connect(database) as db:
            db.execute("DROP TABLE offhost_delivery")
            store.event(db, NOW - 500, "medium", "fixture", "Old medium event")
            store.event(db, NOW - 60, "high", "fixture", "Oldest eligible event")
            for index in range(offhost.BATCH):
                store.event(db, NOW - index, "critical", "fixture", f"Critical event {index}")
        with patch.object(offhost.time, "time", return_value=NOW):
            self.assertEqual({
                "last_attempt_at": None, "last_success_at": None, "last_failure_reason": None,
                "pending_events": offhost.BATCH + 1, "oldest_pending_age_seconds": 60,
            }, offhost.sender_status(self.root))
        with store.connect(database) as db:
            self.assertIsNone(db.execute("SELECT 1 FROM sqlite_master WHERE name='offhost_delivery'").fetchone())
            self.assertIsNone(store.property_get(db, offhost.SENDER_STATUS))
        self.assertFalse((self.root / "offhost-send.lock").exists())

    def test_replay_selects_acknowledgments_without_changing_the_sender_queue(self):
        database = self.root / "monitor.sqlite3"
        store.initialize(database)
        destination = ["localhost", 8443, "a"]
        with store.connect(database) as db:
            db.execute("ALTER TABLE offhost_delivery DROP COLUMN acknowledged_at")
            store.property_set(db, offhost.DESTINATION, destination)
            for title, delivered in (("Undated", 1), ("Before snapshot", 1), ("Delayed acknowledgment", 1),
                                     ("After snapshot", 1), ("Excluded", offhost.EXCLUDED), ("Pending", 0)):
                event_id = store.event(db, NOW - 100 if title != "After snapshot" else NOW, "high", "fixture", title)
                db.execute("INSERT INTO offhost_delivery (event_id, delivered) VALUES (?,?)", (event_id, delivered))
        store.initialize(database)
        config = self.root / "sender.json"
        key = self.root / "endpoint.key"
        write_json(config, {"endpoint": "a", "url": "https://localhost:8443", "key_file": key.name})
        key.write_text("a" * 64)
        key.chmod(0o600)
        with store.connect(database) as db:
            db.executemany("UPDATE offhost_delivery SET acknowledged_at=? WHERE event_id=?",
                           [(NOW - 1, 2), (NOW, 3), (NOW + 1, 4)])
            original = db.execute("SELECT * FROM offhost_delivery ORDER BY event_id").fetchall()

        with patch.object(offhost.time, "time", return_value=NOW + 10), patch.object(offhost, "transmit") as send:
            first = offhost.replay(self.root, config, NOW, 1, 0)
            self.assertEqual({"events": 1, "next_after_id": 3}, first)
            self.assertEqual({"events": 1, "next_after_id": None},
                             offhost.replay(self.root, config, NOW, 1, first["next_after_id"]))
            self.assertEqual({"events": 3, "next_after_id": None},
                             offhost.replay(self.root, config, NOW, 10, 0, include_undated=True))
            reports = [call.args[-1] for call in send.call_args_list]
            self.assertEqual([["Delayed acknowledgment"], ["After snapshot"],
                              ["Undated", "Delayed acknowledgment", "After snapshot"]],
                             [[event["title"] for event in report["events"]] for report in reports])
            self.assertTrue(all(report["boot_id"] is None for report in reports))
            self.assertEqual(original[2]["export_id"], reports[0]["events"][0]["id"])
            with self.assertRaises(ValueError):
                offhost.replay(self.root, config, NOW, offhost.REPLAY_LIMIT + 1, 0)
            write_json(config, {"endpoint": "b", "url": "https://localhost:8443", "key_file": key.name,
                                "history": "backfill"})
            with self.assertRaises(offhost.EnrollmentRequired):
                offhost.replay(self.root, config, NOW, 10, 0)
            self.assertEqual(3, send.call_count)
        with store.connect(database) as db:
            self.assertEqual(original, db.execute("SELECT * FROM offhost_delivery ORDER BY event_id").fetchall())
            self.assertEqual(destination, store.property_get(db, offhost.DESTINATION))
            self.assertIsNone(store.property_get(db, offhost.SENDER_STATUS))

    def test_first_enrollment_preview_and_new_only_exclude_retained_events(self):
        database = self.root / "monitor.sqlite3"
        store.initialize(database)
        with store.connect(database) as db:
            old_id = store.event(db, NOW, "high", "fixture", "Retained high")
            store.event(db, NOW, "medium", "fixture", "Retained medium")
        config = self.root / "sender.json"
        key = self.root / "endpoint.key"
        key.write_text("a" * 64)
        key.chmod(0o600)
        settings = {"endpoint": "a", "url": "https://localhost:8443", "key_file": key.name}
        write_json(config, settings)
        preview = offhost.enrollment_preview(self.root, config)
        self.assertTrue(preview["enrollment_required"])
        self.assertEqual({"new-only": 0, "backfill": 1}, preview["initial_queue_by_history"])
        self.assertIsNone(preview["pending_events"])
        self.assertFalse((self.root / "offhost-send.lock").exists())
        with patch.object(offhost, "transmit") as transmit:
            with self.assertRaises(offhost.EnrollmentRequired):
                offhost.send(self.root, self.root, {}, config)
            transmit.assert_not_called()
        with store.connect(database) as db:
            self.assertIsNone(store.property_get(db, offhost.DESTINATION))
            self.assertEqual(0, db.execute("SELECT count(*) FROM offhost_delivery").fetchone()[0])

        write_json(config, {**settings, "history": "new-only"})
        self.assertEqual(0, offhost.enrollment_preview(self.root, config)["pending_events"])
        self.assertEqual({"heartbeat": False, "events": 0}, offhost.send(self.root, self.root, {}, config))
        self.assertEqual(0, offhost.sender_status(self.root)["pending_events"])
        self.assertFalse(offhost.enrollment_preview(self.root, config)["enrollment_required"])
        write_json(config, {**settings, "history": "backfill"})
        self.assertEqual({"heartbeat": False, "events": 0}, offhost.send(self.root, self.root, {}, config))
        with store.connect(database) as db:
            db.execute("DELETE FROM events")
            new_id = store.event(db, NOW, "critical", "fixture", "New critical")
        self.assertEqual(old_id, new_id)
        write_json(config, settings)  # Existing destinations can continue with legacy settings.
        with patch.object(offhost, "transmit") as transmit:
            self.assertEqual({"heartbeat": False, "events": 1}, offhost.send(self.root, self.root, {}, config))
        packet_sent = transmit.call_args.args[-1]
        self.assertEqual(["New critical"], [event["title"] for event in packet_sent["events"]])
        self.assertEqual(0, offhost.sender_status(self.root)["pending_events"])

        write_json(config, {**settings, "endpoint": "b"})
        self.assertTrue(offhost.enrollment_preview(self.root, config)["enrollment_required"])
        with self.assertRaises(offhost.EnrollmentRequired):
            offhost.send(self.root, self.root, {}, config)

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL is required for off-host TLS integration")
    def test_verified_tls_delivery_and_acknowledgment_retry(self):
        certificate = self.root / "collector.pem"
        key = self.root / "collector-key.pem"
        subprocess.run(
            ["/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
             "-subj", "/CN=offhost-fixture", "-addext", "subjectAltName=IP:127.0.0.1",
             "-keyout", str(key), "-out", str(certificate)],
            capture_output=True, check=True, timeout=15,
        )
        try:
            probe = collector.Server(ipaddress.ip_address("127.0.0.1"), 0, self.database,
                                     {"a": "a" * 64, "b": "b" * 64}, ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER), 300, 30)
        except PermissionError:
            self.skipTest("Local socket access is unavailable")
        self.addCleanup(probe.server_close)
        probe.tls.load_cert_chain(certificate, key)
        probe.next_check = time.monotonic() + 60
        thread = threading.Thread(target=probe.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(probe.shutdown)
        port = probe.server_port
        config = self.root / "sender.json"
        credential = self.root / "endpoint.key"
        write_json(config, {"endpoint": "a", "url": f"https://127.0.0.1:{port}",
                            "key_file": credential.name, "ca_file": certificate.name, "history": "backfill"})
        credential.write_text("a" * 64)
        credential.chmod(0o600)
        database = self.root / "monitor.sqlite3"
        store.initialize(database)
        with store.connect(database) as db:
            store.event(db, time.time(), "high", "fixture", "One high alert")
            store.event(db, time.time(), "medium", "fixture", "Medium event stays local")
        self.assertEqual(1, offhost.enrollment_preview(self.root, config)["pending_events"])
        write_json(self.root / "heartbeat.json", {"at": uptime(), "boot_id": BOOT_ID, "blocks": {}, "isolate": False})
        settings = {"heartbeat_timeout": 45}

        with self.assertRaises(ssl.SSLCertVerificationError):
            offhost.transmit("localhost", port, "a", "a" * 64, certificate, packet(time.time()))
        with self.assertRaisesRegex(ValueError, "did not accept"):
            offhost.transmit("127.0.0.1", port, "a", "b" * 64, certificate, packet(time.time()))
        self.assertIsNone(collector.status(self.database, 10)["endpoints"][0]["last_heartbeat"])

        send = offhost.transmit

        def lost_response(*args):
            send(*args)
            raise OSError("Response lost after commit")

        with patch.object(offhost, "transmit", side_effect=lost_response):
            with self.assertRaisesRegex(OSError, "Response lost"):
                offhost.send(self.root, self.root, settings, config)
        with store.connect(database) as db:
            self.assertEqual(0, db.execute("SELECT delivered FROM offhost_delivery").fetchone()[0])
        failed = offhost.sender_status(self.root)
        self.assertEqual(1, failed["pending_events"])
        self.assertIsNotNone(failed["last_attempt_at"])
        self.assertIsNone(failed["last_success_at"])
        self.assertEqual("Collector connection or delivery failed", failed["last_failure_reason"])
        self.assertEqual({"heartbeat": True, "events": 1}, offhost.send(self.root, self.root, settings, config))
        recovered = offhost.sender_status(self.root)
        self.assertEqual(0, recovered["pending_events"])
        self.assertIsNone(recovered["oldest_pending_age_seconds"])
        self.assertIsNone(recovered["last_failure_reason"])
        self.assertGreaterEqual(recovered["last_success_at"], recovered["last_attempt_at"])
        self.assertGreaterEqual(recovered["last_attempt_at"], failed["last_attempt_at"])
        state = collector.status(self.database, 10)
        self.assertEqual(["One high alert"], [row["title"] for row in state["events"]])
        self.assertEqual("reporting", state["endpoints"][0]["status"])
        self.assertEqual({"heartbeat": True, "events": 0}, offhost.send(self.root, self.root, settings, config))

        (self.root / "heartbeat.json").unlink()
        with store.connect(database) as db:
            store.event(db, time.time(), "critical", "fixture", "Event during loss of monitor heartbeat")
        previous = collector.status(self.database, 10)["endpoints"][0]["last_heartbeat"]
        self.assertEqual({"heartbeat": False, "events": 1}, offhost.send(self.root, self.root, settings, config))
        self.assertEqual(previous, collector.status(self.database, 10)["endpoints"][0]["last_heartbeat"])
        last_success = offhost.sender_status(self.root)["last_success_at"]
        self.assertEqual({"heartbeat": False, "events": 0}, offhost.send(self.root, self.root, settings, config))
        self.assertEqual(last_success, offhost.sender_status(self.root)["last_success_at"])
