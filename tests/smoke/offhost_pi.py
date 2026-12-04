"""Verify off-host delivery from an SSH-connected Pi using temporary state."""

import argparse
import base64
from contextlib import ExitStack
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shlex
import socket
import subprocess
import sys
import tempfile
import time

from offhost_vms import matching, wait_for

REPO = Path(__file__).resolve().parents[2]
ENDPOINT = "pi-smoke"
SILENCE_SECONDS = 30
RETAINED_HIGH = "Pi smoke high-severity fixture before enrollment"
NEW_HIGH = "Pi smoke high-severity fixture after enrollment"
MEDIUM = "Pi smoke medium-severity fixture"
CRITICAL = "Pi smoke critical fixture queued during outage"
OUTAGE_HIGH = "Pi smoke high-severity fixture queued during outage"
AFTER_SNAPSHOT = "Pi smoke event acknowledged after the snapshot"
DELAYED_ACK = "Pi smoke event recorded before the snapshot and acknowledged afterward"
RECOVERY_QUEUED = "Pi smoke event queued during collector replacement"
TOOL_LAUNCHER = (
    "import runpy,sys; from watchdog import backup_crypto,backup_job; "
    "backup_crypto.AGE=sys.argv.pop(1); backup_job.RCLONE=sys.argv.pop(1); "
    "runpy.run_module('watchdog',run_name='__main__')"
)
FIXTURE = """
import json
from pathlib import Path
import sys
import time

from watchdog import store
from watchdog.common import BOOT_ID, uptime

operation, *arguments = sys.argv[1:]
if operation == "heartbeat":
    Path("heartbeat.json").write_text(json.dumps({
        "boot_id": BOOT_ID, "at": uptime(), "isolate": False, "blocks": {},
    }))
else:
    database = Path("monitor.sqlite3")
    store.initialize(database)
    with store.connect(database) as db:
        if operation == "event":
            severity, title = arguments
            store.event(db, time.time(), severity, "pi-smoke", title)
        elif operation == "retry":
            updated = db.execute(
                "UPDATE offhost_delivery SET delivered=0 WHERE delivered=1 AND event_id IN "
                "(SELECT id FROM events WHERE kind='pi-smoke' AND title=?)", arguments,
            )
            if updated.rowcount != 1:
                raise RuntimeError("Expected one acknowledged critical fixture to retry")
        else:
            raise ValueError(operation)
"""


def ssh(host, command, data=None, *, timeout=25):
    result = subprocess.run([
        "ssh", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
        "-o", "ClearAllForwardings=yes", "-o", "ConnectTimeout=5",
        "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2",
        "--", host, command,
    ], input=data if data is not None else b"", capture_output=True, timeout=timeout)
    if result.returncode:
        detail = (result.stdout + result.stderr).decode(errors="replace").strip()
        raise RuntimeError(f"Pi SSH command exited {result.returncode}: {detail}")
    return result.stdout.decode().strip()


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def verify_outage(snapshot, fixture, sender_status, preview, history):
    missing_title = f"Endpoint heartbeat missing: {ENDPOINT}"
    recovery_title = f"Endpoint heartbeat recovered: {ENDPOINT}"

    def send(events):
        result = fixture("heartbeat", send=True)
        assert result == {"heartbeat": True, "events": events}, result

    def backlog(count):
        status = sender_status()
        assert status["pending_events"] == count, status
        age = status["oldest_pending_age_seconds"]
        assert (age >= 0 if count else age is None), status
        return status

    fixture("event", "high", RETAINED_HIGH)
    fixture("event", "medium", MEDIUM)
    initial = backlog(1)
    assert initial["last_attempt_at"] is None and initial["last_success_at"] is None, initial
    enrollment = preview()
    assert enrollment["enrollment_required"] and enrollment["history"] == history, enrollment
    assert enrollment["initial_queue_by_history"] == {"new-only": 0, "backfill": 1}, enrollment
    assert enrollment["pending_events"] == (1 if history == "backfill" else 0), enrollment
    assert sender_status()["last_attempt_at"] is None, "Preview changed sender state"
    if history == "new-only":
        send(0)
        backlog(0)
        assert not snapshot()[0]["events"], "New-only enrollment exported retained history"
        fixture("event", "high", NEW_HIGH)
    expected_high = RETAINED_HIGH if history == "backfill" else NEW_HIGH
    send(1)
    assert not preview()["enrollment_required"], "The destination was not recorded"
    delivered = backlog(0)
    assert delivered["last_success_at"] >= delivered["last_attempt_at"], delivered
    before, host = snapshot()
    high, = matching(before, "events", expected_high)
    assert high["severity"] == "high" and high["endpoint"] == ENDPOINT, high
    assert host["status"] == "reporting" and not matching(before, "events", MEDIUM), before
    last_heartbeat = host["last_heartbeat"]
    print(f"The collector accepted a heartbeat and the expected high-severity event in {history} mode.", flush=True)

    # Pause only test sends while keeping the Ethernet link and SSH available.
    fixture("event", "critical", CRITICAL)
    queued = backlog(1)
    fixture("event", "high", OUTAGE_HIGH)
    growing = backlog(2)
    assert growing["last_attempt_at"] == delivered["last_attempt_at"], growing
    assert growing["last_success_at"] == delivered["last_success_at"], growing
    print("The Pi sender reported its backlog growing from 0 to 1 to 2 events.", flush=True)

    def silent():
        state, host = snapshot()
        return (state, host) if host["status"] == "silent" else None

    print("Test sends paused. Waiting for the collector to report silence.", flush=True)
    offline, host = wait_for("collector silence", silent, SILENCE_SECONDS + 20)
    missing, = matching(offline, "alerts", missing_title)
    delay = missing["at"] - last_heartbeat
    assert missing["severity"] == "high" and delay >= SILENCE_SECONDS, missing
    assert host["last_heartbeat"] == last_heartbeat and not matching(offline, "events", CRITICAL), offline
    assert not matching(offline, "alerts", recovery_title), offline
    time.sleep(6)  # Span another collector silence check to detect duplicate alerts.
    assert len(matching(snapshot()[0], "alerts", missing_title)) == 1
    assert backlog(2)["oldest_pending_age_seconds"] > queued["oldest_pending_age_seconds"]
    print(f"The collector recorded one silence alert after {delay:.1f}s.", flush=True)

    send(2)
    drained = backlog(0)
    assert drained["last_attempt_at"] > delivered["last_attempt_at"], drained
    assert drained["last_success_at"] > delivered["last_success_at"], drained
    assert drained["last_failure_reason"] is None, drained
    # Simulate a lost sender acknowledgment and resend the same export ID.
    fixture("retry", CRITICAL)
    backlog(1)
    send(1)
    backlog(0)
    send(0)
    recovered, host = snapshot()
    recovery, = matching(recovered, "alerts", recovery_title)
    critical, = matching(recovered, "events", CRITICAL)
    assert recovery["severity"] == "info" and recovery["at"] > missing["at"], recovery
    assert critical["severity"] == "critical" and critical["endpoint"] == ENDPOINT, critical
    assert host["status"] == "reporting" and host["last_heartbeat"] > last_heartbeat, host
    assert len(matching(recovered, "alerts", missing_title)) == 1, recovered
    assert len(matching(recovered, "events", expected_high)) == 1, recovered
    excluded = RETAINED_HIGH if history == "new-only" else NEW_HIGH
    assert not matching(recovered, "events", excluded) and not matching(recovered, "events", MEDIUM), recovered
    assert len(matching(recovered, "events", OUTAGE_HIGH)) == 1, recovered
    print("The Pi sender reported an empty backlog after delivery and after retry.", flush=True)
    print("The collector recorded one recovery and kept one copy of the critical event after retry.", flush=True)


def start_webdav_storage(work, address, storage, cert, key, local_tools, stack, *, read_only=True):
    with socket.socket() as listener:
        listener.bind((address, 0))
        storage_port = listener.getsockname()[1]
    log_path = work / f"{storage.name}.log"
    log = stack.enter_context(log_path.open("wb"))
    command = [local_tools / "rclone", "serve", "webdav", storage,
               "--addr", f"{address}:{storage_port}", "--cert", cert, "--key", key]
    if read_only:
        command.append("--read-only")
    server = subprocess.Popen(command, stdout=log, stderr=log)
    stack.callback(stop, server)

    def storage_ready():
        if server.poll() is not None:
            raise RuntimeError(log_path.read_text())
        try:
            with socket.create_connection((address, storage_port), timeout=1):
                return True
        except ConnectionRefusedError:
            return False

    wait_for("temporary WebDAV storage", storage_ready, 15)
    return storage_port


def encrypted_snapshot(work, address, host, remote, live, cert, key, local_tools, pi_tools, stack):
    def on_pi(command, data=None, *, timeout=25):
        return ssh(host, f"umask 077 && cd {remote} && {command}", data, timeout=timeout)

    pi_age_keygen = shlex.quote(str(pi_tools / "age-keygen"))
    on_pi(f"{pi_age_keygen} -o recovery.identity")
    recipient = on_pi(f"{pi_age_keygen} -y recovery.identity")
    storage = work / "storage"
    storage.mkdir()
    upload_config = work / "upload.conf"
    upload_config.write_text(f"[fixture]\ntype = alias\nremote = {storage}\n")
    upload_job = work / "upload.json"
    upload_job.write_text(json.dumps({
        "remote": "fixture:backups/collector", "rclone_config": upload_config.name,
        "recipient": recipient, "keep": 0,
    }))
    local_cli = [sys.executable, "-B", "-c", TOOL_LAUNCHER, local_tools / "age", local_tools / "rclone"]
    output = subprocess.check_output([*local_cli, "backups", "publish", "--job", upload_job,
                                      "--collector-directory", live], cwd=REPO, text=True, timeout=60)
    name = output.split()[-1]

    # The uploader writes to the storage fixture locally. The independent Pi verifier sees
    # only its read-only HTTPS endpoint and keeps the private identity in its scratch directory.
    storage_port = start_webdav_storage(work, address, storage, cert, key, local_tools, stack)
    on_pi("cat > recovery.conf", f"[fixture]\ntype = webdav\nurl = https://{address}:{storage_port}/\n".encode())
    on_pi("cat > recovery.json", json.dumps({
        "remote": "fixture:backups/collector", "rclone_config": "recovery.conf", "identity": "recovery.identity",
    }).encode())
    pi_cli = shlex.join(["python3", "-B", "-c", TOOL_LAUNCHER, str(pi_tools / "age"), str(pi_tools / "rclone")])
    drill = on_pi(f"RCLONE_CA_CERT=certificate.pem {pi_cli} backups drill --collector "
                  f"--job recovery.json --archive {shlex.quote(name)}", timeout=90)
    assert name in drill, drill
    print("The Pi independently downloaded, decrypted, and drilled the encrypted snapshot.", flush=True)
    return on_pi, pi_cli, name


def restore_encrypted_snapshot(on_pi, pi_cli, name, pi_tools, replacement):
    rclone = shlex.quote(str(pi_tools / "rclone"))
    source = shlex.quote(f"fixture:backups/collector/{name}")
    output = on_pi(f"{rclone} --ca-cert certificate.pem --config recovery.conf copyto {source} recovery.age && "
                   f"mkdir -m 700 restored && {pi_cli} off-host restore-collector --archive recovery.age "
                   "--identity recovery.identity --directory restored", timeout=90)
    restored = on_pi("base64 -w0 restored/telemetry.sqlite3")
    replacement.mkdir(mode=0o700)
    with (replacement / "telemetry.sqlite3").open("xb") as stream:
        stream.write(base64.b64decode(restored, validate=True))
    prefix = "Snapshot started at Unix timestamp "
    return float(next(line.removeprefix(prefix).removesuffix(".")
                      for line in output.splitlines() if line.startswith(prefix)))


def smoke(host, address, work, history, *, local_tools=None, pi_tools=None):
    connection = ssh(host, 'printf "%s\\n" "$SSH_CONNECTION"').split()
    if len(connection) != 4 or connection[0] != address:
        raise ValueError("The collector IP must match this machine's address on the SSH link to the Pi")
    with socket.socket() as listener:
        listener.bind((address, 0))
        port = listener.getsockname()[1]

    cert, key = work / "certificate.pem", work / "tls.key"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=Watchdog Pi smoke", "-addext", f"subjectAltName=IP:{address}",
        "-keyout", key, "-out", cert,
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    key.chmod(0o600)
    (work / "peer.key").write_text(secrets.token_hex(32))
    (work / "peer.key").chmod(0o600)
    collector_settings = work / "collector.json"
    collector_settings.write_text(json.dumps({
        "listen": address, "port": port, "certificate": cert.name, "private_key": key.name,
        "endpoints": {ENDPOINT: "peer.key"}, "silence_seconds": SILENCE_SECONDS,
    }))
    collector_settings.chmod(0o600)
    (work / "sender.json").write_text(json.dumps({
        "endpoint": ENDPOINT, "url": f"https://{address}:{port}", "key_file": "peer.key", "ca_file": cert.name,
        "history": history,
    }))
    (work / "config.json").write_text("{}")
    sources = sorted(path.relative_to(REPO) for path in (REPO / "watchdog").glob("*.py"))
    archive = subprocess.check_output([
        "tar", "-czf", "-", "-C", REPO, *sources, "-C", work,
        "sender.json", "peer.key", cert.name, "config.json",
    ])

    remote = shlex.quote(f"/tmp/watchdog-offhost-pi-{secrets.token_hex(12)}")
    cli = [sys.executable, "-B", "-m", "watchdog", "off-host"]
    log = work / "collector.log"
    state = work / "live"
    with ExitStack() as stack:
        ssh(host, f"mkdir -m 700 -- {remote}")
        stack.callback(ssh, host, f"rm -rf -- {remote} && test ! -e {remote}")
        ssh(host, f"umask 077 && cd {remote} && tar -xzf -", archive)

        def fixture(*arguments, send=False):
            command = f"umask 077 && cd {remote} && python3 -B - {shlex.join(arguments)}"
            if send:
                command += (" && python3 -B -m watchdog --config config.json off-host send "
                            "--directory . --runtime . --settings sender.json")
            output = ssh(host, command, FIXTURE.encode())
            return json.loads(output) if send else None

        def sender_status():
            command = f"cd {remote} && python3 -B -m watchdog off-host sender-status --directory ."
            return json.loads(ssh(host, command))

        def preview():
            command = (f"cd {remote} && python3 -B -m watchdog off-host enrollment-preview "
                       "--directory . --settings sender.json")
            return json.loads(ssh(host, command))

        def replay(since, limit, after_id=0):
            command = (f"umask 077 && cd {remote} && python3 -B -m watchdog off-host replay --directory . "
                       f"--settings sender.json --since {since} --limit {limit} --after-id {after_id}")
            return json.loads(ssh(host, command))

        def start_collector(directory, logfile):
            output = stack.enter_context(logfile.open("wb"))
            process = subprocess.Popen(cli + ["serve", "--directory", str(directory),
                                               "--settings", str(collector_settings)],
                                       cwd=REPO, stdout=output, stderr=output)
            stack.callback(stop, process)

            def ready():
                if process.poll() is not None:
                    raise RuntimeError(f"Collector exited {process.returncode}")
                return "Off-host collector ready" in logfile.read_text()

            wait_for("collector readiness", ready, 15)
            return process

        def snapshot():
            status = json.loads(subprocess.check_output(cli + ["status", "--directory", str(state)],
                                                        cwd=REPO, timeout=10))
            endpoint, = status["endpoints"]
            assert endpoint["name"] == ENDPOINT, endpoint
            return status, endpoint

        try:
            running = start_collector(state, log)
            print(f"Temporary collector listening on {address}:{port} for {host}.", flush=True)
            verify_outage(snapshot, fixture, sender_status, preview, history)
            if pi_tools is not None:
                before, enrolled = snapshot()
                fixture("event", "high", DELAYED_ACK)
                on_pi, pi_cli, name = encrypted_snapshot(
                    work, address, host, remote, state, cert, key, local_tools, pi_tools, stack,
                )
                fixture("event", "high", AFTER_SNAPSHOT)
                assert fixture("heartbeat", send=True)["events"] == 2
                original = snapshot()[0]
                event_ids = {title: matching(original, "events", title)[0]["event_id"]
                             for title in (DELAYED_ACK, AFTER_SNAPSHOT)}
                started = time.monotonic()
                stop(running)
                fixture("event", "high", RECOVERY_QUEUED)
                assert sender_status()["pending_events"] == 1 and not preview()["enrollment_required"]
                state = work / "replacement"
                cutoff = restore_encrypted_snapshot(on_pi, pi_cli, name, pi_tools, state)
                log = work / "replacement.log"
                start_collector(state, log)
                assert snapshot()[0] == before
                first = replay(cutoff, 1)
                assert first["events"] == 1 and first["next_after_id"] is not None, first
                assert replay(cutoff, 1, first["next_after_id"]) == {"events": 1, "next_after_id": None}
                assert replay(cutoff, 1) == first, "Retry changed the replay cursor"
                overlap = replay(cutoff - 120, 32)
                assert overlap["events"] > 2 and overlap["next_after_id"] is None, overlap
                replayed, endpoint = snapshot()
                assert endpoint["last_heartbeat"] == enrolled["last_heartbeat"]
                assert sender_status()["pending_events"] == 1
                assert len(replayed["events"]) == len(before["events"]) + 2, replayed
                for title, original_id in event_ids.items():
                    recovered_event, = matching(replayed, "events", title)
                    assert recovered_event["event_id"] == original_id, recovered_event
                original_events = {row["event_id"]: row for row in before["events"]}
                assert all(row == original_events[row["event_id"]] for row in replayed["events"]
                           if row["event_id"] in original_events)
                assert fixture("heartbeat", send=True) == {"heartbeat": True, "events": 1}
                recovered, endpoint = snapshot()
                assert endpoint["enrolled_at"] == enrolled["enrolled_at"] and not preview()["enrollment_required"]
                assert endpoint["last_heartbeat"] > enrolled["last_heartbeat"]
                assert sender_status()["pending_events"] == 0
                assert len(matching(recovered, "events", CRITICAL)) == 1
                assert len(matching(recovered, "events", RECOVERY_QUEUED)) == 1
                assert len(recovered["events"]) == len(before["events"]) + 3, recovered
                print(f"Replacement resumed the same enrollment in {time.monotonic() - started:.1f}s; "
                      "both post-snapshot acknowledgments were recovered without duplicates, and the queue drained.",
                      flush=True)
                print("WATCHDOG_OFFHOST_PI_ENCRYPTED_RECOVERY_PASS", flush=True)
        except Exception:
            print(log.read_text(), file=sys.stderr, end="")
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", help="Pi SSH destination with an existing trusted host key")
    parser.add_argument("collector_ip", type=ipaddress.IPv4Address, help="This machine's IPv4 address on the Pi link")
    parser.add_argument("--history", choices=("new-only", "backfill"), default="backfill",
                        help="History policy to test (default: backfill)")
    parser.add_argument("--pi-tools-directory", type=Path,
                        help="Run encrypted recovery with age, age-keygen, and rclone in this absolute path on the Pi")
    parser.add_argument("--tools-directory", type=Path, default=Path("/usr/bin"),
                        help="Local age and rclone directory for the encrypted recovery rehearsal")
    args = parser.parse_args()
    if not __debug__:
        parser.error("Run Python without optimization so smoke-test assertions are enabled")
    if args.pi_tools_directory is not None and not args.pi_tools_directory.is_absolute():
        parser.error("--pi-tools-directory must be an absolute path on the Pi")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="watchdog-offhost-pi-") as directory:
        smoke(args.host, str(args.collector_ip), Path(directory), args.history,
              local_tools=args.tools_directory.resolve(), pi_tools=args.pi_tools_directory)
    print("WATCHDOG_OFFHOST_PI_PASS")


if __name__ == "__main__":
    main()
