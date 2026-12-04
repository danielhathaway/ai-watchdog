"""Exercise encrypted collector backup and restore against a temporary rclone remote."""

import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from watchdog import backup_job, collector, offhost, store


def smoke(work, tools):
    live, remote, restored = (work / name for name in ("live", "storage/backups/collector", "restored"))
    for directory in (live, remote, restored):
        directory.mkdir(mode=0o700, parents=True)
    credential = secrets.token_hex(32)
    (work / "peer.key").write_text(credential)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=Watchdog smoke fixture", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-keyout", work / "tls.key", "-out", work / "cert.pem"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    with closing(socket.socket()) as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    (work / "collector.json").write_text(json.dumps({
        "listen": "127.0.0.1", "port": port, "certificate": "cert.pem", "private_key": "tls.key",
        "endpoints": {"fixture": "peer.key"},
    }))
    (work / "rclone.conf").write_text(f"[fixture]\ntype = alias\nremote = {work / 'storage'}\n")
    identity = work / "identity"
    wrong_identity = work / "wrong-identity"
    for path in (identity, wrong_identity):
        subprocess.run([tools / "age-keygen", "-o", path], stderr=subprocess.DEVNULL, check=True)
    recipient = subprocess.check_output([tools / "age-keygen", "-y", identity], text=True).strip()
    common = {"remote": "fixture:backups/collector", "rclone_config": "rclone.conf"}
    for name, options in {
        "upload": {**common, "recipient": recipient, "keep": 2},
        "drill": {**common, "identity": identity.name},
        "wrong": {**common, "identity": wrong_identity.name},
    }.items():
        (work / f"{name}.json").write_text(json.dumps(options))

    # A different backup family shares this fixture solely to check the retention boundary.
    monitor_archive = remote / f"watchdog-20260101T000000000000Z-{'a' * 16}-{'b' * 64}.age"
    monitor_archive.write_bytes(b"unrelated monitor archive")
    launcher = ("import runpy,sys; from watchdog import backup_crypto,backup_job; "
                "backup_crypto.AGE=sys.argv.pop(1); backup_job.RCLONE=sys.argv.pop(1); "
                "runpy.run_module('watchdog',run_name='__main__')")
    cli = [sys.executable, "-B", "-c", launcher, tools / "age", tools / "rclone"]

    def invoke(*args, error=None):
        result = subprocess.run([*cli, *args], cwd=REPO, capture_output=True, text=True, timeout=60)
        if error:
            assert result.returncode and error in result.stderr, result.stderr
        else:
            assert result.returncode == 0, result.stderr
        return result.stdout.strip()

    database = live / collector.STATE_NAME
    with (work / "collector.log").open("w+") as log:
        server = subprocess.Popen([*cli, "off-host", "serve", "--directory", live,
                                   "--settings", work / "collector.json"], cwd=REPO, stdout=log, stderr=log)
        try:
            deadline = time.monotonic() + 15
            boot = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
            packet = {"version": 1, "sent_at": time.time_ns(), "boot_id": boot, "events": [{
                "id": "b" * 32, "at": time.time(), "severity": "high", "kind": "integrity",
                "title": "Collector backup fixture", "detail": "", "subject": "",
            }]}
            while True:
                try:
                    offhost.transmit("127.0.0.1", port, "fixture", credential, work / "cert.pem", packet)
                    break
                except ConnectionRefusedError:
                    if server.poll() is not None or time.monotonic() >= deadline:
                        log.seek(0)
                        raise RuntimeError(log.read()) from None
                    time.sleep(0.1)
            collector.check_silence(database, time.time() + 185, 180)
            before = collector.status(database, 10)
            assert len(before["events"]) == len(before["alerts"]) == 1
            names = [invoke("backups", "publish", "--collector-directory", live, "--job",
                            work / "upload.json").split()[-1] for _ in range(3)]
            assert all(backup_job.COLLECTOR_OBJECT.fullmatch(name) for name in names)
            assert {path.name for path in remote.iterdir()} == {monitor_archive.name, *names[1:]}
            newest = remote / names[-1]
            assert newest.read_bytes().startswith(b"age-encryption.org/v1\n")
            invoke("backups", "drill", "--collector", "--job", work / "wrong.json", error="Could not decrypt")
            invoke("backups", "drill", "--collector", "--archive", monitor_archive.name,
                   "--job", work / "drill.json", error="not in the managed off-host inventory")
            encrypted = newest.read_bytes()
            newest.write_bytes(encrypted[:-1] + bytes([encrypted[-1] ^ 1]))
            invoke("backups", "drill", "--collector", "--job", work / "drill.json", error="SHA-256 digest")
            newest.write_bytes(encrypted)
            assert names[-1] in invoke("backups", "drill", "--collector", "--job", work / "drill.json")
            invoke("off-host", "restore-collector", "--archive", newest, "--identity", identity,
                   "--directory", restored)
            restored_db = restored / collector.STATE_NAME
            assert collector.status(restored_db, 10) == before
            assert not collector.receive(restored_db, "fixture", packet, time.time())
            assert server.poll() is None
            with store.connect(database, read_only=True) as db:
                assert db.execute("SELECT count(*) FROM received_events").fetchone()[0] == 1
        finally:
            server.terminate()
            server.wait(timeout=10)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tools-directory", type=Path, default=Path("/usr/bin"),
                        help="Directory containing age, age-keygen, and rclone")
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="watchdog-encrypted-collector-") as directory:
        smoke(Path(directory), args.tools_directory.resolve())
    print("WATCHDOG_ENCRYPTED_COLLECTOR_BACKUP_PASS")


if __name__ == "__main__":
    main()
