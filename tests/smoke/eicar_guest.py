#!/usr/bin/python3
"""Install and exercise real Watchdog services inside a disposable Ubuntu VM."""

import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import time
import traceback
from urllib.error import URLError
from urllib.request import Request, urlopen

CURRENT = "/var/tmp/watchdog-source.tgz"
LEGACY = "/var/tmp/watchdog-legacy.tgz"
REPO = Path("/home/ubuntu/watchdog-smoke")
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
OFFSITE = "offsite:backups/system"
IMMUTABLE = "offsite:backups/immutable"
VERIFIER_STATUS = "offsite:backups/status"
RCLONE_CONFIG = "/var/tmp/watchdog-test-rclone.conf"


def run(*args):
    subprocess.run(args, check=True)


def run_backup_job(name):
    service = f"ai-watchdog-backup-{name}.service"
    try:
        run("systemctl", "start", service)
    except subprocess.CalledProcessError:
        journal = subprocess.check_output(["journalctl", "-u", service, "-n", "15", "--no-pager"], text=True)
        for line in journal.splitlines():
            print(f"WATCHDOG_BACKUP_JOB_ERROR {line}", flush=True)
        raise


class Guest:
    def __init__(self, port, mode):
        self.mode = mode
        self.desktop = not mode.startswith("system-")
        self.origin = f"http://127.0.0.1:{port}"
        self.port = port
        if self.desktop:
            uid = int(subprocess.check_output(["id", "-u", "ubuntu"]))
            run("loginctl", "enable-linger", "ubuntu")
            run("systemctl", "start", f"user@{uid}.service")
            self.user = ("runuser", "-u", "ubuntu", "--", "env", f"XDG_RUNTIME_DIR=/run/user/{uid}",
                         f"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus")
            self.control = (*self.user, "systemctl", "--user")
            self.service = "ai-watchdog-observe.service"
            self.state = REPO / ".watchdog"
            self.config = self.state / "config.json"
            self.scope = Path("/home/ubuntu/Downloads/Watchdog Scan")
        else:
            self.user = ()
            self.control = ("systemctl",)
            self.service = "ai-watchdog.service"
            self.state = Path("/var/lib/ai-watchdog")
            self.config = Path("/etc/ai-watchdog/config.json")
            self.scope = Path("/srv/watchdog-smoke/files")

    def install(self, archive):
        REPO.mkdir(exist_ok=True)
        run("tar", "-xzf", archive, "-C", str(REPO))
        if self.desktop:
            run("chown", "-R", "ubuntu:ubuntu", str(REPO))
        installer = "install-user.sh" if self.desktop else "install.sh"
        run(*self.user, str(REPO / "deploy" / installer))

    def configure(self, paths, **options):
        config = json.loads(self.config.read_text())
        config.update(port=self.port, antivirus_paths=[str(path) for path in paths])
        config.update(options)
        self.config.write_text(json.dumps(config))
        self.restart()

    def restart(self):
        run(*self.control, "restart", self.service)

    def request(self, path="/api/status", method="GET"):
        token = (self.state / "token").read_text().strip()
        request = Request(self.origin + path, method=method, headers={
            "Authorization": "Bearer " + token, "Origin": self.origin,
        })
        with urlopen(request, timeout=5) as response:
            return json.load(response)

    def wait(self, predicate, description):
        deadline = time.monotonic() + 150
        latest = None
        while time.monotonic() < deadline:
            try:
                latest = self.request()
            except (FileNotFoundError, URLError):
                pass
            else:
                if predicate(latest):
                    return latest
            time.sleep(1)
        report = latest and latest["system_checks"].get("antivirus")
        raise AssertionError(f"Timed out waiting for {description}: {report}")

    def wait_scan(self, after, status, *, readiness=None):
        def completed(snapshot):
            report = snapshot["system_checks"].get("antivirus", {})
            return (report.get("at", 0) > after and not report.get("running")
                    and report["checks"][0]["status"] == status
                    and (readiness is None or report["readiness"]["state"] == readiness))
        return self.wait(completed, f"a {status} scan with readiness {readiness}")

    def scan(self, status, *, readiness=None):
        self.wait(lambda snapshot: snapshot["ready"] and not snapshot["system_checks"]["antivirus"]["running"],
                  "a ready monitor and idle scanner")
        started = time.time()
        self.request("/api/antivirus/scan", "POST")
        return self.wait_scan(started, status, readiness=readiness)

    def detection(self, snapshot, sample):
        report = snapshot["system_checks"]["antivirus"]
        detail = report["checks"][0]["detail"]
        if not re.search(re.escape(str(sample)) + r": [^\n]*eicar[^\n]* FOUND", detail, re.IGNORECASE):
            raise AssertionError(f"Unexpected antivirus report: {report}")
        event, = [item for item in snapshot["events"] if item["subject"] == "antivirus/clamav"
                  and item["severity"] == "high" and item["detail"] == detail and item["at"] == report["at"]]
        return report, event

    def verify_upgrade(self, report, event):
        config_bytes = self.config.read_bytes()
        self.install(CURRENT)
        assert self.config.read_bytes() == config_bytes, "Installer replaced the existing configuration"
        self.restart()
        upgraded = self.wait(lambda status: status["ready"], "the upgraded service")
        current = upgraded["system_checks"]["antivirus"]
        assert all(current[key] == report[key] for key in ("at", "checks", "paths", "interval_minutes")), current
        retained, = [item for item in upgraded["events"] if item["id"] == event["id"]]
        assert {key: retained[key] for key in event} == event, retained
        assert retained["review"]["acknowledged_at"] is None, retained
        print(f"WATCHDOG_EICAR_UPGRADE mode={self.mode} preserved configuration, scan history and event {event['id']}")

    def verify_rollback(self, report, event, older_event):
        ack = self.request(f"/api/alerts/{older_event['id']}/acknowledge", "POST")
        config = self.config.read_bytes()
        token = (self.state / "token").read_bytes()

        def replace(archive):
            run(*self.control, "stop", self.service)
            # Replace application files while retaining the live configuration and database.
            shutil.rmtree(REPO / "watchdog")
            if not self.desktop:
                shutil.rmtree("/opt/ai-watchdog/watchdog")
            self.install(archive)
            self.restart()
            assert self.config.read_bytes() == config, "Rollback or reinstall replaced the configuration"
            assert (self.state / "token").read_bytes() == token, "Rollback or reinstall replaced the token"
            state = self.wait(lambda status: status["ready"], "the restarted service")
            latest = state["system_checks"]["antivirus"]
            assert all(latest[key] == report[key] for key in ("at", "checks", "paths", "interval_minutes")), latest
            retained, = [item for item in state["events"] if item["id"] == event["id"]]
            assert all(retained[key] == value for key, value in event.items() if key != "review"), retained
            return state

        legacy_source = Path("/opt/watchdog-smoke-legacy")
        legacy_source.mkdir(mode=0o755)
        run("tar", "-xzf", LEGACY, "-C", str(legacy_source))
        command = (*self.user, "/usr/bin/python3", "-B", "-m", "watchdog", "rollback", str(legacy_source))
        if self.desktop:
            command += ("--desktop",)
        output = subprocess.check_output(command, cwd=REPO if self.desktop else "/opt/ai-watchdog", text=True)
        assert "dashboard health check passed" in output, output
        backup = Path(next(line.removeprefix("Rollback backup: ") for line in output.splitlines()
                           if line.startswith("Rollback backup: ")))
        assert stat.S_IMODE(backup.stat().st_mode) == 0o700, backup
        assert (backup / "state/config.json").read_bytes() == config
        assert (backup / "state/token").read_bytes() == token
        with sqlite3.connect(backup / "state/monitor.sqlite3") as database:
            assert database.execute("SELECT detail FROM events WHERE id=?", (event["id"],)).fetchone() == (event["detail"],)
            assert database.execute("SELECT count(*) FROM antivirus_path_history").fetchone()[0] > 0
        legacy = self.wait(lambda status: status["ready"], "the rolled-back service")
        assert self.config.read_bytes() == config and (self.state / "token").read_bytes() == token
        latest = legacy["system_checks"]["antivirus"]
        assert all(latest[key] == report[key] for key in ("at", "checks", "paths", "interval_minutes")), latest
        retained, = [item for item in legacy["events"] if item["id"] == event["id"]]
        assert all(retained[key] == value for key, value in event.items() if key != "review"), retained
        assert all("review" not in item for item in legacy["events"]), "The previous server was not running"
        with urlopen(self.origin, timeout=5) as response:
            assert b'id="findings"' not in response.read(), "The previous dashboard was not installed"
        current = replace(CURRENT)
        retained, = [item for item in current["events"] if item["id"] == older_event["id"]]
        assert retained["review"] == ack, retained
        assert self.request("/api/antivirus/history")["results"], "Coverage history was lost during rollback"
        print(f"WATCHDOG_EICAR_ROLLBACK mode={self.mode} backed up state, passed health checks and retained review history")

    def verify_coverage_recovery(self):
        hidden = Path("/home/ubuntu/watchdog-hidden")
        hidden.mkdir()
        (hidden / "hidden.txt").write_text("Hidden by the system service's ProtectHome setting.\n")
        started = time.time()
        self.configure([self.scope, hidden])
        blocked = self.wait_scan(started, "warn", readiness="ready")["system_checks"]["antivirus"]
        assert blocked["checks"][0]["files_scanned"] == 1, blocked
        assert blocked["next_at"] - blocked["at"] == 300, blocked
        coverage = {row["path"]: row["status"] for row in blocked["checks"][0]["coverage"]}
        assert coverage == {str(self.scope): "pass", str(hidden): "warn"}, blocked
        started = time.time()
        self.configure([self.scope])
        self.wait_scan(started, "pass", readiness="ready")
        print("WATCHDOG_EICAR_RECOVERY system service reported incomplete coverage for a protected home path")

        restricted = self.scope / "restricted"
        restricted.mkdir()
        (restricted / "readable-after-repair.txt").write_text("Temporary permission recovery fixture.\n")
        restricted.chmod(0o700)
        oversized = self.scope / "oversized.bin"
        with oversized.open("wb") as output:
            output.truncate(128 * 1024 * 1024)
        try:
            for _ in range(3):
                snapshot = self.scan("warn", readiness="ready")
            incomplete = snapshot["system_checks"]["antivirus"]
            path, = incomplete["checks"][0]["coverage"]
            assert path["path"] == str(self.scope) and path["access_errors"] > 0 and path["limit_hits"] == 1, path
            assert incomplete["next_at"] - incomplete["at"] == 300, incomplete
            degraded, = [item for item in snapshot["events"] if item["kind"] == "antivirus-coverage"
                         and item["subject"] == str(self.scope) and item["severity"] == "medium"]
            assert degraded["title"] == "Antivirus path coverage degraded", degraded
        finally:
            restricted.chmod(0o755)
            oversized.unlink()
        snapshot = self.scan("pass", readiness="ready")
        clean = snapshot["system_checks"]["antivirus"]
        assert clean["checks"][0]["files_scanned"] == 2, clean
        recovered, = [item for item in snapshot["events"] if item["kind"] == "antivirus-coverage"
                      and item["subject"] == str(self.scope) and item["severity"] == "info"]
        assert recovered["title"] == "Antivirus path coverage recovered", recovered
        (restricted / "readable-after-repair.txt").unlink()
        restricted.rmdir()
        print("WATCHDOG_EICAR_RECOVERY reported sustained coverage degradation and recovery in Activity")

    def verify_stale_recovery(self):
        # Advance only the disposable guest clock so ClamAV sees its real signed database as stale.
        run("timedatectl", "set-ntp", "false")
        run("systemctl", "stop", "clamav-freshclam.service")
        wall, elapsed = time.time(), time.monotonic()
        try:
            future = int(wall) + 8 * 86400
            run("date", "--set", f"@{future}")
            self.restart()
            stale = self.wait_scan(future - 1, "warn", readiness="stale-signatures")["system_checks"]["antivirus"]
            assert stale["next_at"] - stale["at"] == 300, stale
        finally:
            run("date", "--set", f"@{int(wall + time.monotonic() - elapsed)}")
            run("systemctl", "start", "clamav-freshclam.service")
        started = time.time()
        self.restart()
        self.wait_scan(started, "pass", readiness="ready")
        print("WATCHDOG_EICAR_RECOVERY stale signatures blocked a scan and recovered with a current signature age")

    def backups(self, *arguments):
        command = (*self.user, "/usr/bin/python3", "-B", "-m", "watchdog", "backups")
        if self.desktop:
            command += ("--desktop",)
        return subprocess.check_output((*command, *arguments), cwd=REPO if self.desktop else "/opt/ai-watchdog", text=True)

    def install_stock_clamd(self):
        run("apt-get", "install", "-y", "clamav-daemon")
        run("systemctl", "stop", "clamav-daemon.socket", "clamav-daemon.service")
        profile = "/etc/apparmor.d/usr.sbin.clamd"
        assert not any(profile in line for line in subprocess.run(
            ["dpkg", "--verify", "clamav-daemon"], stdout=subprocess.PIPE, text=True).stdout.splitlines())
        assert "/usr/sbin/clamd (enforce)" in Path("/sys/kernel/security/apparmor/profiles").read_text()

    def check_stock_clamd(self):
        pid = subprocess.check_output(["pgrep", "-u", "ai-watchdog", "-x", "clamd"], text=True).strip()
        assert Path(f"/proc/{pid}/attr/current").read_text().strip() == "/usr/sbin/clamd (enforce)"
        print("WATCHDOG_EICAR_APPARMOR EICAR detected in /srv under the enforced stock Ubuntu ClamD profile", flush=True)

    def check_backup_health(self, job, status, title):
        report = self.wait(lambda snapshot: snapshot.get("backup_health", {}).get(job, {}).get("status") == status
                           and any(event["title"] == title for event in snapshot["events"]), title)
        matching = [event for event in report["events"] if event["title"] == title and event["kind"] == "backup"]
        assert len(matching) == 1, matching
        return report["backup_health"][job]

    def configure_verifier_reports(self, operation):
        directory = Path("/etc/ai-watchdog")
        job = directory / f"backup-verifier-{operation}.json"
        run("install", "-m", "0600", RCLONE_CONFIG, str(directory / "backup-verifier-rclone.conf"))
        run("install", "-m", "0600", "/var/tmp/watchdog-report-key", str(directory / "backup-verifier.key"))
        job.touch(mode=0o600)
        job.write_text(json.dumps({"verifier": "verifier-smoke", "remote": VERIFIER_STATUS,
                                   "rclone_config": "backup-verifier-rclone.conf", "key_file": "backup-verifier.key"}))
        run("systemctl", "enable", f"ai-watchdog-backup-verifier@{operation}.timer")
        return job

    def verify_primary_dashboard(self):
        self.configure([])
        job = self.configure_verifier_reports("import")
        overdue = time.time() - 171 * 3600
        os.utime(job, (overdue, overdue))
        waiting = self.check_backup_health("verifier", "overdue", "Verifier restore drill overdue")
        assert waiting["report_status"] == "overdue" and "reported_at" not in waiting, waiting
        self.check_backup_health("verifier", "overdue", "Verifier reports overdue")
        run_backup_job("verifier@import")
        self.check_backup_health("verifier", "healthy", "Verifier restore drill failed")
        self.check_backup_health("verifier", "healthy", "Verifier restore drill recovered")
        result = self.check_backup_health("verifier", "healthy", "Verifier restore drill is current again")
        assert result["verifier"] == "verifier-smoke" and result["failure_at"] < result["success_at"] <= result["reported_at"]
        result = self.check_backup_health("verifier", "healthy", "Verifier reporting resumed")
        assert result["report_status"] == "current" and result["report_deadline"] == result["reported_at"] + 20 * 60
        print("WATCHDOG_EICAR_VERIFIER separate primary dashboard recorded overdue, failed and recovered verifier drills", flush=True)

    def scheduled_uploads(self):
        conf = Path("/etc/ai-watchdog")
        job = conf / "backup-upload.json"
        run("install", "-m", "0600", RCLONE_CONFIG, str(conf / "backup-upload-rclone.conf"))
        job.touch(mode=0o600)
        retired = Path("/var/tmp/watchdog-age-retired.recipient").read_text().strip()
        current = Path("/var/tmp/watchdog-age-current.recipient").read_text().strip()
        options = {"remote": OFFSITE, "rclone_config": "backup-upload-rclone.conf", "keep": 2, "recipient": retired}
        job.write_text(json.dumps(options))
        # Model a configured job that has had no successful uploads for longer than its deadline.
        overdue = time.time() - 27 * 3600
        os.utime(job, (overdue, overdue))
        self.check_backup_health("upload", "overdue", "Scheduled backup upload missed")
        rclone = ("rclone", "--config", RCLONE_CONFIG)
        unrelated = Path("/var/tmp/watchdog-retention-fixture")
        unrelated.write_text("This unrelated object must survive retention.\n")
        run(*rclone, "copyto", str(unrelated), OFFSITE + "/keep.txt")
        run("systemctl", "enable", "ai-watchdog-backup-upload.timer")
        for expected in (1, 2, 2):
            run_backup_job("upload")
            names = subprocess.check_output((*rclone, "lsf", "--files-only", OFFSITE), text=True).splitlines()
            archives = sorted(name for name in names if name.endswith(".age"))
            assert len(archives) == expected and "keep.txt" in names, names
        assert "enabled" == subprocess.check_output(
            ["systemctl", "is-enabled", "ai-watchdog-backup-upload.timer"], text=True).strip()
        self.check_backup_health("upload", "healthy", "Scheduled backup uploads recovered")
        proof = {
            "machine_id": Path("/etc/machine-id").read_text().strip(),
            "token": hashlib.sha256((self.state / "token").read_bytes()).hexdigest(),
            "retired_config": hashlib.sha256(self.config.read_bytes()).hexdigest(),
        }
        options.update(remote=IMMUTABLE, keep=0)
        job.write_text(json.dumps(options))
        run_backup_job("upload")
        names = subprocess.check_output((*rclone, "lsf", "--files-only", IMMUTABLE), text=True).splitlines()
        proof["retired_archive"], = names
        options["recipient"] = current
        job.write_text(json.dumps(options))
        config = json.loads(self.config.read_text())
        self.config.write_text(json.dumps({**config, "interval": 11}))
        for _ in range(2):
            run_backup_job("upload")
        archives = sorted(subprocess.check_output((*rclone, "lsf", "--files-only", IMMUTABLE), text=True).splitlines())
        assert len(archives) == 3 and archives[0] == proof["retired_archive"], archives
        immutable_object = f"{IMMUTABLE}/{proof['retired_archive']}"
        for command in (("deletefile", immutable_object), ("copyto", str(unrelated), immutable_object, "--ignore-times")):
            attempt = subprocess.run((*rclone, "--retries", "1", *command), capture_output=True, text=True)
            assert attempt.returncode and "403" in attempt.stderr, attempt.stderr
        proof.update(archive=archives[-1], config=hashlib.sha256(self.config.read_bytes()).hexdigest())
        Path("/var/tmp/watchdog-donor-proof").write_text(json.dumps(proof))
        print("WATCHDOG_EICAR_BACKUP verified missed upload and recovery, key rotation and server-side immutability", flush=True)

    def export_backup(self, event):
        self.request(f"/api/alerts/{event['id']}/acknowledge", "POST")
        clean = self.scan("pass", readiness="ready")
        if not self.desktop:
            coverage, = clean["system_checks"]["antivirus"]["checks"][0]["coverage"]
            assert coverage["backend"] == "clamscan" and coverage["fallback"], coverage
            self.scheduled_uploads()
            return
        output = self.backups("create")
        backup = Path(output.strip().removeprefix("Backup created: "))
        assert backup.is_dir(), output
        assert json.loads(self.backups("list"))[0]["path"] == str(backup)
        assert "verification passed" in self.backups("verify", str(backup))
        (backup / "donor-machine-id").write_bytes(Path("/etc/machine-id").read_bytes())
        archive = Path("/var/tmp/watchdog-backup-export.tgz")
        archive.touch(mode=0o600, exist_ok=False)
        run("chown", "ubuntu:ubuntu", str(archive))
        run(*self.user, "tar", "-czf", str(archive), "-C", str(backup), ".")
        print("WATCHDOG_EICAR_BACKUP created, inventoried and verified donor backup")

    def restore_backup(self):
        self.scope.mkdir(mode=0o755, parents=True)
        (self.scope / "benign.txt").write_text("Benign file on the restored host.\n")
        self.configure([])
        self.wait(lambda status: status["ready"], "a newly installed destination")
        original_token = (self.state / "token").read_bytes()
        if not self.desktop:
            proof = json.loads(Path("/var/tmp/watchdog-donor-proof").read_text())
            assert proof["machine_id"] != Path("/etc/machine-id").read_text().strip()
            original_config = self.config.read_bytes()
            conf = Path("/etc/ai-watchdog")
            job = conf / "backup-drill.json"
            job.touch(mode=0o600)
            job.write_text(json.dumps({"remote": IMMUTABLE, "rclone_config": "rclone.conf", "identity": "identity"}))
            overdue = time.time() - 171 * 3600
            os.utime(job, (overdue, overdue))
            run("install", "-m", "0600", RCLONE_CONFIG, str(conf / "backup-drill-rclone.conf"))
            retired = "/var/tmp/watchdog-age-retired.identity"
            current = "/var/tmp/watchdog-age-current.identity"
            run("install", "-m", "0600", retired, str(conf / "backup-drill-identity"))
            self.configure_verifier_reports("report")
            run("systemctl", "enable", "ai-watchdog-backup-drill.timer")
            self.check_backup_health("drill", "overdue", "Scheduled restore drill overdue")
            failed = subprocess.run(["systemctl", "start", "ai-watchdog-backup-drill.service"], capture_output=True)
            assert failed.returncode, "The retired key unexpectedly opened the new archive"
            self.check_backup_health("drill", "overdue", "Scheduled restore drill failed")
            run_backup_job("verifier@report")
            run("install", "-m", "0600", current, str(conf / "backup-drill-identity"))
            run_backup_job("drill")
            journal = subprocess.check_output(
                ["journalctl", "-u", "ai-watchdog-backup-drill.service", "--no-pager"], text=True)
            assert "Could not decrypt the backup with this age identity" in journal, journal
            assert f"authenticated dashboard health check: {proof['archive']}" in journal, journal
            self.check_backup_health("drill", "healthy", "Scheduled restore drill recovered")
            self.check_backup_health("drill", "healthy", "Scheduled restore drill is current again")
            run_backup_job("verifier@report")
            assert self.config.read_bytes() == original_config and (self.state / "token").read_bytes() == original_token
            print("WATCHDOG_EICAR_DRILL wrong key raised a dashboard alert, rotated key recovered the isolated drill", flush=True)
            pinned = Path("/var/tmp/watchdog-pinned-drill.json")
            pinned.touch(mode=0o600)
            pinned.write_text(json.dumps({"remote": IMMUTABLE, "rclone_config": RCLONE_CONFIG, "identity": retired}))
            assert proof["retired_archive"] in self.backups("drill", "--job", str(pinned), "--archive", proof["retired_archive"])
            encrypted = "/var/tmp/watchdog-imported.age"
            run("rclone", "--config", RCLONE_CONFIG, "copyto", f"{IMMUTABLE}/{proof['archive']}", encrypted)
            identity = ("--identity", current)
            assert "verification passed" in self.backups("verify", encrypted, *identity)
            output = self.backups("restore", encrypted, *identity)
            assert "dashboard health check passed" in output, output
            token = (self.state / "token").read_bytes()
            assert token != original_token and hashlib.sha256(token).hexdigest() == proof["token"]
            assert hashlib.sha256(self.config.read_bytes()).hexdigest() == proof["config"]
            self.check_restored_dashboard()
            history = self.request("/api/antivirus/history")["results"]
            assert {"clamd", "clamscan"} <= {row["backend"] for row in history}, history
            previous_archive = "/var/tmp/watchdog-retired.age"
            run("rclone", "--config", RCLONE_CONFIG, "copyto", f"{IMMUTABLE}/{proof['retired_archive']}", previous_archive)
            assert "verification passed" in self.backups("verify", previous_archive, "--identity", retired)
            assert "dashboard health check passed" in self.backups("restore", previous_archive, "--identity", retired)
            assert hashlib.sha256(self.config.read_bytes()).hexdigest() == proof["retired_config"] != proof["config"]
            self.check_restored_dashboard()
            print("WATCHDOG_EICAR_RESTORE both key generations recovered from immutable storage on a fresh VM", flush=True)
            return
        backup = self.state / "rollbacks/backup-import"
        backup.parent.mkdir(mode=0o700, exist_ok=True)
        backup.mkdir(mode=0o700)
        run("tar", "-xzf", "/var/tmp/watchdog-imported.tgz", "-C", str(backup))
        run("chown", "-R", "ubuntu:ubuntu", str(backup.parent))
        assert (backup / "donor-machine-id").read_bytes() != Path("/etc/machine-id").read_bytes()
        assert "verification passed" in self.backups("verify", str(backup))
        output = self.backups("restore", str(backup))
        assert "dashboard health check passed" in output, output
        assert self.config.read_bytes() == (backup / "state/config.json").read_bytes()
        token = (self.state / "token").read_bytes()
        assert token != original_token and token == (backup / "state/token").read_bytes()
        self.check_restored_dashboard()
        print("WATCHDOG_EICAR_RESTORE distinct fresh VM restored configuration, token, alert review and coverage history")

    def check_restored_dashboard(self):
        self.port = json.loads(self.config.read_text())["port"]
        self.origin = f"http://127.0.0.1:{self.port}"
        status = self.wait(lambda report: report["ready"], "the restored dashboard")
        event, = [item for item in status["events"] if item["title"] == "ClamAV detected malware"]
        assert event["review"]["acknowledged_at"] and "Eicar-Test-Signature FOUND" in event["detail"], event
        history = self.request("/api/antivirus/history")["results"]
        assert {item["status"] for item in history} >= {"pass", "fail"}, history
        assert all(item["duration_seconds"] is not None for item in history), history
        assert "manifest-present" in self.backups("list")

    def exercise(self):
        upgrading = self.mode.endswith("-upgrade")
        if self.mode == "system-upgrade":
            # The stale-signature check advances the guest clock. Keep apt's real-time timers idle.
            run("systemctl", "mask", "--now", "apt-daily.timer", "apt-daily-upgrade.timer")
        self.install(LEGACY if upgrading else CURRENT)
        encrypted = self.mode.startswith("system-backup-")
        if self.mode == "system-backup-primary":
            run("apt-get", "install", "-y", "rclone")
            self.verify_primary_dashboard()
            return
        if encrypted:
            run("apt-get", "install", "-y", "age", "rclone")
        assert subprocess.check_output(["systemctl", "is-enabled", "clamav-freshclam.service"], text=True).strip() == "enabled"
        run("systemctl", "is-active", "--quiet", "clamav-freshclam.service")
        print(f"WATCHDOG_EICAR_INSTALL mode={self.mode} FreshClam is enabled and active")
        if self.mode.endswith("backup-destination"):
            self.restore_backup()
            return
        wait_for_signatures()
        if self.mode == "system-backup-source":
            self.install_stock_clamd()
        self.scope.mkdir(mode=0o755, parents=True)
        (self.scope / "benign.txt").write_text("Benign file for the clean antivirus rescan.\n")
        sample = self.scope / ("legacy-eicar.com.txt" if upgrading else "eicar.com.txt")
        sample.write_bytes(EICAR)
        try:
            started = time.time()
            self.configure([self.scope], **({"antivirus_clamd": True} if self.mode == "system-backup-source" else {}))
            report, event = self.detection(self.wait_scan(started, "fail"), sample)
            if self.mode == "system-backup-source":
                coverage, = report["checks"][0]["coverage"]
                assert coverage["backend"] == "clamd", coverage
                self.check_stock_clamd()
            if upgrading:
                older_event = event
                self.verify_upgrade(report, event)
        finally:
            sample.unlink()

        if self.mode == "system-upgrade":
            self.verify_coverage_recovery()
            self.verify_stale_recovery()

        if upgrading:
            sample = self.scope / "eicar.com.txt"
            sample.write_bytes(EICAR)
            try:
                report, event = self.detection(self.scan("fail", readiness="ready"), sample)
                assert event["review"]["scope_recorded"], event
                self.verify_rollback(report, event, older_event)
            finally:
                sample.unlink()
        if self.mode == "system-backup-source":
            # A restart removes the running private instance. The next scan must fall back.
            Path("/usr/sbin/clamd").rename("/usr/sbin/clamd.smoke-disabled")
            self.restart()
            self.wait(lambda state: state["ready"], "the reloaded service before fallback")
        if self.mode.endswith("backup-source"):
            self.export_backup(event)
        print(f"WATCHDOG_EICAR_ACTIVITY event={event['id']} severity={event['severity']} detail={event['detail']}")


def wait_for_signatures():
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        if all(any(path.stat().st_size for path in Path("/var/lib/clamav").glob(name + ".c[vl]d"))
               for name in ("daily", "main", "bytecode")):
            print("WATCHDOG_EICAR_ENGINE", subprocess.check_output(["clamscan", "--version"], text=True).strip())
            return
        time.sleep(2)
    run("journalctl", "-u", "clamav-freshclam.service", "-n", "25", "--no-pager")
    raise AssertionError("FreshClam did not download the signature databases")


if __name__ == "__main__":
    try:
        release = platform.freedesktop_os_release()
        assert (release["ID"], release["VERSION_ID"]) == ("ubuntu", "24.04"), release
        assert not any(Path(path).exists() for path in ("/usr/bin/clamscan", "/usr/bin/freshclam", "/var/lib/clamav"))
        print(f"WATCHDOG_EICAR_PRECHECK {release['PRETTY_NAME']} has no ClamAV")
        Guest(int(sys.argv[1]), sys.argv[2]).exercise()
    except Exception:
        traceback.print_exc(file=sys.stdout)
        print("WATCHDOG_EICAR_GUEST_FAIL", flush=True)
        sys.exit(1)
    print("WATCHDOG_EICAR_GUEST_PASS", flush=True)
