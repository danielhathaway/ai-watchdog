"""Exercise the shipped user units across Ethernet with synthetic collector state."""

import argparse
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
from unittest.mock import patch

from offhost_pi import FIXTURE, REPO, TOOL_LAUNCHER, ssh, start_webdav_storage
from offhost_vms import wait_for

sys.path.insert(0, str(REPO))
from watchdog import store, system_checks
from watchdog.common import configuration

DEPLOY = REPO / "deploy"
UNIT_PREFIX = "ai-watchdog-observe-"
ARCHIVE_DIR = "backups/collector"
EVENT = "Synthetic systemd release check event"


class Host:
    def __init__(self, ssh_alias=None):
        self.ssh_alias = ssh_alias
        self.runtime_dir = Path(self.run("printenv", "XDG_RUNTIME_DIR")) / "systemd/user"
        environment = self.systemctl("show-environment").splitlines()
        state_home = next((line.partition("=")[2] for line in environment
                           if line.startswith("XDG_STATE_HOME=")), None)
        self.state_home = Path(state_home or (Path(self.run("printenv", "HOME")) / ".local/state"))

    def run(self, *args, data=None):
        args = [str(value) for value in args]
        if self.ssh_alias:
            return ssh(self.ssh_alias, shlex.join(args), data)
        result = subprocess.run(args, input=data, capture_output=True, timeout=25)
        if result.returncode:
            raise RuntimeError(f"{args[0]} exited {result.returncode}: {result.stderr.decode(errors='replace').strip()}")
        return result.stdout.decode().strip()

    def systemctl(self, *args):
        return self.run("systemctl", "--user", *args)

    def write(self, path, content):
        self.run("sh", "-c", 'umask 077; set -C; cat > "$1"', "write", path, data=content.encode())

    def live_state(self, *units, system=False):
        args = () if system else ("--user",)
        return self.run("systemctl", *args, "show", "-p",
                        "Id,LoadState,ActiveState,MainPID,NRestarts,ActiveEnterTimestampMonotonic", *units)


@contextmanager
def installed_units(host, units, work):
    host.run("mkdir", "-p", host.runtime_dir)
    paths = []
    try:
        for name, content in units.items():
            path = host.runtime_dir / name
            host.write(path, content)
            paths.append(path)
        host.systemctl("daemon-reload")
        yield
    except Exception:
        for path in paths:
            if path.suffix == ".service":
                log = host.run("sh", "-c", 'if test -f "$1"; then tail -30 "$1"; fi',
                               "log", work / f"{path.name}.log")
                if log:
                    print(f"{path.name}:\n{log}", flush=True)
        raise
    finally:
        if paths:
            try:
                for suffix in (".timer", ".service"):
                    names = [path.name for path in paths if path.suffix == suffix]
                    if names:
                        host.systemctl("stop", *names)
                stateful = [path.name for path in paths
                            if "StateDirectory=" in units[path.name] or "Persistent=yes" in units[path.name]]
                if stateful:
                    host.systemctl("clean", "--what=state", *stateful)
            finally:
                host.run("rm", "-f", *(str(path) for path in paths))
                host.systemctl("daemon-reload")


def render_service(role, work, tag, tools=None, *, ca=None):
    name = f"{tag}-{role}.service"
    text = (DEPLOY / f"{UNIT_PREFIX}{role}.service.in").read_text()
    text = text.replace("@SOURCE_DIR@", str(work)).replace("@STATE_DIR@", str(work))
    text = text.replace(f"After={UNIT_PREFIX}collector.service", f"After={tag}-collector.service")
    text = text.replace(f"After={UNIT_PREFIX.removesuffix('-')}.service\n", "")
    text = text.replace("%E/ai-watchdog/", f"{work}/")
    text = text.replace("%S/ai-watchdog-collector", f"%S/{tag}-collector")
    text = text.replace("StateDirectory=ai-watchdog-collector", f"StateDirectory={tag}-collector")
    if tools is not None and tools != Path("/usr/bin"):
        # Keep the production CLI and result hook. Only redirect tools from /usr/bin.
        quoted_launcher = json.dumps(TOOL_LAUNCHER)
        launcher = " ".join((f"/usr/bin/python3 -B -c {quoted_launcher}",
                             json.dumps(str(tools / "age")), json.dumps(str(tools / "rclone"))))
        text = text.replace("ExecStart=/usr/bin/python3 -B -m watchdog", f"ExecStart={launcher}")
    output = f"StandardOutput=append:{work}/{name}.log\nStandardError=inherit\n"
    if ca is not None:
        output += f"Environment=RCLONE_CA_CERT={ca}\n"
    return text.replace("[Service]\n", "[Service]\n" + output)


def calendar_timer(role, *slots):
    text = (DEPLOY / f"ai-watchdog-backup-{role}.timer").read_text()
    schedule = "\n".join(f'OnCalendar={datetime.fromtimestamp(slot, timezone.utc):%Y-%m-%d %H:%M:%S} UTC'
                         for slot in slots)
    lines = [schedule if line.startswith("OnCalendar=") else line
             for line in text.splitlines() if not line.startswith("RandomizedDelaySec=")]
    return "\n".join(lines).replace("[Timer]\n", "[Timer]\nAccuracySec=1s\n") + "\n"


def archive_names(storage):
    names = sorted((storage / ARCHIVE_DIR).glob("watchdog-collector-*.age"))
    for path in names:
        with path.open("rb") as archive:
            assert archive.readline() == b"age-encryption.org/v1\n", path.name
    return [path.name for path in names]


def receipt(host, directory, role):
    output = host.run("sh", "-c", 'if test -f "$1"; then cat "$1"; fi', "receipt", directory / f"{role}.json")
    return json.loads(output) if output else {}


def successful_receipt(host, directory, role, earliest):
    result = receipt(host, directory, role)
    if result.get("failure_at", 0) >= earliest:
        raise RuntimeError(f"Scheduled {role} failed: {result}")
    return result if result.get("success_at", 0) >= earliest else None


def timer_triggered(host, timer):
    return bool(host.systemctl("show", "--value", "-p", "LastTriggerUSec", timer))


def smoke(hostname, address, work, local_tools, pi_tools):
    desktop, pi = Host(), Host(hostname)
    connection = pi.run("printenv", "SSH_CONNECTION").split()
    if len(connection) != 4 or connection[0] != address:
        raise ValueError("The collector IP must match the desktop address on the SSH link to the Pi")
    if pi.run("uname", "-m") not in {"aarch64", "arm64"}:
        raise ValueError("The collector systemd release check requires an ARM64 Pi")
    for host, directory in ((desktop, local_tools), (pi, pi_tools)):
        for tool in ("age", "age-keygen", "rclone"):
            host.run("test", "-x", directory / tool)

    desktop_live = (f"{UNIT_PREFIX.removesuffix('-')}.service", f"{UNIT_PREFIX}collector.service",
                    f"{UNIT_PREFIX}collector-backup.timer",
                    f"{UNIT_PREFIX}collector-upload.timer")
    pi_live = ("ai-watchdog.service", "ai-watchdog-response.service", "ai-watchdog-offhost-sender.timer")
    desktop_before = desktop.live_state(*desktop_live)
    pi_before = pi.live_state(*pi_live, system=True)
    pi_drill_before = pi.live_state(f"{UNIT_PREFIX}collector-drill.timer")
    try:
        exercise(desktop, pi, address, work, local_tools, pi_tools)
    finally:
        assert desktop.live_state(*desktop_live) == desktop_before, "Live desktop unit state changed during the check"
        assert pi.live_state(*pi_live, system=True) == pi_before, "Live Pi system unit state changed during the check"
        assert pi.live_state(f"{UNIT_PREFIX}collector-drill.timer") == pi_drill_before, "Live Pi verifier timer state changed"
    print("Live desktop and Pi unit state and service process IDs are unchanged.", flush=True)


def exercise(desktop, pi, address, work, local_tools, pi_tools):
    tag = f"watchdog-release-{secrets.token_hex(8)}"
    collector = f"{tag}-collector.service"
    sender = f"{tag}-offhost-sender.timer"
    upload = f"{tag}-collector-upload.timer"
    drill = f"{tag}-collector-drill.timer"
    collector_state = desktop.state_home / f"{tag}-collector"
    upload_state = desktop.state_home / f"{tag}-collector-upload"
    drill_state = pi.state_home / f"{tag}-collector-drill"

    with socket.socket() as listener:
        listener.bind((address, 0))
        port = listener.getsockname()[1]
    cert, key = work / "certificate.pem", work / "tls.key"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=Watchdog systemd release check", "-addext", f"subjectAltName=IP:{address}",
        "-keyout", key, "-out", cert,
    ], check=True, capture_output=True)
    credential = secrets.token_hex(32)
    (work / "peer.key").write_text(credential)
    (work / "off-host-collector.json").write_text(json.dumps({
        "listen": address, "port": port, "certificate": cert.name, "private_key": key.name,
        "endpoints": {tag: "peer.key"},
    }))
    storage = work / "storage"
    (storage / ARCHIVE_DIR).mkdir(parents=True)
    shutil.copytree(REPO / "watchdog", work / "watchdog", ignore=shutil.ignore_patterns("__pycache__"))
    sources = sorted(path.relative_to(work) for path in (work / "watchdog").glob("*.py"))
    package = subprocess.check_output(["tar", "-czf", "-", "-C", work, *sources, cert.name])

    with ExitStack() as stack:
        remote = Path(pi.run("mktemp", "-d", f"/tmp/{tag}.XXXXXXXX"))
        stack.callback(pi.run, "rm", "-rf", "--", remote)
        pi.run("tar", "-xzf", "-", "-C", remote, data=package)
        pi.run(pi_tools / "age-keygen", "-o", remote / "recovery.identity")
        recipient = pi.run(pi_tools / "age-keygen", "-y", remote / "recovery.identity")
        pi.write(remote / "peer.key", credential)
        pi.write(remote / "config.json", "{}")
        pi.write(remote / "off-host-sender.json", json.dumps({
            "endpoint": tag, "url": f"https://{address}:{port}", "key_file": "peer.key",
            "ca_file": cert.name, "history": "backfill",
        }))
        pi.run("sh", "-c", 'umask 077; cd "$1"; shift; exec python3 -B - "$@"',
               "fixture", remote, "event", "high", EVENT, data=FIXTURE.encode())

        (work / "upload.conf").write_text(f"[fixture]\ntype = alias\nremote = {storage}\n")
        (work / "collector-upload.json").write_text(json.dumps({
            "remote": f"fixture:{ARCHIVE_DIR}", "rclone_config": "upload.conf",
            "recipient": recipient, "keep": 0,
        }))
        storage_port = start_webdav_storage(work, address, storage, cert, key, local_tools, stack)
        pi.write(remote / "recovery.conf", f"[fixture]\ntype = webdav\nurl = https://{address}:{storage_port}/\n")
        pi.write(remote / "collector-drill.json", json.dumps({
            "remote": f"fixture:{ARCHIVE_DIR}", "rclone_config": "recovery.conf", "identity": "recovery.identity",
        }))

        desktop_units = {
            collector: render_service("collector", work, tag),
            upload.replace(".timer", ".service"): render_service("collector-upload", work, tag, local_tools),
        }
        pi_units = {
            sender.replace(".timer", ".service"): render_service("offhost-sender", remote, tag),
            sender: (DEPLOY / "ai-watchdog-offhost-sender.timer").read_text(),
            drill.replace(".timer", ".service"): render_service("collector-drill", remote, tag, pi_tools,
                                                                ca=remote / cert.name),
        }
        stack.enter_context(installed_units(desktop, desktop_units, work))
        stack.enter_context(installed_units(pi, pi_units, remote))
        desktop.systemctl("start", collector)

        def collector_ready():
            try:
                with socket.create_connection((address, port), timeout=1):
                    return True
            except ConnectionRefusedError:
                return False

        wait_for("test collector listener", collector_ready, 20)
        pi.run("sh", "-c", 'umask 077; cd "$1"; exec python3 -B - heartbeat',
               "fixture", remote, data=FIXTURE.encode())
        pi.systemctl("start", sender)

        def received():
            status = json.loads(desktop.run("python3", "-B", "-m", "watchdog", "off-host", "status",
                                            "--directory", collector_state))
            return (status["endpoints"][0]["status"] == "reporting"
                    and any(event["title"] == EVENT for event in status["events"]))

        wait_for("Pi sender timer to deliver the test heartbeat and event", received, 30)
        assert timer_triggered(pi, sender), "Pi sender timer did not fire"
        print("The Pi sender timer delivered a synthetic heartbeat and event to the desktop collector.", flush=True)

        initial = int(time.time()) + 4
        missed = initial + 16
        stack.enter_context(installed_units(desktop, {upload: calendar_timer("upload", initial, missed)}, work))
        desktop.systemctl("start", upload)
        wait_for("first timer-triggered upload", lambda: successful_receipt(desktop, upload_state, "upload", initial),
                 missed - time.time() - 1)
        assert timer_triggered(desktop, upload), "Desktop upload timer did not fire"
        desktop.systemctl("stop", upload)
        first, = archive_names(storage)
        print("The desktop upload timer published and verified an encrypted archive.", flush=True)
        assert time.time() < missed, "Upload timer was not stopped before the second scheduled run"
        time.sleep(max(0, missed + 2 - time.time()))
        assert desktop.systemctl("show", "--value", "-p", "ActiveState", upload) == "inactive"
        assert archive_names(storage) == [first], "An upload occurred while the timer was inactive"

        desktop.systemctl("start", upload)
        wait_for("persistent upload catch-up",
                 lambda: successful_receipt(desktop, upload_state, "upload", missed), 30)
        assert timer_triggered(desktop, upload), "The reactivated timer did not report a catch-up trigger"
        prior, newest = archive_names(storage)
        assert prior == first, "Catch-up did not produce exactly one newer archive"
        print("Reactivating the persistent timer caught up the missed upload.", flush=True)

        scheduled = int(pi.run("date", "+%s")) + 4
        stack.enter_context(installed_units(pi, {drill: calendar_timer("drill", scheduled)}, remote))
        pi.systemctl("start", drill)
        wait_for("independent Pi restore drill", lambda: successful_receipt(pi, drill_state, "drill", scheduled), 45)
        assert timer_triggered(pi, drill), "Pi drill timer did not fire"
        drill_log = pi.run("cat", remote / f'{drill.replace(".timer", ".service")}.log')
        assert f"Isolated restore drill passed the collector history check: {newest}" in drill_log, drill_log
        print("The Pi drill timer downloaded, decrypted, restored, and read the catch-up archive.", flush=True)

        verify_backup_health(desktop, pi, address, work, remote, upload_state, drill_state, cert, key,
                             local_tools, pi_tools, stack)


def verify_backup_health(desktop, pi, address, work, remote, upload_state, drill_state, cert, key,
                         local_tools, pi_tools, stack):
    status_storage = work / "verifier-storage"
    status_storage.mkdir()
    status_port = start_webdav_storage(work, address, status_storage, cert, key, local_tools, stack, read_only=False)
    desktop_config = work / "health-config/ai-watchdog"
    pi_config = remote / "health-config/ai-watchdog"
    pi_drill = remote / "health-state/ai-watchdog-collector-drill"
    desktop_config.mkdir(parents=True)
    pi.run("mkdir", "-m", "700", "-p", pi_config, pi_drill)
    shared_key = secrets.token_hex(32)
    options = json.dumps({
        "verifier": "pi-release-check", "remote": "fixture:status/collector", "rclone_config": "status.conf",
        "key_file": "status.key",
    })
    desktop.write(desktop_config / "status.key", shared_key)
    pi.write(pi_config / "status.key", shared_key)
    desktop.write(desktop_config / "status.conf", f"[fixture]\ntype = alias\nremote = {status_storage}\n")
    pi.write(pi_config / "status.conf", f"[fixture]\ntype = webdav\nurl = https://{address}:{status_port}/\n")
    upload_config = desktop_config / "collector-upload.json"
    import_config = desktop_config / "collector-verifier-import.json"
    desktop.write(upload_config, (work / "collector-upload.json").read_text())
    desktop.write(import_config, options)
    pi.write(pi_config / "collector-verifier-report.json", options)
    pi.run("cp", remote / "collector-drill.json", pi_config / "collector-drill.json")

    old = time.time() - 171 * 3600
    for path in (upload_config, import_config):
        os.utime(path, (old, old))
    database = work / "dashboard.sqlite3"
    store.initialize(database)
    monitor = SimpleNamespace(database=database, observe_directory=work, settings=configuration(work / "missing.json"))
    desktop_state = work / "health-state"
    environment = {"XDG_CONFIG_HOME": str(desktop_config.parent), "XDG_STATE_HOME": str(desktop_state)}

    def refresh():
        with patch.dict(os.environ, environment):
            system_checks.schedule_backup_health(monitor, 0)
        with store.connect(database) as db:
            rows = store.property_get(db, "backup_health", {})
            titles = [row[0] for row in db.execute("SELECT title FROM events WHERE kind='backup' ORDER BY id")]
        return rows, titles

    overdue = ["Collector backup upload missed", "Collector restore drill overdue"]
    for _ in range(2):
        rows, titles = refresh()
        assert {job: row["status"] for job, row in rows.items()} == {
            "collector-upload": "overdue", "collector-drill": "overdue",
        }, rows
        assert titles == overdue, titles

    desktop_upload = desktop_state / "ai-watchdog-collector-upload"
    desktop_upload.mkdir(mode=0o700, parents=True)
    shutil.copyfile(upload_state / "upload.json", desktop_upload / "upload.json")
    rows, titles = refresh()
    assert rows["collector-upload"]["status"] == "healthy" and rows["collector-drill"]["status"] == "overdue", rows
    assert rows["collector-upload"]["success_at"] == receipt(desktop, upload_state, "upload")["success_at"]

    pi.run("cp", drill_state / "drill.json", pi_drill / "drill.json")
    pi.run("sh", "-c", 'cd "$1"; shift; exec "$@"', "report", remote, "env",
           f"XDG_CONFIG_HOME={pi_config.parent}", f"XDG_STATE_HOME={pi_drill.parent}", f"RCLONE_CA_CERT={remote / cert.name}",
           "python3", "-B", "-c", TOOL_LAUNCHER, pi_tools / "age", pi_tools / "rclone",
           "backup-verifier", "report", "--collector")
    subprocess.run(["python3", "-B", "-c", TOOL_LAUNCHER, local_tools / "age", local_tools / "rclone",
                    "backup-verifier", "import", "--collector"], cwd=work, check=True, timeout=30,
                   env={**os.environ, **environment})

    rows, titles = refresh()
    assert rows["collector-drill"]["status"] == "healthy", rows
    assert rows["collector-drill"]["success_at"] == receipt(pi, drill_state, "drill")["success_at"]
    assert rows["collector-drill"]["verifier"] == "pi-release-check", rows
    assert titles == overdue + ["Collector backup uploads recovered", "Collector restore drill is current again"], titles
    assert refresh() == (rows, titles), "The health check repeated a recovery event"
    print("Both collector alerts fired once and cleared independently using the upload receipt and signed Pi report.",
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host")
    parser.add_argument("collector_ip", type=ipaddress.IPv4Address)
    parser.add_argument("--tools-directory", type=Path, default=Path("/usr/bin"))
    parser.add_argument("--pi-tools-directory", type=Path, default=Path("/usr/bin"))
    args = parser.parse_args()
    if not __debug__:
        parser.error("Run Python without optimization so smoke-test assertions are enabled")
    if not args.pi_tools_directory.is_absolute():
        parser.error("--pi-tools-directory must be absolute")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="watchdog-systemd-release-") as directory:
        smoke(args.host, str(args.collector_ip), Path(directory), args.tools_directory.resolve(),
              args.pi_tools_directory)
    print("WATCHDOG_PI_SYSTEMD_COLLECTOR_PASS")


if __name__ == "__main__":
    main()
