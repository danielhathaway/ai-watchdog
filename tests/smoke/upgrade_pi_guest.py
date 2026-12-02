"""Run the isolated ARM64 upgrade check under the Pi's systemd user manager."""

from contextlib import contextmanager
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import platform
import secrets
import shutil
import socket
import subprocess
import sys
import time


@contextmanager
def test_units(deployment, tag):
    unit_dir = Path(os.environ["XDG_RUNTIME_DIR"]) / "systemd/user"
    unit_dir.mkdir(parents=True, exist_ok=True)
    deployment.monitor = f"watchdog-upgrade-pi-{tag}-monitor.service"
    deployment.supervisor = f"watchdog-upgrade-pi-{tag}-supervisor.service"
    units = []
    try:
        for name, action, service_type in (
            (deployment.monitor, "observe", "simple"),
            (deployment.supervisor, "observe-supervisor", "notify"),
        ):
            path = unit_dir / name
            with path.open("x") as stream:
                units.append(path)
                stream.write(
                    f"[Service]\nType={service_type}\nWorkingDirectory={deployment.root}\n"
                    f"ExecStart=/usr/bin/python3 -B -m watchdog --config {deployment.config} "
                    f"{action} --directory {deployment.state}\n"
                    "UMask=0077\nNoNewPrivileges=yes\nRuntimeMaxSec=180\n"
                )
        deployment.systemctl("daemon-reload")
        yield
    except Exception:
        subprocess.run(["journalctl", "--user", "--no-pager", "-n", "20",
                        "-u", deployment.monitor, "-u", deployment.supervisor], check=False)
        raise
    finally:
        if units:
            try:
                deployment.systemctl("stop", *(unit.name for unit in reversed(units)))
            finally:
                for unit in units:
                    unit.unlink()
                deployment.systemctl("daemon-reload")


def request(port, path, token=None):
    connection = HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        headers = {} if token is None else {"Authorization": f"Bearer {token}"}
        connection.request("GET", path, headers=headers)
        with connection.getresponse() as response:
            return response.status, response.read()
    finally:
        connection.close()


def package_files(directory):
    return {path.relative_to(directory): path.read_bytes() for path in directory.rglob("*") if path.is_file()}


def verify_stage(deployment, phase, commit, source, config, token, expected):
    installed = deployment.root / "watchdog"
    assert package_files(installed) == package_files(source / "watchdog"), f"{phase} package differs from {commit}"
    assert deployment.config.read_bytes() == config, f"{phase} configuration changed"
    assert (deployment.state / "token").read_text().strip() == token, f"{phase} token changed"

    settings = json.loads(config)
    port = settings["port"]
    assert request(port, "/health") == (200, b"ok\n"), f"{phase} health endpoint failed"
    assert request(port, "/")[0] == 200, f"{phase} dashboard page failed"
    assert request(port, "/api/status")[0] == 401, f"{phase} API accepted an anonymous request"
    code, data = request(port, "/api/status", token)
    assert code == 200, f"{phase} API rejected the original token"
    status = json.loads(data)
    assert status["ready"] and status["response"]["watchdog_alive"], f"{phase} dashboard reported unhealthy services"
    assert status["interval"] == settings["interval"], f"{phase} monitor used the wrong interval"
    events = {item["id"]: item for item in status["events"] if item["kind"] == "arm64-upgrade-smoke"}
    assert all(key in events and all(events[key][field] == value for field, value in row.items())
               for key, row in expected.items()), f"{phase} lost or changed an event"
    print(f"{phase}: installed commit {commit}, authenticated dashboard healthy, {len(expected)} retained events",
          flush=True)


def smoke(baseline, upgrade):
    if os.geteuid() == 0 or platform.machine() not in {"aarch64", "arm64"}:
        raise ValueError("Run the smoke test as an unprivileged user on ARM64")
    work = Path.cwd()
    baseline_source, upgrade_source = work / "baseline", work / "upgrade"
    sys.path.insert(0, str(upgrade_source))
    from watchdog import backups, rollback, store

    print(f"ARM64 host: {platform.machine()} {platform.release()}", flush=True)
    deployment = rollback.Deployment(desktop=True)
    deployment.root = work / "installed"
    deployment.state = deployment.root / ".watchdog"
    deployment.config = deployment.state / "config.json"
    deployment.backups = deployment.state / "rollbacks"
    deployment.state.mkdir(parents=True, mode=0o700)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    config = json.dumps({"port": port, "interval": 5, "integrity_paths": [], "enforce": False}).encode()
    deployment.config.write_bytes(config)
    token = secrets.token_urlsafe(32)
    (deployment.state / "token").write_text(token + "\n")
    app = deployment.root / "watchdog"
    database = deployment.state / "monitor.sqlite3"
    expected = {}

    def event(title):
        row = {"at": time.time(), "severity": "high", "kind": "arm64-upgrade-smoke", "title": title,
               "detail": "Synthetic upgrade fixture", "subject": "arm64-smoke"}
        with store.connect(database) as db:
            identity = store.event(db, **row)
        expected[identity] = row

    rollback.copy_package(baseline_source / "watchdog", app)
    with test_units(deployment, work.name.removeprefix("watchdog-upgrade-pi-")):
        deployment.start_healthy(port, token, supervise=True)
        event("Recorded before upgrade")
        verify_stage(deployment, "Baseline", baseline, baseline_source, config, token, expected)

        deployment.stop()
        shutil.rmtree(app)
        rollback.copy_package(upgrade_source / "watchdog", app)
        deployment.start_healthy(port, token, supervise=True)
        verify_stage(deployment, "Upgrade", upgrade, upgrade_source, config, token, expected)
        event("Recorded before rollback")

        backup = deployment.rollback(baseline_source)
        verify_stage(deployment, "Rollback", baseline, baseline_source, config, token, expected)
        assert backups.verify(backup)["mode"] == "desktop", "Rollback backup failed verification"
        assert package_files(backup / "watchdog") == package_files(upgrade_source / "watchdog"), (
            "Rollback backup did not contain the upgraded package"
        )
        with store.connect(backup / "state/monitor.sqlite3") as db:
            saved = {row["id"]: dict(row) for row in db.execute("SELECT * FROM events WHERE kind='arm64-upgrade-smoke'")}
        assert all(key in saved and all(saved[key][field] == value for field, value in row.items())
                   for key, row in expected.items()), "Rollback backup lost event history"
        print("Verified the rollback backup's upgraded package and both retained events.", flush=True)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run Python without optimization so smoke-test assertions are enabled")
    smoke(*sys.argv[1:])
