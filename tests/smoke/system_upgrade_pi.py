"""Exercise a verified system-wide upgrade on ARM64 with private state and dedicated units."""

import argparse
from contextlib import ExitStack
from io import BytesIO
import json
import os
from pathlib import Path
import platform
import pwd
import re
import secrets
import shlex
import socket
import subprocess
import sys
import tarfile
import time

from offhost_pi import REPO, ssh
from upgrade_pi import live_services
from upgrade_pi_guest import request


def archive():
    data = BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as bundle:
        for script in ("system_upgrade_pi.py", "upgrade_pi.py", "upgrade_pi_guest.py", "offhost_pi.py", "offhost_vms.py"):
            bundle.add(Path(__file__).with_name(script), arcname=script)
        baseline = subprocess.check_output(["git", "archive", "HEAD", "watchdog"], cwd=REPO)
        info = tarfile.TarInfo("baseline.tar")
        info.size = len(baseline)
        bundle.addfile(info, BytesIO(baseline))
        for file in sorted((REPO / "watchdog").glob("*.py")) + sorted((REPO / "watchdog/static").glob("*")):
            bundle.add(file, arcname=str(Path("candidate") / file.relative_to(REPO)))
    return data.getvalue()


def remote(host):
    before = live_services(host)
    directory = ssh(host, "sudo -n mktemp -d /run/watchdog-system-upgrade-XXXXXXXX")
    if not re.fullmatch(r"/run/watchdog-system-upgrade-[A-Za-z0-9]{8}", directory):
        raise RuntimeError("Unexpected Pi temporary directory")
    path = shlex.quote(directory)
    try:
        ssh(host, f"sudo -n tar --no-same-owner --no-same-permissions -xzf - -C {path}", archive())
        print(ssh(host, f"sudo -n sh -c 'cd {path} && umask 077 && python3 -B system_upgrade_pi.py --guest'",
                  timeout=175))
    finally:
        ssh(host, f"sudo -n rm -rf -- {path} && sudo -n test ! -e {path}")
        if live_services(host) != before:
            raise RuntimeError("Installed Watchdog units changed during the smoke test")
    print("WATCHDOG_ARM64_SYSTEM_UPGRADE_PASS")


def git_commit(repo, message):
    git = ["git", "-C", str(repo)]
    subprocess.run([*git, "add", "--", "watchdog"], check=True)
    subprocess.run([*git, "-c", "user.name=Watchdog Smoke", "-c", "user.email=smoke@example.test",
                    "commit", "--quiet", "-m", message], check=True)
    return subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()


def guest():
    if os.geteuid() != 0 or platform.machine() not in {"aarch64", "arm64"}:
        raise RuntimeError("This isolated guest fixture requires ARM64 and root")
    work = Path.cwd()
    if work.parent != Path("/run") or not re.fullmatch(r"watchdog-system-upgrade-[A-Za-z0-9]{8}", work.name):
        raise RuntimeError("Use a private system upgrade test workspace under /run")
    source = work / "candidate"
    sys.path.insert(0, str(source))
    from watchdog import rollback, store, system_checks, upgrade

    subprocess.run(["git", "-C", str(source), "init", "--quiet"], check=True)
    commit = git_commit(source, "System upgrade smoke candidate")
    subprocess.run(["tar", "--no-same-owner", "--no-same-permissions", "-xf", "baseline.tar"], cwd=work, check=True)
    deployment = rollback.Deployment(desktop=False)
    deployment.root = work / "installed"
    deployment.config = work / "config.json"
    deployment.state = work / "state"
    deployment.backups = work / "backups"
    rollback.RESPONSE_STATE = work / "system-response"
    system_checks.SYSTEM_UNITS = work / "units"
    system_checks.SYSTEM_UNITS.mkdir()
    deployment.root.mkdir(mode=0o755)
    deployment.state.mkdir(mode=0o700)
    account = pwd.getpwnam("ai-watchdog")
    os.chown(deployment.state, account.pw_uid, account.pw_gid)
    work.chmod(0o755)
    deployment.root.chmod(0o755)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    config = json.dumps({"port": port, "interval": 5, "enforce": False, "integrity_paths": []}).encode()
    deployment.config.write_bytes(config)
    deployment.config.chmod(0o644)
    auth = secrets.token_urlsafe(32)
    token = deployment.state / "token"
    token.write_text(auth + "\n")
    os.chown(token, account.pw_uid, account.pw_gid)
    app = deployment.root / "watchdog"
    rollback.copy_package(work / "watchdog", app, root_owned=True)
    baseline = deployment.config.with_name("watchdog-integrity.json")
    tag = work.name.removeprefix("watchdog-system-upgrade-")
    deployment.monitor = f"watchdog-system-upgrade-{tag}.service"
    deployment.supervisor = f"watchdog-system-upgrade-{tag}-supervisor.service"

    with ExitStack() as cleanup:
        cleanup.callback(deployment.systemctl, "daemon-reload")
        for name, fixture, action, service_type in (
            (deployment.monitor, "ai-watchdog.service", "observe", "simple"),
            (deployment.supervisor, "ai-watchdog-response.service", "observe-supervisor", "notify"),
        ):
            unit = Path("/run/systemd/system") / name
            unit_text = (
                f"[Service]\nType={service_type}\nUser=ai-watchdog\nWorkingDirectory={deployment.root}\n"
                f"ExecStart=/usr/bin/python3 -B -m watchdog --config {deployment.config} "
                f"{action} --directory {deployment.state}\n"
                "UMask=0077\nNoNewPrivileges=yes\nRuntimeMaxSec=180\n"
            )
            with unit.open("x") as output:
                cleanup.callback(unit.unlink)
                output.write(unit_text)
            unit.chmod(0o644)
            (system_checks.SYSTEM_UNITS / fixture).symlink_to(unit)
        cleanup.callback(deployment.stop)
        deployment.systemctl("daemon-reload")
        system_checks.record_baseline(baseline, deployment.config, None, application=app)
        deployment.start_healthy(port, auth, supervise=True)
        database = deployment.state / "monitor.sqlite3"
        with store.connect(database) as db:
            event = store.event(db, time.time(), "high", "system-upgrade-smoke", "Retained event")

        def verify():
            assert upgrade.installed_commit(app) == commit
            assert system_checks.integrity(baseline, deployment.config, None, application=app)["status"] == "pass"
            assert deployment.config.read_bytes() == config and token.read_text().strip() == auth
            assert request(port, "/api/status")[0] == 401
            code, data = request(port, "/api/status", auth)
            assert code == 200
            status = json.loads(data)
            assert status["ready"] and status["response"]["watchdog_alive"]
            assert any(row["id"] == event and row["title"] == "Retained event" for row in status["events"])

        assert upgrade.install(deployment, source, commit) == commit
        verify()
        print(f"Verified installed commit {commit}, integrity, event history, and authenticated restart.", flush=True)

        verified = baseline.read_bytes()
        (source / "watchdog/__main__.py").write_text('raise RuntimeError("Synthetic failed startup")\n')
        broken = git_commit(source, "Synthetic failed startup")
        try:
            upgrade.install(deployment, source, broken)
        except rollback.RollbackError as error:
            assert "authenticated dashboard health check" in str(error) and "original installation was restored" in str(error)
        else:
            raise AssertionError("An unhealthy candidate was accepted")
        assert baseline.read_bytes() == verified
        verify()
        print("An unhealthy candidate was rejected. The prior commit, baseline, event, and dashboard were restored.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", nargs="?", help="Pi SSH alias with noninteractive sudo")
    parser.add_argument("--guest", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not __debug__:
        parser.error("Run without Python optimization so smoke assertions are enabled")
    if args.guest and args.host is None:
        guest()
    elif args.host and not args.guest:
        remote(args.host)
    else:
        parser.error("Supply the Pi SSH alias")
