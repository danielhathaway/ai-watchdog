"""Verify and install a committed system-wide Watchdog application build."""

import io
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile

from . import rollback, system_checks
from .common import CONFIG

MARKER = "_installed_commit.py"
COMMIT = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")


def installed_commit(application):
    try:
        marker = (application / MARKER).read_text()
    except FileNotFoundError:
        return None
    match = re.fullmatch(r'COMMIT = "([0-9a-f]+)"\n', marker)
    if match is None or not COMMIT.fullmatch(match[1]):
        raise ValueError("Invalid installed commit marker")
    return match[1]


def stage(source, ref, directory):
    git = ["/usr/bin/git", "--no-replace-objects", "-C", str(source)]
    revision = subprocess.check_output(
        [*git, "rev-parse", "--verify", "--end-of-options", ref + "^{commit}"], text=True, timeout=15,
    ).strip()
    if not COMMIT.fullmatch(revision):
        raise ValueError("Could not resolve a Git commit")
    archive = subprocess.check_output([*git, "archive", revision, "watchdog"], timeout=30)
    package = directory / "watchdog"
    (package / "static").mkdir(parents=True)
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as payload:
        for member in payload:
            if member.isdir():
                continue
            name = Path(member.name)
            module = name.parent == Path("watchdog") and name.suffix == ".py" and name.name != MARKER
            asset = name.parent == Path("watchdog/static") and name.name in rollback.ASSETS
            if not (module or asset) or not member.isfile():
                raise ValueError(f"Unexpected file in Watchdog Git package: {member.name}")
            with payload.extractfile(member) as reader, (directory / name).open("xb") as writer:
                shutil.copyfileobj(reader, writer)
    (package / MARKER).write_text(f'COMMIT = "{revision}"\n')
    return revision


def package_bytes(path):
    return {file.relative_to(path): file.read_bytes() for file in path.rglob("*") if file.is_file()}


def install(deployment, source, ref):
    if deployment.desktop:
        raise ValueError("Use the system-wide deployment for a verified upgrade")
    source = source.resolve(strict=True)
    port = deployment.preflight(source)
    rollback.trusted_directory(source / ".git")
    baseline = deployment.config.with_name("watchdog-integrity.json")
    app = deployment.root / "watchdog"
    with deployment.maintenance_lock(), tempfile.TemporaryDirectory(dir=deployment.root, prefix=".upgrade-") as work:
        staged = Path(work)
        revision = stage(source, ref, staged)
        expected = package_bytes(staged / "watchdog")
        check = system_checks.integrity(baseline, deployment.config, None, application=app)
        if check["status"] != "pass":
            raise rollback.RollbackError(f"Pre-upgrade integrity check failed: {check['detail']}")

        def verify(application):
            if package_bytes(application) != expected or installed_commit(application) != revision:
                raise rollback.RollbackError("Installed files differ from the committed Watchdog package")
            system_checks.refresh_application_baseline(baseline, application)
            check = system_checks.integrity(baseline, deployment.config, None, application=application)
            if check["status"] != "pass":
                raise rollback.RollbackError(f"Post-upgrade integrity check failed: {check['detail']}")

        deployment.replace(staged, port, verify_upgrade=verify)
    return revision


def run(args, parser):
    if args.config != CONFIG:
        parser.error("Use the installed system-wide Watchdog configuration")
    deployment = rollback.Deployment(desktop=False)
    try:
        if args.command == "installed-commit":
            print(installed_commit(deployment.root / "watchdog") or "unknown")
        else:
            revision = install(deployment, args.source, args.commit)
            print(f"Installed {revision}. File integrity and authenticated dashboard checks passed.")
    except (rollback.RollbackError, OSError, ValueError, tarfile.TarError, sqlite3.Error,
            subprocess.SubprocessError) as error:
        parser.exit(1, f"{args.command} failed: {error}\n")
