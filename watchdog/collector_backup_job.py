"""Run and report scheduled collector snapshots."""

import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import time

from . import backup_health, backups, collector, offhost
from .backup_job import private_file
from .common import write_json

SNAPSHOT = re.compile(r"collector-[0-9]{20}-[0-9a-f]{16}")
STATUS = "status.json"
JOB_ERRORS = (OSError, ValueError, sqlite3.Error)
REMOTE_MAX_HOURS = {"upload": 26, "drill": 170}


def user_config(name):
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "ai-watchdog" / name


def user_state(name):
    return Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state") / f"ai-watchdog-collector-{name}"


def status(root):
    backups.private_directory(root)
    try:
        with private_file(root / STATUS) as stream:
            return json.load(stream)
    except FileNotFoundError:
        return {"last_attempt_at": None, "last_success_at": None, "last_snapshot": None, "last_error": None}


def read_remote_record(directory, job):
    try:
        backups.private_directory(directory)
        with private_file(directory / f"{job}.json") as stream:
            result = json.loads(stream.read(4097))
    except FileNotFoundError:
        return {}
    if not isinstance(result, dict):
        raise ValueError("Invalid scheduled collector backup result")
    return result


def remote_receipt(directory, job):
    return backup_health.receipt_times(read_remote_record(directory, job))


def record_remote_result(directory, job, now, environment):
    backups.private_directory(directory)
    result = remote_receipt(directory, job)
    result[backup_health.result_key(environment)] = now
    write_json(directory / f"{job}.json", result)


def remote_status(directory, job, config, now, max_hours=None):
    with private_file(config) as stream:
        configured = min(now, os.fstat(stream.fileno()).st_mtime)
    if max_hours is None:
        max_hours = REMOTE_MAX_HOURS[job]
    if max_hours < 1:
        raise ValueError("The maximum job age must be at least one hour")
    times = {key: at for key, at in remote_receipt(directory, job).items() if at <= now}
    success = times.get("success_at")
    failure = times.get("failure_at")
    deadline = (success or configured) + max_hours * 3600
    return {
        "job": job,
        "last_success_at": success,
        "last_failure_at": failure,
        "last_result": "failed" if (failure or 0) > (success or 0) else "succeeded" if success else "waiting",
        "deadline": deadline,
        "overdue": now >= deadline,
    }


def rotate(root, newest, keep):
    previous = sorted((path for path in root.iterdir()
                       if path != newest and SNAPSHOT.fullmatch(path.name)), reverse=True)
    retained = 1
    for path in previous:
        try:
            backups.private_directory(path)
            if {child.name for child in path.iterdir()} != {backups.MANIFEST, collector.STATE_NAME}:
                continue
            collector.verify_collector_backup(path)
        except JOB_ERRORS:
            continue
        if retained < keep:
            retained += 1
            continue
        (path / backups.MANIFEST).unlink()
        (path / collector.STATE_NAME).unlink()
        path.rmdir()
    collector.sync_path(root, os.O_DIRECTORY)


def run(source, root, keep):
    if not 1 <= keep <= 365:
        raise ValueError("Keep between 1 and 365 verified collector snapshots")
    backups.private_directory(root)
    with offhost.exclusive(root, "backup-job.lock"):
        state = status(root)
        state["last_attempt_at"] = time.time()
        newest = root / f"collector-{time.time_ns():020d}-{secrets.token_hex(8)}"
        try:
            collector.backup_collector(source, newest)
            collector.verify_collector_backup(newest)
            state.update(last_success_at=time.time(), last_snapshot=newest.name, last_error=None)
            write_json(root / STATUS, state)
            collector.sync_path(root, os.O_DIRECTORY)
            rotate(root, newest, keep)
        except JOB_ERRORS as error:
            state["last_error"] = str(error)
            write_json(root / STATUS, state)
            raise
        return newest
