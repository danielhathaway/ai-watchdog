"""Run and report scheduled collector snapshots."""

import json
import os
import re
import secrets
import sqlite3
import time

from . import backups, collector, offhost
from .backup_job import private_file
from .common import write_json

SNAPSHOT = re.compile(r"collector-[0-9]{20}-[0-9a-f]{16}")
STATUS = "status.json"
JOB_ERRORS = (OSError, ValueError, sqlite3.Error)


def status(root):
    backups.private_directory(root)
    try:
        with private_file(root / STATUS) as stream:
            return json.load(stream)
    except FileNotFoundError:
        return {"last_attempt_at": None, "last_success_at": None, "last_snapshot": None, "last_error": None}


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
