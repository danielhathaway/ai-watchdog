"""Command-line handler for off-host telemetry."""
import json
import os
import sqlite3
import time
from contextlib import nullcontext

from . import backup_crypto, collector, collector_backup_job, offhost as telemetry
from .common import MONITOR_RUNTIME, configuration
from .rollback import RollbackError


def run(args, parser, *, monitor_state):
    try:
        if args.operation == "migrate-collector":
            collector.migrate(args.from_directory.absolute(), args.directory.absolute())
            print("Collector database copied and verified.")
            return
        if args.operation == "backup-collector":
            collector.backup_collector(args.directory.absolute(), args.backup_directory.absolute())
            print("Collector backup created and verified.")
            return
        if args.operation == "verify-collector-backup":
            collector.verify_collector_backup(args.backup_directory.absolute())
            print("Collector backup verified.")
            return
        if args.operation == "restore-collector":
            if (args.archive is None) != (args.identity is None):
                parser.error("--archive and --identity must be supplied together")
            source = (backup_crypto.open_encrypted(args.archive.absolute(), args.identity.absolute(), collector_backup=True)
                      if args.archive is not None else nullcontext(args.backup_directory.absolute()))
            with source as snapshot:
                started_at = collector.restore_collector(snapshot, args.directory.absolute())
            print("Collector backup verified and restored.")
            if started_at is not None:
                print(f"Snapshot started at Unix timestamp {started_at}.")
            return
        if args.operation == "run-collector-backup":
            snapshot = collector_backup_job.run(args.directory.absolute(), args.backup_directory.absolute(), args.keep)
            print(f"Collector backup verified: {snapshot}")
            return
        if args.operation == "collector-backup-status":
            print(json.dumps(collector_backup_job.status(args.backup_directory.absolute()), indent=2))
            return
        if args.operation == "collector-remote-backup-status":
            result = collector_backup_job.remote_status(
                args.state_directory, args.job, args.job_config, time.time(), args.max_hours,
            )
            print(json.dumps(result, indent=2))
            return
        if args.operation == "serve":
            args.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        metadata = args.directory.stat()
        if not args.directory.is_dir() or metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077:
            raise ValueError("Use a private state directory owned by the off-host process account")
        if args.operation == "send":
            runtime = args.runtime or (MONITOR_RUNTIME if args.directory == monitor_state else args.directory)
            result = telemetry.send(args.directory, runtime, configuration(args.config), args.settings)
            print(json.dumps(result))
        elif args.operation == "replay":
            result = telemetry.replay(args.directory, args.settings, args.since, args.limit, args.after_id,
                                      include_undated=args.include_undated)
            print(json.dumps(result))
        elif args.operation == "serve":
            collector.serve(args.directory, args.settings)
        elif args.operation == "sender-status":
            print(json.dumps(telemetry.sender_status(args.directory), indent=2))
        elif args.operation == "enrollment-preview":
            print(json.dumps(telemetry.enrollment_preview(args.directory, args.settings), indent=2))
        else:
            database = args.directory / collector.STATE_NAME
            if not database.is_file() or not 1 <= args.limit <= 1000:
                raise ValueError("Use an initialized collector directory and a limit between 1 and 1000")
            print(json.dumps(collector.status(database, args.limit), indent=2))
    except (OSError, ValueError, RecursionError, sqlite3.Error, RollbackError) as error:
        parser.exit(1, f"Off-host {args.operation} failed: {error}\n")
