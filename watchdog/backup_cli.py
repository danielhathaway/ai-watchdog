"""Command-line handlers for backups, verifier jobs, and rollback."""
import json
import os
import sqlite3
import subprocess
import time
from contextlib import nullcontext

from .common import CONFIG


def record_result(args, parser):
    from . import backup_health, collector_backup_job

    try:
        if args.collector_state_directory is None:
            backup_health.record(args.job, time.time(), os.environ)
        else:
            collector_backup_job.record_remote_result(
                args.collector_state_directory, args.job, time.time(), os.environ,
            )
    except (OSError, ValueError) as error:
        parser.exit(1, f"Could not record scheduled backup result: {error}\n")


def sync_verifier(args, parser):
    from . import backup_verifier

    try:
        backup_verifier.sync(args.operation, time.time(), collector=args.collector)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Could not sync verifier status: {error}\n")


def run(args, parser):
    from . import backup_crypto, backup_job, backups
    from .rollback import Deployment, RollbackError

    if args.config != CONFIG:
        parser.error("Backup and rollback commands use the installed Watchdog configuration")
    installation = Deployment(args.desktop)
    try:
        if args.command == "rollback":
            installation.rollback(args.source)
            print("Rollback completed. The dashboard health check passed.")
        elif args.operation == "create":
            print(f"Backup created: {installation.create_backup()}")
        elif args.operation == "list":
            print(json.dumps(backups.inventory(installation.backups), indent=2))
        elif args.operation in {"publish", "drill"}:
            options = backup_job.settings(args.job.absolute(), args.operation)
            if args.operation == "publish":
                if args.collector_directory is not None:
                    if args.desktop:
                        parser.error("Use --collector-directory without --desktop")
                    name = backup_job.publish_collector(args.collector_directory.absolute(), options)
                else:
                    name = backup_job.publish(installation, options)
                print(f"Encrypted backup uploaded and verified: {name}")
            else:
                if args.collector and args.desktop:
                    parser.error("Use --collector without --desktop")
                name = backup_job.drill(options, args.desktop, args.archive, collector_backup=args.collector)
                check = "collector history check" if args.collector else "authenticated dashboard health check"
                print(f"Isolated restore drill passed the {check}: {name}")
        elif args.operation == "export":
            backup_crypto.export_backup(args.source.resolve(strict=True), args.destination.absolute(), args.recipient)
            print(f"Encrypted backup exported: {args.destination}")
        else:
            source = args.source.resolve(strict=True)
            opened = (backup_crypto.open_encrypted(source, args.identity.absolute()) if args.identity
                      else nullcontext(source))
            with opened as backup_directory:
                if args.operation == "verify":
                    backups.verify(backup_directory)
                    print("Backup verification passed.")
                else:
                    installation.restore(backup_directory)
                    print("Restore completed. The dashboard health check passed.")
    except (RollbackError, OSError, ValueError, sqlite3.Error, subprocess.SubprocessError) as error:
        parser.exit(1, f"{args.command} failed: {error}\n")
