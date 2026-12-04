import argparse
import json
import logging
import os
import secrets
import signal
import tempfile
from pathlib import Path

from .common import BASELINE, CONFIG, MONITOR_RUNTIME, configuration, write_json

MONITOR_STATE = Path("/var/lib/ai-watchdog")


def serve(settings, state, runtime, demo=False, baseline=BASELINE, response_runtime=None,
          config=CONFIG, observe_directory=None):
    from .monitor import Monitor
    from .server import Console

    token = None
    if not demo:
        token_path = state / "token"
        if not token_path.exists():
            with token_path.open("x") as output:
                output.write(secrets.token_urlsafe(32) + "\n")
        token = token_path.read_text().strip()
        if len(token) < 40:
            raise ValueError("Dashboard token is missing or too short")
    monitor = Monitor(settings, state / "monitor.sqlite3", runtime, demo=demo,
                      baseline=baseline, response_runtime=response_runtime, config=config,
                      observe_directory=observe_directory)
    with Console(monitor, token) as console:
        console.start_workers()
        print(f"Dashboard: {console.origin}", flush=True)
        try:
            console.serve_forever()
        finally:
            monitor.stop.set()
            if monitor.antivirus:
                monitor.antivirus.shutdown()


def main():
    parser = argparse.ArgumentParser(description="Local Linux endpoint protection monitor")
    parser.add_argument("--config", type=Path, default=CONFIG)
    actions = parser.add_subparsers(dest="command", required=True)
    demo = actions.add_parser("demo", help="Start a dashboard using synthetic data")
    demo.add_argument("--port", type=int, default=8765)
    actions.add_parser("serve", help="Start the unprivileged monitor and authenticated dashboard")
    actions.add_parser("certificates", help="Audit the effective system CA trust store")
    for name, help_text in (
        ("observe", "Start the unprivileged user monitor with enforcement disabled"),
        ("observe-supervisor", "Start the unprivileged heartbeat supervisor"),
    ):
        observe = actions.add_parser(name, help=help_text)
        observe.add_argument("--directory", type=Path, required=True)
    vulnerability = actions.add_parser("vulnerabilities", help="Inspect local exposure and passive evidence")
    vulnerability.add_argument("--directory", type=Path, default=MONITOR_STATE,
                               help="Monitor state directory, such as .watchdog in observe mode")
    operations = vulnerability.add_subparsers(dest="operation", required=True)
    refresh = operations.add_parser("refresh", help="Match public advisories to the installed inventory")
    refresh.add_argument("--ubuntu-archive", type=Path, help="Use a local copy of Canonical's OSV archive")
    refresh.add_argument("--kev-catalog", type=Path, help="Use a local copy of CISA's KEV catalog")
    refresh.add_argument("--watchdog-advisories", type=Path, help="Trusted first-party advisory manifest")
    verification = operations.add_parser("verify-userspace", help="Check service mappings against installed fixes")
    verification.add_argument("--host-snapshot", action="store_true", help="Read the system service process snapshot")
    listing = operations.add_parser("list", help="List saved findings")
    listing.add_argument("--all", action="store_true", help="Include findings outside the affected range")
    updates = operations.add_parser("updates", help="Check local APT candidates and manifest releases")
    evidence = operations.add_parser("evidence", help="Match reviewed indicators to recorded events")
    evidence.add_argument("--rules", type=Path, help="Trusted local passive indicator rules")
    evidence.add_argument("--hours", type=int, default=24)
    for operation in (listing, updates, evidence):
        operation.add_argument("--advisory", help="Limit results to this CVE or Watchdog advisory ID")
        operation.add_argument("--limit", type=int, default=100, help="Maximum rows to return (0 for all)")
    for operation in (listing, updates):
        operation.add_argument("--scope", choices=("os", "dependency", "watchdog"))
    actions.add_parser("supervise", help="Start the independent containment watchdog")
    baseline = actions.add_parser("baseline", help="Record a known-good integrity baseline")
    baseline.add_argument("--directory", type=Path, help="Record the Watchdog baseline for an observe-only installation")
    baseline.add_argument("--watchdog-only", action="store_true", help="Record only the Watchdog application baseline")
    rollback = actions.add_parser("rollback", help="Back up Watchdog state and install a trusted older checkout")
    rollback.add_argument("source", type=Path, help="Separate local checkout of the trusted rollback version")
    rollback.add_argument("--desktop", action="store_true", help="Roll back the desktop user installation")
    upgrade = actions.add_parser("upgrade", help="Verify and upgrade the system-wide application from a trusted Git commit")
    upgrade.add_argument("source", type=Path, help="Root-controlled Git checkout containing the candidate commit")
    upgrade.add_argument("--commit", default="HEAD", help="Git commit or ref to install")
    actions.add_parser("installed-commit", help="Show the recorded system-wide application commit")
    backup = actions.add_parser("backups", help="Create, list, verify, or restore Watchdog backups")
    backup.add_argument("--desktop", action="store_true", help="Use the desktop user installation")
    backup_actions = backup.add_subparsers(dest="operation", required=True)
    backup_actions.add_parser("create", help="Take a private backup of the installed application and state")
    backup_actions.add_parser("list", help="List backups under the installation's backup directory")
    for name in ("verify", "restore"):
        action = backup_actions.add_parser(name, help=f"{name.title()} a backup directory")
        action.add_argument("source", type=Path)
        action.add_argument("--identity", type=Path, help="Private age identity for an encrypted archive")
    export = backup_actions.add_parser("export", help="Encrypt a sealed backup for off-host storage")
    export.add_argument("source", type=Path)
    export.add_argument("destination", type=Path)
    export.add_argument("--recipient", required=True, help="Public native age X25519 recipient")
    for name, help_text in (("publish", "Upload and rotate encrypted backups"),
                            ("drill", "Run an isolated restore of the newest off-host backup")):
        job = backup_actions.add_parser(name, help=help_text)
        job.add_argument("--job", required=True, type=Path, help="Private backup job configuration")
        if name == "publish":
            job.add_argument("--collector-directory", type=Path, help="Snapshot and upload this collector's state")
        else:
            job.add_argument("--collector", action="store_true", help="Restore a collector archive in isolation")
            job.add_argument("--archive", help="Drill a specific retained archive instead of the newest one")
    receipt = actions.add_parser("backup-result", help="Record a systemd backup job result")
    receipt.add_argument("job", choices=("upload", "drill"))
    receipt.add_argument("--collector-state-directory", type=Path, help="Private collector job result directory")
    sync = actions.add_parser("backup-verifier", help="Send or import authenticated verifier results")
    sync.add_argument("operation", choices=("report", "import"))
    sync.add_argument("--collector", action="store_true", help="Sync a user collector restore drill result")
    collector_state = Path("/var/lib/ai-watchdog-collector")
    offhost = actions.add_parser("off-host", help="Send, collect, or inspect off-host endpoint evidence")
    collection = offhost.add_subparsers(dest="operation", required=True)
    sender = collection.add_parser("send", help="Send pending events and a fresh monitor heartbeat once")
    sender.add_argument("--settings", type=Path, required=True)
    sender.add_argument("--directory", type=Path, default=MONITOR_STATE)
    sender.add_argument("--runtime", type=Path, help="Directory containing the monitor heartbeat")
    replay = collection.add_parser("replay", help="Resend a bounded page of acknowledged events after collector recovery")
    replay.add_argument("--settings", type=Path, required=True)
    replay.add_argument("--directory", type=Path, default=MONITOR_STATE)
    replay.add_argument("--since", type=float, required=True, help="Earliest acknowledgment time as a Unix timestamp")
    replay.add_argument("--limit", type=int, default=128, help="Maximum events to resend in this invocation (1–256)")
    replay.add_argument("--after-id", type=int, default=0, help="Resume with next_after_id from the previous invocation")
    replay.add_argument("--include-undated", action="store_true", help="Also resend retained acknowledgments from older senders")
    preview = collection.add_parser("enrollment-preview", help="Preview the sender's first-time history choices")
    preview.add_argument("--settings", type=Path, required=True)
    preview.add_argument("--directory", type=Path, default=MONITOR_STATE)
    sending = collection.add_parser("sender-status", help="Read local delivery status and pending event counts")
    sending.add_argument("--directory", type=Path, default=MONITOR_STATE)
    receiver = collection.add_parser("serve", help="Start the independent HTTPS collector")
    receiver.add_argument("--settings", type=Path, required=True)
    receiver.add_argument("--directory", type=Path, default=collector_state)
    collected = collection.add_parser("status", help="Read collector endpoint status, events and alerts")
    collected.add_argument("--directory", type=Path, default=collector_state)
    collected.add_argument("--limit", type=int, default=100)
    migration = collection.add_parser("migrate-collector", help="Verify and copy stopped collector state to a new directory")
    migration.add_argument("--from-directory", type=Path, required=True)
    migration.add_argument("--directory", type=Path, default=collector_state)
    snapshot = collection.add_parser("backup-collector", help="Take a verified snapshot of a running collector")
    verification = collection.add_parser("verify-collector-backup", help="Check a collector backup")
    restore = collection.add_parser("restore-collector", help="Restore a verified backup to an empty collector")
    restore_source = restore.add_mutually_exclusive_group(required=True)
    restore_source.add_argument("--backup-directory", type=Path)
    restore_source.add_argument("--archive", type=Path, help="Local encrypted collector archive")
    restore.add_argument("--identity", type=Path, help="Private age identity for an encrypted archive")
    scheduled = collection.add_parser("run-collector-backup", help="Create, verify, and rotate scheduled collector snapshots")
    scheduled.add_argument("--keep", type=int, default=7, help="Number of verified snapshots to retain")
    backup_status = collection.add_parser("collector-backup-status", help="Read the last scheduled collector backup result")
    remote_status = collection.add_parser("collector-remote-backup-status",
                                          help="Read the scheduled encrypted collector backup or drill result")
    remote_status.add_argument("job", choices=("upload", "drill"))
    remote_status.add_argument("--job-config", type=Path, required=True)
    remote_status.add_argument("--state-directory", type=Path, required=True)
    remote_status.add_argument("--max-hours", type=int, help="Override the job freshness deadline")
    for command in (snapshot, verification, scheduled, backup_status):
        command.add_argument("--backup-directory", type=Path, required=True)
    for command in (snapshot, restore, scheduled):
        command.add_argument("--directory", type=Path, default=collector_state)
    actions.add_parser("recover", help="Restore interfaces and clear containment while the responder is stopped")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    os.umask(0o077)
    if args.command == "off-host":
        from .offhost_cli import run

        return run(args, parser, monitor_state=MONITOR_STATE)
    if args.command == "backup-result":
        from .backup_cli import record_result

        return record_result(args, parser)
    if args.command == "backup-verifier":
        from .backup_cli import sync_verifier

        return sync_verifier(args, parser)
    if args.command == "demo":
        if not 1024 <= args.port <= 65535:
            parser.error("Demo port must be between 1024 and 65535")
        with tempfile.TemporaryDirectory(prefix="ai-watchdog-") as directory:
            state = Path(directory)
            serve({"port": args.port, "interval": 10, "ollama_model": ""}, state, state, demo=True)
        return
    if args.command == "certificates":
        from . import certificates

        settings = configuration(args.config)
        report = certificates.audit(settings["trusted_ca_sha256"], settings["blocked_ca_sha256"])
        print(json.dumps(report, indent=2))
        raise SystemExit({"pass": 0, "warn": 1, "fail": 1, "unknown": 2}[report["status"]])
    if args.command == "vulnerabilities":
        from .vulnerability_cli import run

        return run(args, parser)
    if args.command in {"upgrade", "installed-commit"}:
        from .upgrade import run

        return run(args, parser)
    if args.command in {"rollback", "backups"}:
        from .backup_cli import run

        return run(args, parser)
    if args.command == "baseline" and args.directory is not None:
        from .system_checks import record_baseline

        directory = args.directory.resolve()
        if os.geteuid() == 0 or not directory.is_dir() or directory.stat().st_uid != os.geteuid() or (
            directory.stat().st_mode & 0o077
        ):
            parser.error("Use the observe-only account and its existing private state directory.")
        config = directory / "config.json" if args.config == CONFIG else args.config
        count = record_baseline(directory / "watchdog-integrity.json", config, directory)
        print(f"Recorded {count} Watchdog integrity paths.")
        return
    settings = configuration(args.config)
    if args.command == "serve":
        if os.geteuid() == 0:
            parser.error("The monitor must run as an unprivileged user")
        serve(settings, MONITOR_STATE, MONITOR_RUNTIME, config=args.config)
        return
    if args.command in {"observe", "observe-supervisor"}:
        if os.geteuid() == 0:
            parser.error("User observation must run as an unprivileged user")
        settings["enforce"] = False
        directory = args.directory.resolve()
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if directory.stat().st_uid != os.getuid() or directory.stat().st_mode & 0o077:
            parser.error("User observation requires a private directory owned by the current user")
        response_dir = directory / "response"
        response_dir.mkdir(mode=0o700, exist_ok=True)
        if args.command == "observe":
            from .sensors import fingerprint

            baseline = directory / "baseline.json"
            if not baseline.exists():
                records = {}
                for path in settings["integrity_paths"]:
                    try:
                        records[path] = fingerprint(path)
                    except (OSError, ValueError):
                        logging.warning("Unable to record initial fingerprint for %s", path)
                write_json(baseline, {"files": records})
            serve(settings, directory, directory, baseline=baseline, response_runtime=response_dir,
                  config=args.config, observe_directory=directory)
        else:
            from .responder import loop

            loop(settings, user_directory=directory)
        return
    if os.geteuid() != 0:
        parser.error("This operation requires root")
    if args.command == "baseline":
        from .sensors import fingerprint
        from .system_checks import record_baseline

        if not args.watchdog_only:
            records = {path: fingerprint(path) for path in settings["integrity_paths"]}
            write_json(BASELINE, {"files": records}, mode=0o644)
            print(f"Recorded {len(records)} integrity paths in {BASELINE}")
        count = record_baseline(BASELINE.with_name("watchdog-integrity.json"), args.config, None)
        print(f"Recorded {count} Watchdog integrity paths.")
    elif args.command == "supervise":
        from .responder import supervise

        supervise(settings)
    else:
        from .responder import recover

        recover()
        print("Containment cleared. Restart the watchdog services after reviewing the incident.")


def terminate(*_):
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, terminate)
    try:
        main()
    except KeyboardInterrupt:
        pass
