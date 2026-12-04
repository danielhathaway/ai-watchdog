"""Run opt-in release checks from the checkout on the machine connected to the Pi."""

import argparse
from pathlib import Path
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arm64-pi", metavar="HOST", help="Enable the ARM64 check using this trusted SSH host")
    parser.add_argument("--baseline", metavar="REF", help="Previously deployed, trusted Watchdog commit")
    parser.add_argument("--candidate", metavar="REF", help="Trusted release candidate commit")
    parser.add_argument("--collector-systemd-pi", metavar="HOST",
                        help="Exercise shipped collector and backup units over Ethernet with this trusted Pi")
    parser.add_argument("--collector-ip", metavar="IP", help="Desktop IPv4 address on the Pi Ethernet link")
    parser.add_argument("--tools-directory", type=Path, help="Desktop directory containing age, age-keygen, and rclone")
    parser.add_argument("--pi-tools-directory", type=Path, help="Pi directory containing age, age-keygen, and rclone")
    args = parser.parse_args()
    if args.arm64_pi is None:
        if args.baseline is not None or args.candidate is not None:
            parser.error("--baseline and --candidate require --arm64-pi")
    elif args.baseline is None or args.candidate is None:
        parser.error("--arm64-pi requires both --baseline and --candidate")
    if args.collector_systemd_pi is None:
        if args.collector_ip is not None or args.tools_directory is not None or args.pi_tools_directory is not None:
            parser.error("Collector IP and tool directories require --collector-systemd-pi")
    elif args.collector_ip is None:
        parser.error("--collector-systemd-pi requires --collector-ip")

    smoke = Path(__file__).resolve().parent / "smoke"
    if args.arm64_pi:
        result = subprocess.run([
            sys.executable, "-B", str(smoke / "upgrade_pi.py"), "--", args.arm64_pi, args.baseline, args.candidate,
        ], check=False)
        if result.returncode:
            return result.returncode
    if args.collector_systemd_pi:
        host = [args.collector_systemd_pi, args.collector_ip]
        tools = [
            "--tools-directory", str(args.tools_directory or "/usr/bin"),
            "--pi-tools-directory", str(args.pi_tools_directory or "/usr/bin"),
        ]
        result = subprocess.run([
            sys.executable, "-B", str(smoke / "collector_systemd_pi.py"),
            *tools, "--", *host,
        ], check=False)
        if result.returncode:
            return result.returncode
        return subprocess.run([
            sys.executable, "-B", str(smoke / "offhost_pi.py"),
            "--history", "new-only", *tools, "--", *host,
        ], check=False).returncode
    if not args.arm64_pi:
        print("SKIP ARM64 checks (opt in with --arm64-pi or --collector-systemd-pi)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
