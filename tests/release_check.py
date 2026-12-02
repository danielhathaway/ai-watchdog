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
    args = parser.parse_args()
    if args.arm64_pi is None:
        if args.baseline is not None or args.candidate is not None:
            parser.error("--baseline and --candidate require --arm64-pi")
        print("SKIP ARM64 upgrade and rollback (opt in with --arm64-pi)")
        return 0
    if args.baseline is None or args.candidate is None:
        parser.error("--arm64-pi requires both --baseline and --candidate")

    smoke = Path(__file__).resolve().parent / "smoke/upgrade_pi.py"
    result = subprocess.run([
        sys.executable, "-B", str(smoke), "--", args.arm64_pi, args.baseline, args.candidate,
    ], check=False)
    return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
