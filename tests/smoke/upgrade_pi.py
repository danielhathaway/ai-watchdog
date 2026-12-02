"""Verify upgrade and rollback between two committed Watchdog builds on an ARM64 Pi."""

import argparse
from io import BytesIO
from pathlib import Path
import secrets
import shlex
import subprocess
import tarfile

from offhost_pi import REPO, ssh


def git(*arguments):
    return subprocess.check_output(["git", *arguments], cwd=REPO)


def package(baseline, upgrade):
    payload = BytesIO()
    with tarfile.open(fileobj=payload, mode="w:gz") as archive:
        archive.add(Path(__file__).with_name("upgrade_pi_guest.py"), arcname="guest.py")
        for name, commit in (("baseline", baseline), ("upgrade", upgrade)):
            data = git("archive", "--format=tar", commit, "watchdog")
            member = tarfile.TarInfo(f"{name}.tar")
            member.size = len(data)
            archive.addfile(member, BytesIO(data))
    return payload.getvalue()


def live_services(host):
    return ssh(host, "systemctl show --no-pager "
               "--property=Id,LoadState,ActiveState,MainPID,NRestarts,ActiveEnterTimestampMonotonic "
               "ai-watchdog.service ai-watchdog-response.service")


def smoke(host, baseline, upgrade, archive):
    directory = shlex.quote(f"/tmp/watchdog-upgrade-pi-{secrets.token_hex(10)}")
    original_services = live_services(host)
    try:
        ssh(host, f"mkdir -m 700 -- {directory}")
        try:
            ssh(host, f"umask 077 && cd {directory} && tar -xzf -", archive)
            command = (f"umask 077 && cd {directory} && mkdir baseline upgrade && "
                       "tar -xf baseline.tar -C baseline && tar -xf upgrade.tar -C upgrade && "
                       f"python3 -B guest.py {shlex.join((baseline, upgrade))}")
            print(ssh(host, command, timeout=220))
        finally:
            ssh(host, f"rm -rf -- {directory} && test ! -e {directory}")
    finally:
        current_services = live_services(host)
        if original_services != current_services:
            raise RuntimeError(f"Installed Watchdog service state changed during the check.\n"
                               f"Before:\n{original_services}\nAfter:\n{current_services}")
    print("Installed Watchdog service state and process IDs are unchanged.")
    print("WATCHDOG_ARM64_UPGRADE_ROLLBACK_PASS")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", help="Pi SSH destination with an existing trusted host key")
    parser.add_argument("baseline", help="Git commit or ref for the original installation")
    parser.add_argument("upgrade", help="Git commit or ref for the upgraded installation")
    args = parser.parse_args()
    baseline, upgrade = (git("rev-parse", "--verify", "--end-of-options", ref + "^{commit}").decode().strip()
                         for ref in (args.baseline, args.upgrade))
    if git("rev-parse", f"{baseline}:watchdog") == git("rev-parse", f"{upgrade}:watchdog"):
        parser.error("Choose commits with distinct Watchdog package contents")
    smoke(args.host, baseline, upgrade, package(baseline, upgrade))


if __name__ == "__main__":
    main()
