"""Verify off-host telemetry across two disposable Ubuntu VMs."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time

REPO = Path(__file__).resolve().parents[2]
CONFIG = "/etc/ai-watchdog"
APP = "/opt/ai-watchdog"
COLLECTOR_IP = "192.168.247.10"
ENDPOINT_IP = "192.168.247.20"
ENDPOINT = "endpoint-vm"
COLLECTOR = "ai-watchdog-collector.service"
USER_COLLECTOR = "ai-watchdog-observe-collector.service"
USER_BACKUP = "ai-watchdog-observe-collector-backup.service"
USER_BACKUP_TIMER = "ai-watchdog-observe-collector-backup.timer"
USER_SENDER_TIMER = "ai-watchdog-observe-offhost-sender.timer"
DESKTOP_APP = "/home/ubuntu/watchdog-source"
DESKTOP_SETTINGS = f"{DESKTOP_APP}/.watchdog"
DESKTOP_COLLECTOR_STATE = "/home/ubuntu/.local/state/ai-watchdog-collector"
DESKTOP_BACKUPS = "/home/ubuntu/.local/state/ai-watchdog-collector-scheduled-backups"
MONITOR = "ai-watchdog.service"
SENDER = "ai-watchdog-offhost-sender.service"
TIMER = "ai-watchdog-offhost-sender.timer"
SILENCE_SECONDS = 65  # Leave room for the installed timer's 30-second cadence.
HIGH = "Two-host high-severity fixture"
MEDIUM = "Two-host medium-severity fixture"
CRITICAL = "Two-host critical fixture queued during outage"
RETAINED = "Off-host fixture retained before new-only enrollment"
RECOVERY_QUEUED = "Two-host critical fixture queued during collector recovery"
CUTOVER = "/run/watchdog-offhost-cutover"
COLLECTOR_STATE = "/var/lib/ai-watchdog-collector"


def wait_for(description, check, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = check()
        if result:
            return result
        time.sleep(2)
    raise TimeoutError(f"Timed out waiting for {description}")


def local_ports():
    with ExitStack() as stack:
        listeners = [stack.enter_context(socket.socket()) for _ in range(3)]
        for listener in listeners:
            listener.bind(("127.0.0.1", 0))
        return [listener.getsockname()[1] for listener in listeners]


class Guest:
    def __init__(self, work, role, ssh_port, mac, address):
        self.work = work
        self.directory = work / role
        self.directory.mkdir()
        self.hostname = "watchdog-" + role
        self.ssh_port, self.mac, self.address = ssh_port, mac, address
        self.process = None

    def start(self, image, wire, stack, *, reboot=False):
        directory = self.directory
        ovmf = Path("/usr/share/OVMF")
        shutil.copyfile(ovmf / "OVMF_VARS_4M.fd", directory / "vars.fd")
        key = (self.work / "guest-key.pub").read_text().strip()
        (directory / "user-data").write_text(
            f"#cloud-config\nssh_pwauth: false\nssh_authorized_keys:\n  - {key}\n"
        )
        (directory / "meta-data").write_text(
            f"instance-id: {self.hostname}-smoke\nlocal-hostname: {self.hostname}\n"
        )
        subprocess.run([
            "xorriso", "-as", "mkisofs", "-quiet", "-output", directory / "seed.iso", "-volid", "CIDATA",
            "-joliet", "-rock", directory / "user-data", directory / "meta-data",
        ], check=True, stdout=subprocess.DEVNULL)
        subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", image,
                        directory / "disk.qcow2", "10G"], check=True)
        log = stack.enter_context((directory / "qemu.log").open("wb"))
        self.process = subprocess.Popen([
            "qemu-system-x86_64", "-machine", "q35", "-accel", "kvm", "-accel", "tcg",
            "-cpu", "max", "-m", "1024", "-smp", "2", "-display", "none", "-monitor", "none",
            *([] if reboot else ["-no-reboot"]),
            "-serial", f"file:{directory / 'guest.log'}",
            "-qmp", f"unix:{directory / 'qmp'},server=on,wait=off",
            "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf / 'OVMF_CODE_4M.fd'}",
            "-drive", f"if=pflash,format=raw,file={directory / 'vars.fd'}",
            "-drive", f"if=virtio,format=qcow2,file={directory / 'disk.qcow2'}",
            "-drive", f"media=cdrom,format=raw,readonly=on,file={directory / 'seed.iso'}",
            "-nic", f"user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:{self.ssh_port}-:22",
            "-netdev", f"socket,id=wire,{wire}",
            "-device", f"virtio-net-pci,netdev=wire,id=telemetry,mac={self.mac}",
        ], stdout=log, stderr=log)
        stack.callback(self.stop)

    def stop(self):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()

    def ssh(self, command, data=None, *, required=True, timeout=30):
        result = subprocess.run([
            "ssh", "-T", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "LogLevel=ERROR",
            "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={self.work / 'known_hosts'}",
            "-o", "ConnectTimeout=5", "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2",
            "-i", self.work / "guest-key", "-p", str(self.ssh_port), "ubuntu@127.0.0.1", command,
        ], input=data, capture_output=True, timeout=timeout)
        if result.returncode == 0:
            return result.stdout.decode().strip()
        if required:
            detail = (result.stdout + result.stderr).decode(errors="replace")[-3000:]
            raise RuntimeError(f"{self.hostname}: remote command exited {result.returncode}\n{detail}")
        return None

    def provision(self, source, *, desktop=False):
        def boot_id():
            if self.process.poll() is not None:
                raise RuntimeError(f"{self.hostname}: QEMU exited {self.process.returncode}")
            return self.ssh("hostname; cat /proc/sys/kernel/random/boot_id", required=False)

        identity = wait_for(self.hostname + " SSH", boot_id, 420)
        hostname, machine_boot = identity.splitlines()
        assert hostname == self.hostname, identity
        interface_command = (
            'for path in /sys/class/net/*/address; do '
            f'if [ "$(cat "$path")" = {self.mac} ]; then basename "$(dirname "$path")"; exit; fi; done; exit 1'
        )
        self.interface = self.ssh(interface_command)
        interface = shlex.quote(self.interface)
        self.ssh(f"sudo ip address add {self.address}/24 dev {interface} && sudo ip link set {interface} up")
        checkout = DESKTOP_APP if desktop else "/tmp/watchdog-source"
        self.ssh(f"mkdir {checkout} && tar xzf - -C {checkout}", source)
        if desktop:
            self.ssh(f"sudo loginctl enable-linger ubuntu && "
                     f"sh {checkout}/deploy/install-user.sh --without-clamav", timeout=180)
        else:
            self.ssh(
                "if ! test -x /usr/sbin/nft; then sudo apt-get -qq update && "
                "sudo apt-get -qy install --no-install-recommends nftables || exit; fi; "
                f"sudo sh {checkout}/deploy/install.sh --without-clamav", timeout=180,
            )
        print(f"Booted {hostname} ({machine_boot})", flush=True)
        return machine_boot

    def put(self, name, data, *, directory=CONFIG, owner="ai-watchdog"):
        path = shlex.quote(f"{directory}/{name}")
        self.ssh(f"sudo install -m 0600 -o {owner} -g {owner} /dev/null {path} && "
                 f"sudo tee {path} >/dev/null", data)

    def set_link(self, up):
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(5)
            client.connect(str(self.directory / "qmp"))
            with client.makefile("rwb") as stream:
                assert "QMP" in json.loads(stream.readline())
                for command in (
                    {"execute": "qmp_capabilities"},
                    {"execute": "set_link", "arguments": {"name": "telemetry", "up": up}},
                ):
                    stream.write(json.dumps(command).encode() + b"\n")
                    stream.flush()
                    result = json.loads(stream.readline())
                    while "event" in result:
                        result = json.loads(stream.readline())
                    assert "return" in result, result

    def diagnostics(self):
        try:
            journal = self.ssh(f"sudo journalctl --no-pager -n 18 -u {MONITOR} -u {COLLECTOR} -u {SENDER}; "
                               f"sudo journalctl --no-pager -n 12 _SYSTEMD_USER_UNIT={USER_COLLECTOR}",
                               required=False, timeout=12)
            if journal:
                print(journal, file=sys.stderr)
        except (OSError, subprocess.TimeoutExpired) as error:
            print(error, file=sys.stderr)
        for name in ("qemu.log", "guest.log"):
            path = self.directory / name
            if path.is_file():
                print(f"{self.hostname} {name}:\n" + "\n".join(
                    path.read_text(errors="replace").splitlines()[-15:]), file=sys.stderr)


def event(endpoint, severity, title):
    script = (
        "import time\nfrom pathlib import Path\nfrom watchdog import store\n"
        "with store.connect(Path('/var/lib/ai-watchdog/monitor.sqlite3')) as db:\n"
        f"    store.event(db, time.time(), {severity!r}, 'two-host-test', {title!r})\n"
    )
    endpoint.ssh(f"cd {APP} && sudo -u ai-watchdog python3 -B -", script.encode())


def heartbeat(endpoint, *, required=True):
    result = endpoint.ssh(f"systemctl show {MONITOR} -p MainPID --value; "
                          "sudo cat /run/ai-watchdog/heartbeat.json", required=required)
    if result:
        pid, payload = result.split("\n", 1)
        assert int(pid) > 0, result
        return pid, json.loads(payload)


def matching(snapshot, section, title):
    return [row for row in snapshot[section] if row["title"] == title]


def verify_outage(collector, endpoint):
    missing_title = f"Endpoint heartbeat missing: {ENDPOINT}"
    recovery_title = f"Endpoint heartbeat recovered: {ENDPOINT}"

    def snapshot():
        result = collector.ssh(f"cd {APP} && sudo -u ai-watchdog python3 -B -m watchdog off-host status")
        state = json.loads(result)
        host, = (row for row in state["endpoints"] if row["name"] == ENDPOINT)
        return state, host

    def delivery(status, title=None):
        state, host = snapshot()
        if host["status"] == status and (title is None or matching(state, "events", title)):
            return state, host

    def carrier(up):
        return endpoint.ssh(f"cat /sys/class/net/{shlex.quote(endpoint.interface)}/carrier") == str(int(up))

    before, host = wait_for("scheduled high-severity report", lambda: delivery("reporting", HIGH), 75)
    high, = matching(before, "events", HIGH)
    assert high["severity"] == "high" and high["endpoint"] == ENDPOINT, high
    assert not matching(before, "events", MEDIUM)
    last_heartbeat = host["last_heartbeat"]
    monitor_pid, initial_heartbeat = heartbeat(endpoint)
    print("High-severity event arrived over the private telemetry link.", flush=True)

    endpoint.set_link(False)
    wait_for("telemetry carrier loss", lambda: carrier(False), 10)
    endpoint.ssh(f"if timeout 4 openssl s_client -connect {COLLECTOR_IP}:9443 </dev/null >/dev/null 2>&1; "
                 "then exit 1; fi")
    event(endpoint, "critical", CRITICAL)
    print("Telemetry link disconnected. The endpoint monitor remains active.", flush=True)

    offline, host = wait_for("collector silence alert", lambda: delivery("silent"), SILENCE_SECONDS + 35)
    missing, = matching(offline, "alerts", missing_title)
    delay = missing["at"] - last_heartbeat
    assert missing["severity"] == "high" and delay >= SILENCE_SECONDS, missing
    assert host["last_heartbeat"] == last_heartbeat and not matching(offline, "events", CRITICAL), host
    assert not matching(offline, "alerts", recovery_title)
    pid, current = heartbeat(endpoint)
    assert pid == monitor_pid and current["boot_id"] == initial_heartbeat["boot_id"], (pid, current)
    assert current["at"] > initial_heartbeat["at"], current
    time.sleep(6)  # Span another collector silence check to catch duplicate alerts.
    assert len(matching(snapshot()[0], "alerts", missing_title)) == 1
    print(f"Collector recorded one silence alert {delay:.1f}s after the last heartbeat.", flush=True)

    endpoint.set_link(True)
    wait_for("telemetry carrier restoration", lambda: carrier(True), 10)
    recovered, host = wait_for("recovery and queued critical event", lambda: delivery("reporting", CRITICAL), 75)
    recovery, = matching(recovered, "alerts", recovery_title)
    queued, = matching(recovered, "events", CRITICAL)
    assert recovery["severity"] == "info" and recovery["at"] > missing["at"], recovery
    assert queued["severity"] == "critical" and queued["endpoint"] == ENDPOINT, queued
    assert host["last_heartbeat"] > last_heartbeat and heartbeat(endpoint)[0] == monitor_pid, host
    assert len(matching(recovered, "events", HIGH)) == 1 and not matching(recovered, "events", MEDIUM)
    assert len(matching(recovered, "alerts", missing_title)) == 1
    print("Collector recorded recovery and accepted the queued critical event exactly once.", flush=True)


def retry_export(endpoint, event_id):
    # Retry an acknowledged event using its existing export ID.
    replay = """
from pathlib import Path
import sys
from watchdog import store
with store.connect(Path('/var/lib/ai-watchdog/monitor.sqlite3')) as db:
    result = db.execute('UPDATE offhost_delivery SET delivered=0 WHERE export_id=? AND delivered=1', (sys.argv[1],))
    assert result.rowcount == 1
"""
    endpoint.ssh(f"cd {APP} && sudo -u ai-watchdog python3 -B - {shlex.quote(event_id)}", replay.encode())


def verify_collector_recovery(collector, endpoint):
    def preview():
        return json.loads(endpoint.ssh(f"cd {APP} && sudo -u ai-watchdog python3 -B -m watchdog off-host "
                                       f"enrollment-preview --settings {CONFIG}/off-host-sender.json"))

    def snapshot():
        return json.loads(collector.ssh(f"cd {APP} && sudo -u ai-watchdog python3 -B -m watchdog off-host status"))

    def replay_watermark():
        read = """
from pathlib import Path
from watchdog import collector, store
with store.connect(Path('/var/lib/ai-watchdog-collector') / collector.STATE_NAME, read_only=True) as db:
    print(db.execute('SELECT last_sent FROM endpoints').fetchone()[0])
"""
        return int(collector.ssh(f"cd {APP} && sudo -u ai-watchdog python3 -B -", read.encode()))

    wait_for("initial new-only enrollment", lambda: not preview()["enrollment_required"], 75)
    event(endpoint, "high", HIGH)
    verify_outage(collector, endpoint)
    wait_for("outage delivery acknowledgment", lambda: preview()["pending_events"] == 0, 30)
    endpoint.ssh(f"sudo systemctl stop {TIMER} {SENDER}")
    before = snapshot()
    watermark = replay_watermark()
    assert not matching(before, "events", RETAINED)
    saved, = matching(before, "events", HIGH)
    host, = before["endpoints"]

    backup_root = "/var/lib/watchdog-smoke-backups"
    backup = f"{backup_root}/snapshot"
    command = f"cd {APP} && sudo -u ai-watchdog python3 -B -m watchdog off-host"
    collector.ssh(f"sudo install -d -m 0700 -o ai-watchdog -g ai-watchdog {backup_root}")
    service_identity = f"systemctl show {COLLECTOR} -p MainPID -p InvocationID"
    pid = collector.ssh(f"systemctl is-active --quiet {COLLECTOR} && {service_identity}")
    collector.ssh(f"{command} backup-collector --backup-directory {backup}")
    collector.ssh(f"{command} verify-collector-backup --backup-directory {backup}")
    assert collector.ssh(f"systemctl is-active --quiet {COLLECTOR} && {service_identity}") == pid
    print("Verified a snapshot while the collector service stayed online.", flush=True)

    collector.ssh(f"sudo systemctl stop {COLLECTOR} && "
                  f"sudo mv {COLLECTOR_STATE} {backup_root}/original && "
                  f"sudo install -d -m 0700 -o ai-watchdog -g ai-watchdog {COLLECTOR_STATE}")
    collector.ssh(f"{command} restore-collector --backup-directory {backup}")
    assert snapshot() == before and replay_watermark() == watermark
    enrollment = preview()
    assert enrollment["history"] == "new-only" and not enrollment["enrollment_required"]
    event(endpoint, "critical", RECOVERY_QUEUED)
    retry_export(endpoint, saved["event_id"])
    assert preview()["pending_events"] == 2
    collector.ssh(f"sudo systemctl start {COLLECTOR}")
    endpoint.ssh(f"sudo systemctl start {TIMER}")

    def recovered():
        state = snapshot()
        current, = state["endpoints"]
        if (current["status"] == "reporting" and current["last_heartbeat"] > host["last_heartbeat"]
                and preview()["pending_events"] == 0):
            return state, current

    state, current = wait_for("fresh heartbeat and restored collector queue", recovered, 75)
    assert current["enrolled_at"] == host["enrolled_at"]
    assert matching(state, "events", HIGH) == [saved]
    assert len(matching(state, "events", RECOVERY_QUEUED)) == 1
    assert not matching(state, "events", RETAINED)
    assert all(alert in state["alerts"] for alert in before["alerts"])
    assert collector.ssh(f"systemctl show {TIMER} -p ActiveState --value") == "inactive"
    print("Restored event and alert history, enrollment, and replay state. A fresh heartbeat arrived, "
          "the queue drained, and the retried event retained one stored copy.", flush=True)


def persist_wire(guest):
    netplan = (f"network:\n  version: 2\n  ethernets:\n    watchdog-telemetry:\n"
               f"      match:\n        macaddress: '{guest.mac}'\n"
               f"      addresses: [{guest.address}/24]\n      optional: true\n")
    guest.ssh("sudo install -m 0600 /dev/null /etc/netplan/90-watchdog-cutover.yaml && "
              "sudo tee /etc/netplan/90-watchdog-cutover.yaml >/dev/null && sudo netplan generate", netplan.encode())


def prepare_cutover(collector, endpoint):
    for guest, group in ((collector, "ubuntu"), (endpoint, "ai-watchdog")):
        guest.ssh(f"sudo install -d -m 0750 -o root -g {group} {CUTOVER}")
        persist_wire(guest)
    collector.ssh(f"sudo install -d -m 0700 -o ubuntu -g ubuntu {CUTOVER}/state")
    endpoint.ssh(f"sudo cp -r {APP}/watchdog {CUTOVER}/watchdog")
    for guest, unit, role, options in (
        (collector, COLLECTOR, "collector", f"serve --directory {CUTOVER}/state"), (endpoint, SENDER, "sender", "send"),
    ):
        settings = f"{CUTOVER}/off-host-{role}.json"
        override = (f"[Unit]\nConditionPathExists=\nConditionPathExists={settings}\n"
                    f"[Service]\nWorkingDirectory={CUTOVER if role == 'sender' else APP}\nExecStart=\n"
                    f"ExecStart=/usr/bin/python3 -B -m watchdog off-host {options} --settings {settings}\n")
        if role == "collector":
            override += f"User=ubuntu\nGroup=ubuntu\nReadWritePaths={CUTOVER}/state\n"
        path = f"/run/systemd/system/{unit}.d"
        guest.ssh(f"sudo mkdir -p {path} && sudo tee {path}/90-cutover.conf >/dev/null && sudo systemctl daemon-reload",
                  override.encode())


def reboot_identity(guest, before):
    def changed():
        if guest.process.poll() is not None:
            raise RuntimeError(f"{guest.hostname}: QEMU stopped during reboot")
        boot = guest.ssh("cat /proc/sys/kernel/random/boot_id", required=False)
        return boot if boot and boot != before else None

    return wait_for(f"new boot on {guest.hostname}", changed, 245)


def tls_ready(endpoint, settings_dir):
    return endpoint.ssh(
        f"timeout 4 sudo -u ai-watchdog openssl s_client -brief -verify_return_error "
        f"-verify_ip {COLLECTOR_IP} -CAfile {settings_dir}/certificate.pem "
        f"-connect {COLLECTOR_IP}:9443 </dev/null 2>&1", required=False,
    )


def desktop_backup_status(collector):
    return json.loads(collector.ssh(f"cd {DESKTOP_APP} && python3 -B -m watchdog off-host "
                                    f"collector-backup-status --backup-directory {DESKTOP_BACKUPS}"))


def arm_desktop_backup_catchup(collector):
    assert collector.ssh(f"systemctl --user is-enabled {USER_BACKUP_TIMER} || :") == "linked"
    assert collector.ssh(f"systemctl --user is-active {USER_BACKUP_TIMER} || :") == "inactive"
    invocation = collector.ssh(f"systemctl --user show {USER_COLLECTOR} -p InvocationID --value")
    collector.ssh(f"systemctl --user start {USER_BACKUP}")
    first = desktop_backup_status(collector)
    assert first["last_snapshot"] and first["last_error"] is None

    dropin = f"~/.config/systemd/user/{USER_BACKUP}.d"
    collector.ssh(f"mkdir -p {dropin}")
    backup_command = "/usr/bin/python3 -B -m watchdog off-host run-collector-backup"

    def override_source(source):
        override = (f"[Service]\nExecStart=\nExecStart={backup_command} --directory {source} "
                    f"--backup-directory {DESKTOP_BACKUPS} --keep 1\n")
        collector.ssh(f"cat > {dropin}/test.conf && systemctl --user daemon-reload", override.encode())

    override_source("/nonexistent-collector")
    collector.ssh(f"if systemctl --user start {USER_BACKUP}; then exit 1; fi")
    assert collector.ssh(f"systemctl --user show {USER_BACKUP} -p Result --value") == "exit-code"
    failed = desktop_backup_status(collector)
    assert failed["last_error"] and failed["last_success_at"] == first["last_success_at"]
    assert failed["last_snapshot"] == first["last_snapshot"]
    collector.ssh(f"cd {DESKTOP_APP} && python3 -B -m watchdog off-host verify-collector-backup "
                  f"--backup-directory {DESKTOP_BACKUPS}/{shlex.quote(first['last_snapshot'])}")
    override_source(DESKTOP_COLLECTOR_STATE)
    assert collector.ssh(f"systemctl --user show {USER_COLLECTOR} -p InvocationID --value") == invocation
    # Seed a missed daily run, then let the installed persistent timer activate at boot.
    collector.ssh(f"systemctl --user enable {USER_BACKUP_TIMER} && "
                  f"mkdir -p ~/.local/share/systemd/timers && "
                  f"touch -d '2 days ago' ~/.local/share/systemd/timers/stamp-{USER_BACKUP_TIMER}")
    assert collector.ssh(f"systemctl --user show {USER_BACKUP_TIMER} -p Persistent --value") == "yes"
    print("The installed backup service verified an online snapshot and reported a failed run without rotating it.",
          flush=True)
    return first["last_snapshot"]


def verify_desktop_backup_catchup(collector, first, saved, enrollment_at):
    def catchup():
        status = desktop_backup_status(collector)
        if (status["last_snapshot"] != first and status["last_error"] is None
                and collector.ssh(f"systemctl --user is-active {USER_BACKUP} || :") == "inactive"):
            return status

    status = wait_for("persistent backup timer catching up after reboot", catchup, 120)
    backup = f"{DESKTOP_BACKUPS}/{shlex.quote(status['last_snapshot'])}"
    collector.ssh(f"systemctl --user is-active --quiet {USER_BACKUP_TIMER} && "
                  f"test ! -e {DESKTOP_BACKUPS}/{shlex.quote(first)} && "
                  f"test $(find {DESKTOP_BACKUPS} -mindepth 1 -maxdepth 1 -type d -name 'collector-*' | wc -l) -eq 1")
    command = f"cd {DESKTOP_APP} && python3 -B -m watchdog off-host"
    restored = collector.ssh(f"{command} verify-collector-backup --backup-directory {backup} >/dev/null && "
                             f"restore=$(mktemp -d) && python3 -B -m watchdog off-host restore-collector "
                             f'--directory "$restore" --backup-directory {backup} >/dev/null && '
                             'python3 -B -m watchdog off-host status --directory "$restore"')
    state = json.loads(restored)
    host, = state["endpoints"]
    assert host["enrolled_at"] == enrollment_at
    assert matching(state, "events", HIGH) == [saved]
    print("The timer caught up after reboot, rotated the prior backup, and restored collector history in isolation.",
          flush=True)


def verify_desktop_collector(collector, endpoint, collector_boot):
    def preview():
        return json.loads(endpoint.ssh(f"cd {APP} && sudo -u ai-watchdog python3 -B -m watchdog off-host "
                                       f"enrollment-preview --settings {CONFIG}/off-host-sender.json"))

    def reported(title):
        state = json.loads(collector.ssh(f"cd {DESKTOP_APP} && python3 -B -m watchdog off-host status "
                                         f"--directory {DESKTOP_COLLECTOR_STATE}"))
        host, = state["endpoints"]
        evidence = matching(state, "events", title)
        if evidence and host["status"] == "reporting" and preview()["pending_events"] == 0:
            assert len(evidence) == 1 and not matching(state, "events", RETAINED)
            return state, host

    wait_for("desktop collector's initial new-only enrollment", lambda: not preview()["enrollment_required"], 75)
    event(endpoint, "high", HIGH)
    before, original = wait_for("event delivered to the desktop user service", lambda: reported(HIGH), 75)
    saved, = matching(before, "events", HIGH)
    assert collector.ssh(f"stat -c '%a:%U' {DESKTOP_COLLECTOR_STATE} "
                         f"{DESKTOP_COLLECTOR_STATE}/telemetry.sqlite3") == "700:ubuntu\n600:ubuntu"
    print("The installed desktop user service accepted telemetry and stored it privately.", flush=True)

    first_backup = arm_desktop_backup_catchup(collector)
    endpoint.ssh(f"sudo systemctl stop {TIMER} {SENDER}")
    collector.ssh("sudo systemd-run --quiet --on-active=3s /usr/bin/systemctl reboot")
    wait_for("desktop guest listener going offline", lambda: not tls_ready(endpoint, CONFIG), 75)
    event(endpoint, "critical", CRITICAL)
    assert preview()["pending_events"] == 1
    # Probe from the second guest before opening a new SSH session on the desktop.
    wait_for("desktop collector listening after boot without a login", lambda: tls_ready(endpoint, CONFIG), 245)
    reboot_identity(collector, collector_boot)
    collector.ssh(f"systemctl --user is-active --quiet {USER_COLLECTOR} && "
                  f"systemctl --user is-enabled --quiet {USER_COLLECTOR}")
    assert collector.ssh(f"systemctl --user is-active {USER_SENDER_TIMER} || :") == "inactive"
    assert collector.ssh(f"systemctl --user is-enabled {USER_SENDER_TIMER} || :") == "linked"
    assert collector.ssh(f"systemctl is-active {COLLECTOR} || :") == "inactive"
    enrollment = preview()
    assert enrollment["history"] == "new-only" and not enrollment["enrollment_required"]
    endpoint.ssh(f"sudo systemctl start {TIMER}")
    after, current = wait_for("queued event and fresh heartbeat after desktop reboot",
                              lambda: reported(CRITICAL), 75)
    assert current["enrolled_at"] == original["enrolled_at"]
    assert current["last_heartbeat"] > original["last_heartbeat"]
    assert matching(after, "events", HIGH) == [saved]
    verify_desktop_backup_catchup(collector, first_backup, saved, original["enrolled_at"])
    print("The desktop collector started before login and retained history. A fresh heartbeat arrived, "
          "the queued event arrived once, and the desktop sender stayed inactive.", flush=True)


def verify_cutover(collector, endpoint, collector_boot, endpoint_boot):
    def snapshot(directory):
        user = "ubuntu" if directory == f"{CUTOVER}/state" else "ai-watchdog"
        state = json.loads(collector.ssh(f"cd {APP} && sudo -u {user} python3 -B -m watchdog off-host status "
                                         f"--directory {directory}"))
        host, = state["endpoints"]
        return state, host

    def preview(settings):
        return json.loads(endpoint.ssh(f"cd {APP} && sudo -u ai-watchdog python3 -B -m watchdog "
                                       f"off-host enrollment-preview --settings {settings}"))

    wait_for("initial new-only enrollment", lambda: not preview(f"{CUTOVER}/off-host-sender.json")[
        "enrollment_required"], 75)
    event(endpoint, "high", HIGH)

    def saved_event():
        state, host = snapshot(f"{CUTOVER}/state")
        fixtures = matching(state, "events", HIGH)
        if host["status"] == "reporting" and fixtures:
            assert len(fixtures) == 1 and not matching(state, "events", RETAINED)
            return fixtures[0], host

    saved, original_host = wait_for("event after new-only enrollment", saved_event, 75)
    print("Runtime sender enrolled new-only and the collector recorded a new event.", flush=True)
    endpoint.ssh(f"sudo systemctl stop {TIMER} {SENDER}")
    collector.ssh(f"sudo systemctl stop {COLLECTOR} && "
                  f"sudo install -d -m 0700 -o ai-watchdog -g ai-watchdog {COLLECTOR_STATE} && "
                  f"cd {APP} && sudo python3 -B -m watchdog off-host migrate-collector --from-directory {CUTOVER}/state")
    migrated, host = snapshot(COLLECTOR_STATE)
    assert matching(migrated, "events", HIGH) == [saved] and host == original_host

    for guest, unit, role, files in (
        (collector, COLLECTOR, "collector", "certificate.pem peer.key tls.key"),
        (endpoint, SENDER, "sender", "certificate.pem peer.key"),
    ):
        config_files = " ".join(f"{CUTOVER}/{name}" for name in (f"off-host-{role}.json", *files.split()))
        guest.ssh(f"sudo install -m 0600 -o ai-watchdog -g ai-watchdog {config_files} {CONFIG}/ && "
                  f"sudo rm /run/systemd/system/{unit}.d/90-cutover.conf && sudo systemctl daemon-reload")
    assert not preview(f"{CONFIG}/off-host-sender.json")["enrollment_required"]
    event(endpoint, "critical", CRITICAL)
    retry_export(endpoint, saved["event_id"])
    collector.ssh(f"sudo systemctl enable {COLLECTOR}")
    endpoint.ssh(f"sudo systemctl enable {MONITOR} {TIMER}")
    for guest in (collector, endpoint):
        guest.ssh("sudo systemctl reboot", required=False)
    reboot_identity(collector, collector_boot)
    new_endpoint_boot = reboot_identity(endpoint, endpoint_boot)
    for guest, unit in ((collector, COLLECTOR), (endpoint, TIMER)):
        wait_for(f"{guest.hostname} persistent service", lambda: guest.ssh(
            f"systemctl is-active {unit}", required=False) == "active", 60)
        guest.ssh(f"test ! -e {CUTOVER}")

    def delivered():
        state, current = snapshot(COLLECTOR_STATE)
        if current["status"] == "reporting" and matching(state, "events", CRITICAL):
            return state, current

    state, current = wait_for("persistent queued-event delivery", delivered, 110)
    assert current["boot_id"] == new_endpoint_boot and current["last_heartbeat"] > original_host["last_heartbeat"]
    assert current["enrolled_at"] == original_host["enrolled_at"]
    assert matching(state, "events", HIGH) == [saved]
    assert len(matching(state, "events", CRITICAL)) == 1 and not matching(state, "events", RETAINED)
    assert not preview(f"{CONFIG}/off-host-sender.json")["enrollment_required"]
    wait_for("persistent sender queue to drain", lambda: json.loads(endpoint.ssh(
        f"cd {APP} && sudo -u ai-watchdog python3 -B -m watchdog off-host sender-status"))["pending_events"] == 0, 75)
    assert collector.ssh(f"systemctl show {TIMER} -p ActiveState --value") == "inactive"
    print("Both guests rebooted. Persistent services preserved history and enrollment, accepted queued evidence, "
          "and deduplicated the prior export.", flush=True)


def smoke(image, work, *, persistent_cutover=False, collector_recovery=False, desktop_collector=False):
    new_only = persistent_cutover or collector_recovery or desktop_collector
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", work / "guest-key"], check=True)
    source = subprocess.check_output(
        ["tar", "--exclude=__pycache__", "-czf", "-", "-C", REPO, "LICENSE", "deploy", "watchdog"]
    )
    collector_port, endpoint_port, wire_port = local_ports()
    collector = Guest(work, "collector", collector_port, "52:54:00:ae:91:01", COLLECTOR_IP)
    endpoint = Guest(work, "endpoint", endpoint_port, "52:54:00:ae:91:02", ENDPOINT_IP)
    with ExitStack() as stack:
        try:
            # The second NICs share an isolated wire. The first NICs keep SSH out of the test path.
            collector.start(image, f"listen=127.0.0.1:{wire_port}", stack,
                            reboot=persistent_cutover or desktop_collector)
            wait_for("collector QEMU control socket", lambda: (collector.directory / "qmp").exists(), 10)
            endpoint.start(image, f"connect=127.0.0.1:{wire_port}", stack, reboot=persistent_cutover)
            collector_boot = collector.provision(source, desktop=desktop_collector)
            endpoint_boot = endpoint.provision(source)
            assert collector_boot != endpoint_boot, "Guests must boot independently"
            settings_dir = CUTOVER if persistent_cutover else CONFIG
            collector_settings = DESKTOP_SETTINGS if desktop_collector else settings_dir
            collector_owner = "ubuntu" if desktop_collector else "ai-watchdog"
            if persistent_cutover:
                prepare_cutover(collector, endpoint)
            if desktop_collector:
                persist_wire(collector)
                assert collector.ssh(f"readlink -f ~/.config/systemd/user/{USER_COLLECTOR}") == (
                    f"{DESKTOP_SETTINGS}/{USER_COLLECTOR}"
                )
                collector.ssh(f"systemctl --user start {USER_COLLECTOR}")
                assert collector.ssh(f"systemctl --user is-active {USER_COLLECTOR} || :") == "inactive"

            cert, key = work / "certificate.pem", work / "tls.key"
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", "/CN=Watchdog two-host smoke", "-addext", f"subjectAltName=IP:{COLLECTOR_IP}",
                "-keyout", key, "-out", cert,
            ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            credential = secrets.token_hex(32).encode()
            endpoint.put("peer.key", credential, directory=settings_dir)
            endpoint.put("certificate.pem", cert.read_bytes(), directory=settings_dir)
            collector.put("peer.key", credential, directory=collector_settings, owner=collector_owner)
            collector.put("certificate.pem", cert.read_bytes(), directory=collector_settings, owner=collector_owner)
            collector.put("tls.key", key.read_bytes(), directory=collector_settings, owner=collector_owner)
            collector.put("off-host-collector.json", json.dumps({
                "listen": COLLECTOR_IP, "port": 9443, "certificate": "certificate.pem", "private_key": "tls.key",
                "endpoints": {ENDPOINT: "peer.key"}, "silence_seconds": SILENCE_SECONDS,
            }).encode(), directory=collector_settings, owner=collector_owner)
            endpoint.put("off-host-sender.json", json.dumps({
                "endpoint": ENDPOINT, "url": f"https://{COLLECTOR_IP}:9443", "key_file": "peer.key",
                "ca_file": "certificate.pem", "history": "new-only" if new_only else "backfill",
            }).encode(), directory=settings_dir)
            if persistent_cutover:
                collector.ssh(f"sudo chown ubuntu:ubuntu {CUTOVER}/off-host-collector.json {CUTOVER}/certificate.pem "
                              f"{CUTOVER}/tls.key {CUTOVER}/peer.key")

            endpoint.ssh(f"sudo systemctl start {MONITOR}")
            wait_for("endpoint monitor heartbeat", lambda: heartbeat(endpoint, required=False), 45)
            event(endpoint, "high", RETAINED if new_only else HIGH)
            event(endpoint, "medium", MEDIUM)
            if desktop_collector:
                assert collector.ssh(f"systemctl --user is-enabled {USER_COLLECTOR} || :") == "linked"
                assert collector.ssh(f"systemctl --user is-active {USER_COLLECTOR} || :") == "inactive"
                collector.ssh(f"systemctl --user enable --now {USER_COLLECTOR}")
            else:
                collector.ssh(f"sudo systemctl start {COLLECTOR}")
            wait_for("collector TLS listener", lambda: tls_ready(endpoint, settings_dir), 45)
            endpoint.ssh(f"sudo systemctl start {TIMER}")
            if persistent_cutover:
                verify_cutover(collector, endpoint, collector_boot, endpoint_boot)
            elif collector_recovery:
                verify_collector_recovery(collector, endpoint)
            elif desktop_collector:
                verify_desktop_collector(collector, endpoint, collector_boot)
            else:
                verify_outage(collector, endpoint)
        except Exception:
            for guest in (collector, endpoint):
                guest.diagnostics()
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path, help="Verified Ubuntu 24.04 cloud image")
    scenario = parser.add_mutually_exclusive_group()
    scenario.add_argument("--persistent-cutover", action="store_true", help="Verify persistent migration and reboot both guests")
    scenario.add_argument("--collector-recovery", action="store_true", help="Verify online backup and recovery to a fresh collector")
    scenario.add_argument("--desktop-collector", action="store_true", help="Verify the installed desktop collector across reboot")
    args = parser.parse_args()
    image = args.image.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="watchdog-offhost-") as directory:
        smoke(image, Path(directory), persistent_cutover=args.persistent_cutover,
              collector_recovery=args.collector_recovery, desktop_collector=args.desktop_collector)
    if args.persistent_cutover:
        print("WATCHDOG_OFFHOST_CUTOVER_PASS")
    elif args.collector_recovery:
        print("WATCHDOG_OFFHOST_COLLECTOR_RECOVERY_PASS")
    elif args.desktop_collector:
        print("WATCHDOG_OFFHOST_DESKTOP_COLLECTOR_PASS")
    else:
        print("WATCHDOG_OFFHOST_TWO_HOST_PASS")


if __name__ == "__main__":
    main()
