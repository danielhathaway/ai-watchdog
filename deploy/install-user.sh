#!/bin/sh
set -eu
if [ "$(id -u)" -eq 0 ]; then
    echo "Run this installer as the desktop user." >&2
    exit 1
fi
source_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
case "$source_dir" in
    *[!a-zA-Z0-9_./-]*)
        echo "The checkout path must use letters, numbers, slashes, periods, underscores, and hyphens." >&2
        exit 1
        ;;
esac
sh "$source_dir/deploy/install-clamav.sh" "$@"
umask 077
state_dir="$source_dir/.watchdog"
mkdir -p "$state_dir"
if [ ! -e "$state_dir/config.json" ]; then
    install -m 0600 "$source_dir/deploy/config.json" "$state_dir/config.json"
fi

cat > "$state_dir/ai-watchdog-observe.service" <<UNIT
[Unit]
Description=AI Watchdog live observe-only monitor
Wants=ai-watchdog-observe-vulnerability-refresh.timer ai-watchdog-observe-userspace.timer

[Service]
WorkingDirectory=$source_dir
ExecStart=/usr/bin/python3 -B -m watchdog --config $state_dir/config.json observe --directory $state_dir
Restart=on-failure
RestartSec=2
NoNewPrivileges=yes
UMask=0077

[Install]
WantedBy=default.target
UNIT

cat > "$state_dir/ai-watchdog-observe-supervisor.service" <<UNIT
[Unit]
Description=AI Watchdog observe-only heartbeat supervisor
Wants=ai-watchdog-observe.service
After=ai-watchdog-observe.service

[Service]
Type=notify
NotifyAccess=main
WatchdogSec=90s
WorkingDirectory=$source_dir
ExecStart=/usr/bin/python3 -B -m watchdog --config $state_dir/config.json observe-supervisor --directory $state_dir
Restart=on-failure
RestartSec=2
NoNewPrivileges=yes
UMask=0077

[Install]
WantedBy=default.target
UNIT

cat > "$state_dir/ai-watchdog-observe-vulnerability-refresh.service" <<UNIT
[Unit]
Description=Refresh AI Watchdog user vulnerability advisories
PartOf=ai-watchdog-observe.service
After=ai-watchdog-observe.service

[Service]
Type=oneshot
WorkingDirectory=$source_dir
ExecStart=/usr/bin/python3 -B -m watchdog vulnerabilities --directory $state_dir refresh
TimeoutStartSec=20min
MemoryHigh=192M
MemoryMax=384M
Nice=10
NoNewPrivileges=yes
UMask=0077
UNIT

sed 's/PartOf=ai-watchdog.service/PartOf=ai-watchdog-observe.service/' \
    "$source_dir/deploy/ai-watchdog-vulnerability-refresh.timer" \
    > "$state_dir/ai-watchdog-observe-vulnerability-refresh.timer"
cat > "$state_dir/ai-watchdog-observe-userspace.service" <<UNIT
[Unit]
Description=Verify installed userspace fixes in visible services
PartOf=ai-watchdog-observe.service
After=ai-watchdog-observe.service

[Service]
Type=oneshot
WorkingDirectory=$source_dir
ExecStart=/usr/bin/python3 -B -m watchdog vulnerabilities --directory $state_dir verify-userspace
TimeoutStartSec=90s
MemoryMax=256M
Nice=10
NoNewPrivileges=yes
UMask=0077
UNIT
sed 's/PartOf=ai-watchdog.service/PartOf=ai-watchdog-observe.service/' \
    "$source_dir/deploy/ai-watchdog-userspace.timer" \
    > "$state_dir/ai-watchdog-observe-userspace.timer"
cat > "$state_dir/ai-watchdog-observe-offhost-sender.service" <<UNIT
[Unit]
Description=Send AI Watchdog user events and endpoint heartbeat
After=ai-watchdog-observe.service
ConditionPathExists=$state_dir/off-host-sender.json

[Service]
Type=oneshot
WorkingDirectory=$source_dir
ExecStart=/usr/bin/python3 -B -m watchdog --config $state_dir/config.json off-host send --settings $state_dir/off-host-sender.json --directory $state_dir
TimeoutStartSec=30s
MemoryMax=128M
NoNewPrivileges=yes
UMask=0077
UNIT
install -m 0600 "$source_dir/deploy/ai-watchdog-offhost-sender.timer" \
    "$state_dir/ai-watchdog-observe-offhost-sender.timer"
cat > "$state_dir/ai-watchdog-observe-collector.service" <<UNIT
[Unit]
Description=Collect AI Watchdog off-host evidence as the desktop user
ConditionPathExists=$state_dir/off-host-collector.json
StartLimitIntervalSec=0

[Service]
WorkingDirectory=$source_dir
ExecStart=/usr/bin/python3 -B -m watchdog off-host serve --directory \${STATE_DIRECTORY} --settings $state_dir/off-host-collector.json
Restart=on-failure
RestartSec=5s
StateDirectory=ai-watchdog-collector
StateDirectoryMode=0700
UMask=0077
NoNewPrivileges=yes
MemoryMax=256M

[Install]
WantedBy=default.target
UNIT
cat > "$state_dir/ai-watchdog-observe-collector-backup.service" <<UNIT
[Unit]
Description=Create and rotate verified AI Watchdog collector backups
After=ai-watchdog-observe-collector.service

[Service]
Type=oneshot
WorkingDirectory=$source_dir
ExecStart=/usr/bin/python3 -B -m watchdog off-host run-collector-backup --directory %S/ai-watchdog-collector --backup-directory \${STATE_DIRECTORY}
StateDirectory=ai-watchdog-collector-scheduled-backups
StateDirectoryMode=0700
UMask=0077
NoNewPrivileges=yes
TimeoutStartSec=5min
UNIT
cat > "$state_dir/ai-watchdog-observe-collector-backup.timer" <<UNIT
[Unit]
Description=Back up the AI Watchdog collector daily

[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
UNIT
cat > "$state_dir/ai-watchdog-observe-collector-upload.service" <<UNIT
[Unit]
Description=Publish a verified encrypted AI Watchdog collector backup
After=ai-watchdog-observe-collector.service
ConditionPathExists=%E/ai-watchdog/collector-upload.json

[Service]
Type=oneshot
WorkingDirectory=$source_dir
ExecStart=/usr/bin/python3 -B -m watchdog backups publish --job %E/ai-watchdog/collector-upload.json --collector-directory %S/ai-watchdog-collector
ExecStopPost=/usr/bin/python3 -B -m watchdog backup-result upload --collector-state-directory \${STATE_DIRECTORY}
StateDirectory=ai-watchdog-collector-upload
StateDirectoryMode=0700
TimeoutStartSec=45min
UMask=0077
NoNewPrivileges=yes
UNIT
install -m 0600 "$source_dir/deploy/ai-watchdog-backup-upload.timer" \
    "$state_dir/ai-watchdog-observe-collector-upload.timer"
cat > "$state_dir/ai-watchdog-observe-collector-drill.service" <<UNIT
[Unit]
Description=Run an isolated AI Watchdog collector restore drill
ConditionPathExists=%E/ai-watchdog/collector-drill.json

[Service]
Type=oneshot
WorkingDirectory=$source_dir
ExecStart=/usr/bin/python3 -B -m watchdog backups drill --collector --job %E/ai-watchdog/collector-drill.json
ExecStopPost=/usr/bin/python3 -B -m watchdog backup-result drill --collector-state-directory \${STATE_DIRECTORY}
StateDirectory=ai-watchdog-collector-drill
StateDirectoryMode=0700
TimeoutStartSec=30min
UMask=0077
NoNewPrivileges=yes
UNIT
install -m 0600 "$source_dir/deploy/ai-watchdog-backup-drill.timer" \
    "$state_dir/ai-watchdog-observe-collector-drill.timer"
systemctl --user link \
    "$state_dir/ai-watchdog-observe-vulnerability-refresh.service" \
    "$state_dir/ai-watchdog-observe-vulnerability-refresh.timer" \
    "$state_dir/ai-watchdog-observe-userspace.service" \
    "$state_dir/ai-watchdog-observe-userspace.timer" \
    "$state_dir/ai-watchdog-observe-offhost-sender.service" \
    "$state_dir/ai-watchdog-observe-offhost-sender.timer" \
    "$state_dir/ai-watchdog-observe-collector.service" \
    "$state_dir/ai-watchdog-observe-collector-backup.service" \
    "$state_dir/ai-watchdog-observe-collector-backup.timer" \
    "$state_dir/ai-watchdog-observe-collector-upload.service" \
    "$state_dir/ai-watchdog-observe-collector-upload.timer" \
    "$state_dir/ai-watchdog-observe-collector-drill.service" \
    "$state_dir/ai-watchdog-observe-collector-drill.timer"

systemctl --user enable --now \
    "$state_dir/ai-watchdog-observe.service" \
    "$state_dir/ai-watchdog-observe-supervisor.service"
systemctl --user start ai-watchdog-observe-vulnerability-refresh.timer ai-watchdog-observe-userspace.timer
