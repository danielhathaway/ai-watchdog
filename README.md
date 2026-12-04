# AI Watchdog

AI Watchdog is a local Linux endpoint monitor with a browser dashboard, on-device anomaly detection, and an independent process that can quarantine traffic or disconnect the host. Live deployments start in observe-only mode.

## License

AI Watchdog is licensed under the [GNU General Public License version 3 only](LICENSE), except for the optional [UDP tracing script](deploy/udp/udp.bt), which is licensed under the [GNU General Public License version 2 only](deploy/udp/COPYING).

## Try the dashboard

Run from this directory with Python 3.10 or newer:

```sh
python3 -m watchdog demo
```

Open [127.0.0.1:8765](http://127.0.0.1:8765). The demo uses synthetic data in a temporary database. **Run AI check** refreshes the assessment and records it in Activity. Devices shows remembered neighbors. Sensors shows source availability and current firewall blocks.

## Install for your Linux user account

Use this option for live observation under your own account. It requires an active systemd user manager and uses sensors available to the logged-in account. On APT-based hosts the installer may prompt for administrator access to set up ClamAV. Use `./deploy/install-user.sh --without-clamav` for an installation without administrator access.

```sh
./deploy/install-user.sh
cat .watchdog/token
```

Open [127.0.0.1:8765](http://127.0.0.1:8765) and enter the token. The installer enables the monitor and a separate heartbeat supervisor in the user service manager. Both run as your account. This installation always runs in observe-only mode and records events and local configuration in the checkout's private `.watchdog` directory. Keep the checkout at its installed path. The initial integrity baseline reflects the local files at first start.

```sh
systemctl --user status ai-watchdog-observe.service ai-watchdog-observe-supervisor.service
```

Use the system-wide installation below for enforcement or monitoring independently of the user session.

## Install on a Linux host

Use a Linux host with systemd, journald, iproute2, nftables with `destroy table` and timed set-element support, and a local management console. The installer copies the service code and configuration with root ownership. It does not start the services. Review the configuration in `/etc/ai-watchdog/config.json` before starting.

```sh
sudo ./deploy/install.sh
cd /opt/ai-watchdog
sudo python3 -B -m watchdog baseline
sudo systemctl enable --now ai-watchdog-response.service
sudo cat /var/lib/ai-watchdog/token
```

The response service starts the monitor. Open [127.0.0.1:8765](http://127.0.0.1:8765) from the monitored machine and enter the token. Use the numeric loopback address shown. The API requires that token and accepts active checks from the dashboard's exact origin. SQLite is stored in the monitor's private state directory. Sample, event, and neighbor records expire after 30 days by default. Supervisor transitions are also written to journald.

### Upgrade the system-wide application

Use a root-controlled Git checkout of the candidate release and the local management console. Review any integrity drift before the upgrade. Pause independent services and timers that use the Watchdog package or write its database, such as an off-host sender or scheduled backup.

```sh
cd /opt/trusted-watchdog-release
sudo /usr/bin/python3 -B -m watchdog upgrade "$PWD" --commit HEAD
cd /opt/ai-watchdog
/usr/bin/python3 -B -m watchdog installed-commit
```

The upgrade verifies the current integrity baseline, stops the supervisor before the monitor, and saves a verified backup. It installs the Python package and dashboard assets from the selected Git commit and records its full hash. It checks the installed bytes, refreshes the application entries in the integrity baseline, and starts the monitor only after integrity passes. It then checks the authenticated dashboard and, when the supervisor was active, starts it and checks for a fresh heartbeat. A failed check triggers recovery of the previous application, database, and integrity baseline.

This command covers the application package and dashboard assets. Use the installer for releases that require updated systemd units or a dependency change. `installed-commit` returns `unknown` for older installations without a recorded commit.

### What it monitors

| Signal | What it measures |
| --- | --- |
| Traffic | Inbound and outbound interface counters, excluding loopback |
| TCP | Established connections, pending outbound handshakes, and distinct pending inbound peers |
| SSH | Failed authentication from the systemd units `ssh.service` and `sshd.service` with OpenSSH journal messages |
| SSH activity correlation | Successful SSH login, root sudo session, and a corroborated change to the same target requested from that session |
| Devices | IPv4 and IPv6 neighbor-cache entries, remembered by hardware address and interface |
| File integrity | Content hash, target, ownership, and permissions against a root-managed baseline |

The statistical detector learns a robust baseline for traffic and established TCP connections from up to 720 recent normal samples per metric. It needs 30 valid samples per metric to begin reporting deviations. An active check refreshes local evidence and uses the latest completed traffic window to evaluate bandwidth against that history. Traffic inspection covers rates and connection metadata. Device observations cover entries visible in the local cache and do not establish a device's identity or presence independently.

For an optional natural-language summary, configure a downloaded local Ollama model in `ollama_model`. Run Ollama in local-only mode at `127.0.0.1:11434` with cloud features disabled. Restart the monitor after editing the Ollama settings. The optional model sees numeric evidence, coverage, and event category counts. The statistical assessment continues if the model is unavailable. The model output has no command or rule execution privileges. [Ollama local-only configuration](https://github.com/ollama/ollama/blob/main/docs/faq.mdx)

Set `ollama_prompt_mode` in `/etc/ai-watchdog/config.json` for a system installation or `.watchdog/config.json` for a user installation. The default, `"full"`, sends the original assessment evidence, including priority advisory and fix details, for more capable models. Set `"ollama_prompt_mode": "compact"` for smaller models or slower hosts such as a Raspberry Pi. In compact mode, Watchdog writes the saved vulnerability counts first and lets the model select one supporting fact from the recorded evidence. The statistical fallback also begins with the counts. Both modes use the same 15-second Ollama timeout.

### SSH activity correlation

Watchdog looks for an accepted SSH login followed within 10 minutes by a root sudo session linked to the same audit or systemd session. It requires a sudo command naming the changed target and independent evidence within 90 seconds. For a system `start` or `restart`, it checks the systemd manager's record for that exact service. For `enable`, `reenable`, or `link`, it checks local enablement symlink metadata. For direct writes through supported `sudoedit`, `tee`, `cp`, or `install` commands, it checks the named system unit, drop-in, cron file, sudo policy, SSH server configuration, or other supported system persistence file.

The rule reports unapproved targets in **Activity** with the SSH account, source address, timestamps, and corroborating evidence. Service starts are medium severity and persistence changes are high severity. Set `"ssh_activity_allowed_targets": ["example.service", "/etc/cron.d/example"]` in the monitor configuration for routine targets you want the rule to ignore. The rule only emits alerts and works independently of firewall or isolation policy.

The system installation can read the system journal through its existing service permissions. Desktop coverage depends on what the account can read. **Sensors → SSH activity correlation** reports degraded coverage if journal access fails or the read limit is exceeded. The rule requires the relevant OpenSSH, sudo PAM, and journal session records. Changes made through a generic root shell, file removals, and user service changes are outside this rule's scope. Each scan prunes normalized correlation fields older than 11 minutes and 30 seconds. Raw sudo command lines and SSH key fingerprints stay in the journal. [Trusted journal fields](https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html)

### Network interface totals and spike history

Watchdog totals traffic at the hardware-backed interface layer. This counts Wi-Fi or Ethernet traffic at the point it leaves the host and keeps VPN, bridge, and other virtual interface readings separate. If no hardware-backed interface is visible in the namespace, Watchdog uses a single interface when there is only one, or selects one main-table default-route interface. The dashboard identifies which interfaces contributed to the total. [Linux network interface statistics](https://docs.kernel.org/networking/statistics.html)

In Overview, expand **Interface breakdown** under Network traffic for the latest rates. In Activity, expand a timestamp under **Traffic spikes by interface** for the recorded interface rates, counted interfaces, process rates, and shared start and end times. Flagged windows are saved once, with process attribution, even during the Activity event cooldown. The dashboard lists the latest 20 breakdowns, and the database retains them for the configured retention period.

New spike records include Linux interface packet counts and TCP/UDP payload totals for all observed processes, including rows outside the displayed ranking. Where socket counters provide TCP segment counts, Watchdog saves a minimum IP + TCP header estimate (40 bytes per IPv4 segment, 60 per IPv6 segment). TCP options, IPv6 extension headers, link headers, and VPN encapsulation are outside that estimate. The updated UDP collector also counts successful send/receive calls and estimates 8 bytes of UDP header per counted datagram call. UDP segmentation/coalescing can make call counts differ from wire packet counts. Older collectors remain compatible and supply UDP byte rates. Rerun the [UDP installer](#enable-udp-and-quic-attribution) to add UDP datagram counts.

Changing the measurement basis starts fresh inbound and outbound baselines. The traffic chart uses samples from the current basis. The TCP connection baseline and existing event history are retained.

### Process traffic

Overview lists the processes with the most observed TCP and UDP traffic in the latest completed window. In Activity, expand an inbound or outbound traffic anomaly to see the processes observed in that direction when Watchdog logged the event. Events recorded before this feature have no process sample.

Watchdog uses Linux `ss` to sample TCP socket byte counters and visible process owners. It retains names, PIDs, and rates for logged spikes. It does not record endpoints or content for this feature. Traffic from shared TCP sockets or sockets with inaccessible owners is shown separately when measurable. Very short TCP connections can disappear between samples. A VPN or locally routed traffic can cause interface counters and socket totals to differ. Treat these entries as contributors seen at the time, without using them to account for every byte in a spike. [iproute2 socket statistics manual](https://github.com/iproute2/iproute2/blob/main/man/man8/ss.8)

#### Enable UDP and QUIC attribution

Linux TCP monitoring works on its own. For UDP, run the optional collector on a host with bpftrace 0.25 or later, kernel BTF, and IPv4/IPv6 fexit support. The installer checks that the probes can attach and waits for the service's first usable sample.

```sh
sudo ./deploy/install-udp.sh "$(id -un)"
```

For a system-wide Watchdog service using the `ai-watchdog` account, pass `ai-watchdog` as the argument to monitor that account instead. The collector accounts for successful UDP socket operations by the selected account, including QUIC and other UDP traffic. It writes an owner-readable snapshot every five seconds. Watchdog shows separate TCP and UDP rates, with UDP blank when no recent collector sample is available. This does not inspect payloads or identify which UDP flows use QUIC. Kernel-only or forwarded UDP is outside the account's process view, and UDP loopback traffic can be included. Interfaces, TCP, and UDP share fixed windows aligned to the UDP collector’s five-second boundaries. The default window is ten seconds. Other sampling intervals round up to a multiple of five seconds. Watchdog combines the complete UDP buckets for each window and leaves a protocol’s rates blank if its data for that window is missing. The rates share a time window, while interface byte counters include network overhead that socket counters can omit. [bpftrace kernel function probes](https://bpftrace.org/docs/release_025/language#fentry-and-fexit)

### Recurring AI checks

Open **Settings → Recurring AI check** and enter a cadence in minutes. The first check is due one interval after saving. Use 0 to turn the schedule off. The service saves the schedule across restarts and performs one catch-up check after downtime, then resumes the saved cadence. The dashboard may be closed. Scheduled checks use the same local analysis and run one at a time with manual checks. Their results appear in Overview and Activity.

### Scheduled system checks

The **Sensors** page shows the latest Watchdog health and host hardening results. These checks run independently of the AI schedule. New warnings and failures, and findings that return to normal, appear in Activity. The checks report findings without changing host settings.

| Schedule | Defaults and coverage |
| --- | --- |
| Watchdog health | Every 5 minutes. Checks the heartbeat, independent supervisor, sensor status, private state permissions, and Watchdog files against a trusted baseline. |
| Host hardening | Every 60 minutes. Inventories TCP and UDP listeners on non-loopback addresses, reviews effective default OpenSSH authentication settings, checks visible nftables input policy, and reads kernel settings for ASLR, ptrace restrictions, and link protections. |
| System certificate authorities | Included in Host hardening. Audits the operating system's OpenSSL trust bundle and hashed directory. |

Override the cadence with `health_check_minutes` and `hardening_check_minutes` in the active configuration. Use `allowed_listeners` to list expected non-loopback ports, for example `["tcp/22", "udp/5353"]` if you intend to expose those services. The default empty allowlist surfaces every non-loopback listener for review. A listening socket can still be blocked by a firewall. SSH connection-specific `Match` rules and firewall rules outside the monitor's permissions require separate review.

Expand **Listener owners** in Host hardening to see each local endpoint, its visible process and service, and its allowlist status. Watchdog saves successful inventories in SQLite according to the configured retention period. The observe-only account may see a service name even when the owning process is hidden by OS permissions.

Use `allowed_listener_rules` to allow an exact service and interface without approving a port across the host. Rules can also require an app name and protocol. For example, this allows GNOME Files discovery only on the named Wi-Fi interface.

```json
"allowed_listener_rules": [
  {"service": "gvfs-daemon.service", "interface": "wlp5s0", "app": "wsdd", "protocol": "udp"}
]
```

Watchdog displays the interface from a reported socket scope or a uniquely assigned local address. A service-and-interface rule requires a verified receive scope for every socket at that endpoint. A reported socket scope or a device binding can establish receive scope. A local address association or configured multicast send interface alone leaves the endpoint marked **Review**. A global port entry in `allowed_listeners` applies across interfaces. This allowlist changes Watchdog's reporting. Network access is governed by the host and firewall.

UDP inventories record multicast send and receive-scope evidence per socket. On supported Linux architectures, Watchdog reads multicast send options when the kernel permits access to the owning process. The dashboard shows **Unavailable** when that access is restricted. Watchdog leaves the host's ptrace policy in effect.

An optional read-only helper uses the Linux BPF UDP iterator to read multicast send interfaces and group membership interfaces for the monitor's UID. It needs a kernel with BTF and UDP iterator support and a compatible bpftrace installation. Install it locally as follows.

```sh
sudo ./deploy/install-multicast.sh "$(id -un)"
```

The helper refreshes a root-owned runtime snapshot approximately every minute. Watchdog matches recent evidence to the live socket's inode and kernel cookie. The helper does not require ptrace access or change host security settings. Reported send interfaces and multicast memberships do not establish exclusive receive scope.

Record the Watchdog file baseline from trusted files. For the observe-only installation, run this from the checkout as the monitor user.

```sh
python3 -m watchdog baseline --directory .watchdog
```

The system installation records a root-owned Watchdog baseline with the existing `sudo python3 -B -m watchdog baseline` command. The baseline covers application code, dashboard assets, active configuration, service unit files and their local overrides, and installed UDP probe files when present. After an intentional update, review the files and use `sudo python3 -B -m watchdog baseline --watchdog-only` to refresh just the application baseline on system installations. The observe-only account owns its baseline, so a compromise of that account can affect what the checks report. Host-local checks also depend on the integrity of the running kernel.

### Audit the system CA trust store

Open **Sensors → Host hardening → System certificate authorities** to review the latest audit. Watchdog compares SHA-256 certificate fingerprints from Ubuntu and Debian's system PEM bundle and hashed OpenSSL directory with certificates from the installed `ca-certificates` package and your approved local fingerprints. It reports unapproved, blocked, locally disabled, malformed, or out-of-date trust entries, plus weak keys and applicable weak signatures. The audit also reports when the distribution reference or part of the trust store cannot be verified.

Run a read-only audit and print the full findings, including fingerprints and source paths:

```sh
python3 -B -m watchdog --config /etc/ai-watchdog/config.json certificates
python3 -B -m watchdog --config .watchdog/config.json certificates
```

Put independently verified local roots in `trusted_ca_sha256` and fingerprints you want flagged whenever present in `blocked_ca_sha256`. Each entry is 64 hexadecimal characters. A blocked fingerprint takes precedence over local approval. The command returns 0 for a pass, 1 for findings, and 2 for an inconclusive audit. Browser, Java, container and application-specific trust stores have separate policies. Watchdog reads the store and leaves certificate installation and removal to the operator.

### Optional ClamAV antivirus

On Ubuntu and Debian, both Watchdog installers install ClamAV and FreshClam when needed and start the signature updater for this boot and future boots. Rerunning an installer reuses the packages and any enabled FreshClam update timer. Use `--without-clamav` to skip package and updater setup. On systems without APT, install and update ClamAV using the distribution's package manager. [ClamAV package documentation](https://docs.clamav.net/manual/Installing/Packages.html)

Add the following keys to `.watchdog/config.json` for the user installation or `/etc/ai-watchdog/config.json` for the system installation. Replace the example with files or directories readable by the monitor. The system unit hides home directories, so use the user installation for a Downloads folder.

```json
{
  "antivirus_paths": ["/home/alex/Downloads"],
  "antivirus_check_minutes": 1440
}
```

Restart the monitor to apply the settings. The first scan runs shortly after the monitor is ready. Subsequent scans default to every 24 hours, with a configurable interval of 5 to 10,080 minutes. An empty path list disables scanning. After verifying the intentional configuration change, refresh the Watchdog file baseline as described above.

Open **Sensors → Antivirus** for readiness, daily signature age, scan paths, and the next and latest scan times. **Scan now** uses the same worker and paths as scheduled scans. Watchdog runs one scan at a time and schedules the next one from the latest result. Incomplete scans retry after five minutes. A clean rescan updates Sensors and keeps earlier detections in **Activity** under the usual retention policy. Detections are high-severity events and use the existing email settings.

Use **Open findings** to review malware detections across the retained history. Filter by review status and use **Older** and **Newer** to page through results. **Acknowledge** records that you reviewed a finding. After a newer scan of the same configured paths finishes clean and scans at least one file, use **Resolve with clean scan** to link that result to the finding. The original alert remains in **Activity** under the usual retention policy, and the resolved findings filter shows the linked scan timestamp and summary. Older findings recorded before Watchdog saved the scan paths can be acknowledged.

Scans run locally under the monitor account with a shared 15-minute limit. **Coverage by scan path** shows ClamAV's file counts, access errors, file or archive limit hits, and elapsed time for each attempted path. Elapsed time includes loading the scanner. A reported limit hit makes coverage incomplete. Counts for overlapping paths can include the same file twice. Directory scans skip symlinks and nested mounts. ClamAV uses official signatures, and Watchdog reports an incomplete scan if the signatures are missing or older than seven days. Watchdog reports findings and leaves the files in place. [ClamAV scanning documentation](https://docs.clamav.net/manual/Usage/Scanning.html)

Open **Sensors → Antivirus coverage history** to see previous path results under the configured retention period. Filter by path or load older results. Retained results remain available after paths are removed from the configuration. History starts with scans run after this feature is installed.

Activity records a medium-severity coverage alert after three successive scans report a path access error, scan error, or file or archive limit. Further failures for that path leave the incident open without repeating the alert. An information event records recovery when ClamAV scans files on that path without reporting an error or limit. Empty paths and scanner-wide failures provide no evidence of recovery.

To opt into the warm backend, install the matching `clamav-daemon` package and set `"antivirus_clamd": true`, then restart Watchdog. It starts its own unprivileged ClamD process on a private Unix socket and passes files opened by the monitor account. The private process loads official signatures and reports scanner limit hits. Watchdog compares the loaded signature version with the current on-disk database before scanning. Startup failures, version mismatches, and ambiguous scan replies fall back to ClamScan within the same scan time limit. The per-path coverage view records which backend ran and the reason for a fallback. [ClamD protocol documentation](https://docs.clamav.net/manual/Usage/ClamdProtocol.html)

### Optional Wi-Fi-only GNOME discovery

On Ubuntu systems with the `wsdd` package, an enforced `/usr/bin/wsdd` AppArmor profile, and GNOME’s `wsdd` backend, find your Wi-Fi interface with `ip -brief link`. From a trusted checkout run the following, replacing `wlp5s0` with that interface.

```sh
sudo ./deploy/install-wsdd-wifi.sh install wlp5s0
```

The installer registers a local dpkg diversion so package updates install the vendor executable at `/usr/bin/wsdd.distrib`. It installs a launcher at `/usr/bin/wsdd` and adds one marked rule granting read access to that vendor file. The launcher binds discovery sockets to the Wi-Fi device and preserves the packaged behavior for other invocations. It refuses an unmanaged diversion or rule. Existing discovery processes pick up the launcher at their next start. Sign out and back in to restart the GNOME discovery session, then reopen **Network** in Files.

The installer registers a dpkg post-update hook. If dpkg installs a fresh copy of the packaged AppArmor profile, the hook restores the read rule and reloads the enforced profile before dpkg returns. The hook checks the package's conffile checksum and preserves the rest of the updated profile. Rerun `install` with the same interface to add the hook to an existing managed setup.

After a `wsdd` or AppArmor update, run the check below. It verifies the hook, diversion, launcher hash, vendor file, exact read rule, enforced profile, and packaged program startup. Watchdog also checks the launcher and rule on its scheduled health cadence and reports drift in **Sensors**. Its file integrity baseline tracks the hook and both installed helper files. Refresh the baseline after verifying an intentional installation or update of these files. If the hook warns that it could not restore the rule, review the profile and run the check before restarting discovery.

```sh
sudo ./deploy/install-wsdd-wifi.sh check
```

To roll back, run the command below, then sign out and back in before reopening Network in Files. Rollback restores the current package executable from its diverted path and removes the installer’s marked AppArmor rule. This restores the package’s default discovery scope, which can include VPN and Docker interfaces.

```sh
sudo ./deploy/install-wsdd-wifi.sh rollback
```

Rollback also removes the dpkg hook and its installed helper files.

### Email alerts

Add an `email_alerts` object to the active configuration file. For the user installation this is `.watchdog/config.json`. For the system installation it is `/etc/ai-watchdog/config.json`. The default value `null` keeps delivery off.

```json
"email_alerts": {
  "host": "smtp.example.com",
  "port": 587,
  "security": "starttls",
  "sender": "watchdog@example.com",
  "recipient": "security@example.com",
  "minimum_severity": "high",
  "username": "watchdog@example.com",
  "password_file": "smtp-password"
}
```

Use the host, port, sender, and authentication settings from your relay. Use `"tls"` for implicit TLS. Keep the SMTP password or app password in a separate file. The path may be absolute or relative to the configuration directory. Use mode `0600` for a user installation or mode `0640` with ownership `root:ai-watchdog` for the system installation. Omit both authentication fields for a trusted relay that accepts unauthenticated submissions over TLS. [Python SMTP documentation](https://docs.python.org/3/library/smtplib.html)

Restart the monitor after changing the configuration:

```sh
systemctl --user restart ai-watchdog-observe.service
```

For a system-wide installation, use a local TLS relay allowed by the service's loopback network policy. Apply configuration changes with the maintenance sequence below. Check relay connectivity and delivery while in observe mode before relying on alerts.

New high and critical events enter a local queue. Set `minimum_severity` to `critical` for critical-only alerts. Each email includes event titles, severity, and timestamps. IP addresses, device identities, file paths, and raw logs stay in Watchdog. Delivery is batched, retried on failure, and expires after 24 hours. The Settings page shows pending alerts, the next retry, and the last time SMTP accepted a batch. If the computer is disconnected, alerts can only be delivered once the relay becomes reachable again.

Set `"coverage_notify_minutes": 60` inside `email_alerts` to opt into one email per path incident that stays unresolved for 60 minutes after Watchdog records degradation. This policy applies independently of `minimum_severity`. Use 0 to disable it. Recovery cancels queued mail for that incident. The email omits scan paths, so use Activity to identify the affected path.

In **Settings → Coverage email delivery**, Watchdog shows the coverage queue, any retry time, the last coverage message accepted by the SMTP relay, and the last coverage message that expired before delivery. Ordinary alert mail does not update these coverage timestamps.

### Enable and verify containment

First verify the sensors and independent supervisor in observe mode. From a local console on a disposable test host, stop the monitor, verify **would-isolate** through `journalctl -u ai-watchdog-response`, and restart the monitor. A missing heartbeat may be acted on immediately once the supervisor has previously verified a healthy monitor. A stale heartbeat or unresponsive console triggers a response after the configured deadlines.

Set `"enforce": true` to enable the following policies:

- **Temporary IP block.** Twelve SSH failures from an eligible public source within two minutes request a 15-minute IPv4 or IPv6 block. The supervisor validates the address again, excludes host and default gateway addresses, and installs a kernel-expiring lease. Include public management, VPN, DNS, and proxy addresses or subnets that must be protected in `protected_networks`. Observe mode records block recommendations.
- **Device block.** The administrator can add hardware addresses such as `00:11:22:33:44:55` to `blocked_macs`. The firewall drops incoming and forwarded IP packets bearing those source MACs at the endpoint. This is useful for directly attached peers. A MAC address can change or be spoofed, and the rule does not control the router or other hosts.
- **Host isolation.** The supervisor latches isolation after monitor unresponsiveness, confirmed drift on a path explicitly listed in `isolate_on_integrity`, or three consecutive failures applying a qualifying temporary block. It filters non-loopback IPv4/IPv6 traffic and takes non-loopback links down in the host network namespace. Systemd restarts the supervisor if it hangs. The supervisor reasserts isolation after service restart and reboot. [nftables manual](https://netfilter.org/projects/nftables/manpage.html) · [systemd service watchdog](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html)

Apply policy changes from the local console. Stop the responder first, restart the monitor, then wait for a healthy monitor before starting the responder. Substitute your configured dashboard port if it differs.

```sh
sudo systemctl stop ai-watchdog-response.service
sudo systemctl restart ai-watchdog.service
curl --fail --silent --show-error --retry 12 --retry-delay 1 --retry-connrefused \
    http://127.0.0.1:8765/health &&
    sudo systemctl start ai-watchdog-response.service
```

Confirm actual IPv4/IPv6 connectivity loss, loopback dashboard access, and recovery on a disposable host before relying on enforcement. An expected shutdown of the monitor while the supervisor is active can trigger containment. Stop the response service first for planned maintenance. When switching from enforcement to observe-only, stop the responder and use the recovery command below to remove its existing rules.

### Recover locally

After investigating the incident, run from the physical or out-of-band console:

```sh
sudo systemctl stop ai-watchdog-response.service
cd /opt/ai-watchdog
sudo python3 -B -m watchdog recover
sudo systemctl start ai-watchdog.service
curl --fail --silent --show-error --retry 12 --retry-delay 1 --retry-connrefused \
    http://127.0.0.1:8765/health &&
    sudo systemctl start ai-watchdog-response.service
```

Recovery restores matching links the supervisor recorded in this boot, removes its nftables table, and clears the isolation latch. After reboot or if a link or network manager has changed, restore connectivity through the host's usual network manager as needed. Verify any changed integrity files before authorizing a new baseline. If the original trigger remains, the supervisor can isolate the host again.

### Roll back the Watchdog application

Run the desktop command from the installed checkout as the monitor user. For the system installation, run from `/opt/ai-watchdog` with a trusted older checkout in a root-controlled directory.

```sh
# Desktop
python3 -B -m watchdog rollback --desktop /path/to/trusted-older-checkout

# System-wide
cd /opt/ai-watchdog
sudo python3 -B -m watchdog rollback /opt/trusted-older-checkout
```

The command stops the installed services, backs up the running application, configuration, SQLite database, dashboard token, and standard baseline files, then replaces the Python package and dashboard assets. It preserves the live configuration, database, service units, and installed dependencies. System-wide rollback checks for an isolation latch before making changes. Use a version compatible with the current configuration and database. Schedule a local maintenance window and stop any independent tools that write to the database before running the command.

The backup path is printed before the change. Desktop backups are under `.watchdog/rollbacks` and system backups under `/var/lib/ai-watchdog-rollbacks`. Backups are private and contain the dashboard token. Keep them protected according to your local backup policy. After restarting the target, the command checks the authenticated dashboard and any previously running supervisor. If startup fails, it attempts to restore the original application and database and reports the backup path.

### Create, verify, and restore backups

Run from the installed desktop checkout as the monitor user. For the system installation, run from `/opt/ai-watchdog` as root and omit `--desktop`.

```sh
python3 -B -m watchdog backups --desktop create
python3 -B -m watchdog backups --desktop list
python3 -B -m watchdog backups --desktop verify /path/to/backup-directory
python3 -B -m watchdog backups --desktop restore /path/to/backup-directory
```

Create briefly stops Watchdog so it can back up a consistent SQLite database. List inventories backups in the local backup directory. Verify checks the SHA-256 manifest and SQLite integrity. Use backups from a trusted source. Backups made before manifests were introduced are listed as unverified.

To restore onto a fresh host, first install and start Watchdog in the same installation mode. Copy the backup directory over a trusted channel and keep it private and owned by the account running restore. Restore verifies the backup before stopping the services, backs up the destination, and restores the configuration, database, token, and recorded baseline files. It uses the destination's installed application and leaves its local containment latch in place. If the restored dashboard fails its authenticated health check, the command attempts to recover the destination's prior state. Review scan paths, the integrity baseline, and any separately stored SMTP credential on the destination.

For off-host storage, install `age` and export a sealed backup to a native age X25519 public recipient. Generate and store the corresponding private identity separately. The export writes an encrypted archive and refuses to overwrite an existing destination. The machine creating the export needs only the public recipient.

```sh
python3 -B -m watchdog backups --desktop export /path/to/backup-directory watchdog.age --recipient age1...
python3 -B -m watchdog backups --desktop verify watchdog.age --identity /private/age-identity
python3 -B -m watchdog backups --desktop restore watchdog.age --identity /private/age-identity
```

Omit `--desktop` and run as root for a system-wide backup. Verification and restore use private local temporary storage to decrypt the archive, check its layout, and verify its manifest and SQLite database. Restore requires the identity and the encrypted archive. Neither command reinstalls the application from the archive.

### Schedule off-host backups and restore drills

The system installer installs two opt-in systemd timers. Install `age` and `rclone` on the uploader and verifier, configure authenticated remote storage, and reserve one remote subdirectory per Watchdog installation. The uploader needs list, read, write, and delete access to that subdirectory. Give the verifier list and read access and keep the private age identity on the verifier and in your recovery storage. Use mode `0600` for the job files, credentials, and identity. [rclone configuration](https://rclone.org/docs/)

On the Watchdog host, create `/etc/ai-watchdog/backup-upload.json` and point it to the uploader's rclone config. Set `keep` to the number of encrypted archives to retain, between 2 and 365.

```json
{
  "remote": "offsite:watchdog-backups/endpoint01",
  "rclone_config": "backup-upload-rclone.conf",
  "recipient": "age1...",
  "keep": 30
}
```

```sh
sudo systemctl start ai-watchdog-backup-upload.service
sudo systemctl enable --now ai-watchdog-backup-upload.timer
journalctl -u ai-watchdog-backup-upload.service
```

The daily job briefly stops Watchdog while it captures consistent state. It encrypts the backup locally, uploads only ciphertext, and reads the uploaded archive back to verify its SHA-256 digest before deleting older managed archives. It preserves unrelated files. Use a single uploader per subdirectory.

For immutable storage, set `keep` to `0` and configure retention with your storage provider. Watchdog still verifies its uploads and leaves expiration to the provider, so the uploader only needs list, read, and create access. Verify the provider's immutability policy before relying on it. [Amazon S3 Object Lock documentation](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html)

On a separate verifier with the system Watchdog package installed, create `/etc/ai-watchdog/backup-drill.json` with the same remote and the credential names below. Place the verifier's rclone config at `/etc/ai-watchdog/backup-drill-rclone.conf` and its private age identity at `/etc/ai-watchdog/backup-drill-identity`. The service uses private temporary copies, so choose a remote credential that works without persisting a refreshed config file.

```json
{
  "remote": "offsite:watchdog-backups/endpoint01",
  "rclone_config": "rclone.conf",
  "identity": "identity"
}
```

```sh
sudo systemctl start ai-watchdog-backup-drill.service
sudo systemctl enable --now ai-watchdog-backup-drill.timer
journalctl -u ai-watchdog-backup-drill.service
```

The weekly drill downloads the newest archive, checks the digest, verifies the decrypted manifest and SQLite database, and starts an isolated authenticated dashboard using scratch state, with enforcement and email disabled. Check the timer and service journal for the result. If the system must be recovered, download the desired encrypted archive and run `backups verify` and `backups restore` with the private identity on the destination.

**Sensors → Off-host backups** shows job deadlines, the last successful runs, and recorded failures. Activity records uploads overdue by default after 26 hours and drills overdue after 170 hours without success. It also records drill failures and recoveries. Set `backup_upload_max_hours` or `backup_drill_max_hours` in the Watchdog monitor configuration if you change a schedule.

To see a separate verifier's results on the primary dashboard, reserve a dedicated writable status subdirectory outside the immutable archives. Generate a shared reporting key with `openssl rand -hex 32` and securely install the same key file on both hosts. Keep the reporting key separate from the age identity. Use mode `0600` for the job files, key, and rclone credentials. Put side-specific rclone credentials under `/etc/ai-watchdog`, granting the verifier write access to the status object and the primary read access. Use this configuration on both hosts with their respective local credential filenames.

```json
{
  "verifier": "recovery-host",
  "remote": "offsite:watchdog-status/endpoint01",
  "rclone_config": "backup-verifier-rclone.conf",
  "key_file": "backup-verifier.key"
}
```

On the verifier, save it as `/etc/ai-watchdog/backup-verifier-report.json` and enable `ai-watchdog-backup-verifier@report.timer`. On the primary, save it as `/etc/ai-watchdog/backup-verifier-import.json` and enable `ai-watchdog-backup-verifier@import.timer`. Use `sudo systemctl enable --now` for each timer. To test immediately, start the verifier's `ai-watchdog-backup-verifier@report.service` and then the primary's `ai-watchdog-backup-verifier@import.service`. The timers sync about every five minutes. Keep both clocks synchronized.

The verifier sends authenticated outcome timestamps. The primary rejects tampered reports and keeps the last accepted result when a sync fails or replays an older report. **Sensors → Off-host backups** displays the latest report time and reporting deadline alongside **Remote verifier**. **Activity** records a reporting outage after 20 minutes without a fresh authenticated report, measured from configuration if the first report is still pending, and records when reporting resumes. Set `backup_verifier_max_minutes` in the primary monitor configuration to change this deadline. Reporting alerts are independent of failed, overdue, and recovered drills.

To rotate the age key, generate a new identity on the verifier, replace the uploader's public `recipient`, publish a new archive, and update the verifier's drill identity. Keep the retired identity in recovery storage for as long as any archive encrypted to it is retained. Older immutable archives stay encrypted to their original recipients. To rehearse an older recovery point, run `backups drill --job /path/to/private-job.json --archive ARCHIVE_NAME` with a job file pointing to the retired identity, or download the archive and verify it directly.

### Collect events and heartbeats off-host

Run the collector on a separate host so it can alert when an endpoint or its network goes down. The endpoint sender uses verified HTTPS and a separate credential per endpoint. It forwards high and critical events, including their title, detail, and subject, from local retention. Reports include a heartbeat only while the monitor's local heartbeat is fresh. The collector records receipt time, rejects stale or replayed reports, deduplicates retried events, and writes one high-severity alert per silence incident plus an informational recovery event. Event-only reports leave heartbeat status unchanged.

Install Watchdog on the collector host with `sudo ./deploy/install.sh --without-clamav`. Run the collector on the private network or VPN used by your endpoints. Use a server certificate with a subject alternative name matching the sender URL. The collector accepts reports from explicitly enrolled endpoints. It keeps its state separately in `/var/lib/ai-watchdog-collector` and exposes event history through the local CLI.

Save the collector settings as `/etc/ai-watchdog/off-host-collector.json`:

```json
{
  "listen": "192.0.2.10",
  "port": 9443,
  "certificate": "collector-chain.pem",
  "private_key": "collector-key.pem",
  "endpoints": {"laptop": "laptop-offhost.key"},
  "silence_seconds": 180,
  "retention_days": 30
}
```

Replace the example address with the collector's private bind address. Generate a distinct key for each endpoint with `openssl rand -hex 32` into a private file and provision its matching copy on the endpoint through your secure credential distribution process. Keep the configuration, key files, and collector TLS private key owned by the service account with mode `0600`. File paths in settings are relative to the settings file unless absolute. Silence starts after the configured interval from enrollment or the most recent fresh heartbeat. Alerts appear in the collector journal and SQLite. To email silence alerts, add an `email_alerts` object using the [SMTP configuration](#email-alerts) with `minimum_severity` set to `high`.

```sh
sudo systemctl enable --now ai-watchdog-collector.service
sudo -u ai-watchdog -- /usr/bin/python3 -B -m watchdog off-host status
```

Run the CLI from the installed application directory `/opt/ai-watchdog` or a checkout. The collector account owns the private database. Use `--limit` to change the number of recent events and alerts shown.

#### Run the collector as a desktop user

Run `./deploy/install-user.sh --without-clamav` from the checkout you intend to keep. The installer links the desktop collector unit for manual activation. Copy the collector configuration above to `.watchdog/off-host-collector.json` and place its certificate, private key, and endpoint key in `.watchdog`. Use mode `0600` for the settings and keys. Configure the listen address on a private interface that will have the same address after reboot.

```sh
systemctl --user enable --now ai-watchdog-observe-collector.service
python3 -B -m watchdog off-host status --directory "$HOME/.local/state/ai-watchdog-collector"
```

The user service stores collector history separately from the monitor database. Its default state directory is `~/.local/state/ai-watchdog-collector`. Use the corresponding directory under `$XDG_STATE_HOME` if your systemd user manager sets it. Check startup and listener errors with `journalctl --user -u ai-watchdog-observe-collector.service`.

For the collector to start at boot before login and keep running after logout, enable lingering for the desktop account with `loginctl enable-linger "$USER"`. Your system may require administrator authorization. The collector retries startup while its configured interface address is unavailable. Enabling the collector leaves the desktop sender disabled unless you enable the sender timer separately.

#### Enroll an off-host sender

On each system endpoint, save `/etc/ai-watchdog/off-host-sender.json` with mode `0600` and ownership by `ai-watchdog`:

```json
{
  "endpoint": "laptop",
  "url": "https://collector.example.net:9443",
  "key_file": "laptop-offhost.key",
  "ca_file": "collector-ca.pem",
  "history": "new-only"
}
```

Use the same endpoint name and key at both ends. Omit `ca_file` when the collector certificate chains to the system trust store. Desktop installs use the same sender configuration and a user-owned key under `.watchdog`.

With the local monitor running, preview enrollment before enabling the sender. Run the system command from `/opt/ai-watchdog` and the user command from the installed checkout.

```sh
# System endpoint
sudo -u ai-watchdog -- /usr/bin/python3 -B -m watchdog off-host enrollment-preview \
    --settings /etc/ai-watchdog/off-host-sender.json

# User endpoint
python3 -B -m watchdog off-host enrollment-preview --directory .watchdog \
    --settings .watchdog/off-host-sender.json
```

The read-only preview shows the count and oldest age of retained high and critical events, the initial queue size for each history choice, and whether the destination needs enrollment. You can leave `history` out while previewing. Set it explicitly before the first send to a new destination.

- `new-only` starts with an empty queue. High and critical events recorded after the sender first prepares a batch for that destination become eligible for delivery.
- `backfill` queues all retained high and critical events, including events recorded before enrollment.

The choice takes effect when the sender first prepares a batch. Existing destinations continue with their recorded queue, including when upgrading from a configuration without `history`. Changing the collector host, port, or endpoint name requires a history choice for the new destination. After reviewing the preview, enable the timer for your installation type.

```sh
sudo systemctl enable --now ai-watchdog-offhost-sender.timer
systemctl --user enable --now ai-watchdog-observe-offhost-sender.timer
```

Use the command for your installation type. The sender makes a scheduled attempt every 30 seconds with up to 32 pending events per request. Failed deliveries remain pending while the events are retained locally. Allow enough time for normal monitor and sender delays when choosing a silence threshold, and keep the endpoint and collector clocks synchronized. On the collector, `journalctl -u ai-watchdog-collector.service` shows silence and recovery transitions.

Read the local sender's status as the account that owns the monitor database. Run the system command from `/opt/ai-watchdog` and the user command from the installed checkout.

```sh
# System endpoint
sudo -u ai-watchdog -- /usr/bin/python3 -B -m watchdog off-host sender-status

# User endpoint
python3 -B -m watchdog off-host sender-status --directory .watchdog
```

The JSON output includes the last sender attempt and last acknowledged delivery as Unix timestamps, a sanitized failure reason that clears on successful delivery, and the count and age of retained pending high- and critical-severity events. The backlog includes events awaiting their first send and is relative to the destination last used to prepare a batch. An empty backlog has a `null` age. The command reads the monitor database in read-only mode.

### Back up and recover the off-host collector

Take a consistent SQLite snapshot while the collector serves requests. Run from the installed application directory as the collector account. The example uses the shipped system collector. For a user service, run directly as its owner and pass its state path with `--directory`.

```sh
sudo install -d -m 0700 -o ai-watchdog -g ai-watchdog /var/lib/ai-watchdog-collector-backups
sudo -u ai-watchdog -- /usr/bin/python3 -B -m watchdog off-host backup-collector \
    --backup-directory /var/lib/ai-watchdog-collector-backups/snapshot-01
sudo -u ai-watchdog -- /usr/bin/python3 -B -m watchdog off-host verify-collector-backup \
    --backup-directory /var/lib/ai-watchdog-collector-backups/snapshot-01
```

Choose a new directory for each snapshot. Keep both files private and retain a copy away from the collector host. Verification checks the SHA-256 checksum, SQLite integrity, and required Watchdog tables. Use backups from a trusted source. The snapshot includes received events, alert history, enrollment metadata, and replay state. Keep the collector settings, TLS material, and endpoint credentials in your secure configuration backup.

On a replacement collector, provision the settings and credentials, then restore into an empty private state directory before starting the service. Use the same sender destination identity (host, port, and endpoint name) to preserve the sender's existing enrollment and queue.

```sh
sudo install -d -m 0700 -o ai-watchdog -g ai-watchdog /var/lib/ai-watchdog-collector
sudo -u ai-watchdog -- /usr/bin/python3 -B -m watchdog off-host restore-collector \
    --backup-directory /var/lib/ai-watchdog-collector-backups/snapshot-01
```

Restore verifies the snapshot again before publishing the database. It refuses an active collector or a destination with an existing database. After startup, check `off-host status` for a fresh heartbeat and `off-host sender-status` on the endpoint for an empty queue.

#### Replay acknowledgments after restoring an older snapshot

Once the replacement collector is running at the original destination, run `off-host replay` on each endpoint as the account that owns its sender state. Use the Unix timestamp printed by the restore command for `--since`. Choose an earlier cutoff if needed to cover clock skew, or if an older archive lacks a recorded start time.

```sh
sudo -u ai-watchdog -- /usr/bin/python3 -B -m watchdog off-host replay \
    --settings /etc/ai-watchdog/off-host-sender.json --since SNAPSHOT_START_UNIX
```

For a user endpoint, pass `--directory .watchdog --settings .watchdog/off-host-sender.json` instead. Replay selects retained high and critical events by acknowledgment time, including events recorded before the snapshot and first delivered afterward. Each invocation sends up to 128 events by default. Set `--limit` to between 1 and 256. If the JSON response includes a non-null `next_after_id`, repeat with the same options and pass that value as `--after-id`. If an invocation fails, retry it with the same arguments. The collector deduplicates by the original export ID and preserves its existing copy of each event. Pending events still go through the sender timer.

Acknowledgments created by older sender versions have no timestamp. Use `--include-undated` when the recovery window may contain those acknowledgments. They share the same page limit and can include any retained event previously acknowledged for this destination. Sender retention still determines which events are available to replay, and events excluded by the enrollment policy stay excluded.

#### Schedule desktop collector snapshots

The desktop installer links an opt-in backup timer. Start the desktop collector first, then enable backups separately:

```sh
systemctl --user enable --now ai-watchdog-observe-collector-backup.timer
systemctl --user start ai-watchdog-observe-collector-backup.service
```

The timer runs daily and catches up with one run when the user manager starts after a missed schedule. The second command requests an immediate snapshot. The job takes the snapshot online and keeps the seven most recent verified scheduled backups by default. It verifies each new snapshot before rotating older verified snapshots. It leaves manual snapshots and unrecognized entries in place.

Scheduled backups default to `~/.local/state/ai-watchdog-collector-scheduled-backups`, or the corresponding directory under the user manager's `$XDG_STATE_HOME`. Inspect the last attempt, last verified snapshot, and latest job error:

```sh
python3 -B -m watchdog off-host collector-backup-status \
    --backup-directory "$HOME/.local/state/ai-watchdog-collector-scheduled-backups"
journalctl --user -u ai-watchdog-observe-collector-backup.service
```

A failed run is reported by systemd. If snapshot creation or verification fails, the job retains the previous verified backup. For restore, use the snapshot subdirectory named by `last_snapshot` with `restore-collector`.

#### Schedule encrypted collector uploads and independent restore drills

Install `age` and `rclone` on the collector and a separate verifier. Run `./deploy/install-user.sh --without-clamav` from the checkout on both machines to link the opt-in user timers. Use a dedicated remote subdirectory for the collector archives and separate rclone configurations for the two roles. Keep the private age identity on the verifier and in recovery storage. Use mode `0600` for the job files, rclone configs, and identity. For services that run before login, enable lingering for the respective accounts.

On the desktop collector, save the following as `~/.config/ai-watchdog/collector-upload.json`. The user systemd manager honors `$XDG_CONFIG_HOME` and `$XDG_STATE_HOME` when set. Relative paths in the job files resolve from the job file's directory.

```json
{
  "remote": "offsite:watchdog-backups/collector01",
  "rclone_config": "collector-upload-rclone.conf",
  "recipient": "age1...",
  "keep": 30
}
```

```sh
systemctl --user enable --now ai-watchdog-observe-collector-upload.timer
systemctl --user start ai-watchdog-observe-collector-upload.service
```

The daily upload takes a fresh online snapshot, encrypts it locally, and reads back the uploaded ciphertext before applying retention. Give the uploader list, read, write, and delete access to the dedicated subdirectory. Set `keep` to `0` for provider-managed retention. Collector rotation applies only to managed `watchdog-collector-*.age` archives.

On the separate verifier, save the following as `~/.config/ai-watchdog/collector-drill.json`, using the same remote path and credentials with list and read access. Run the drill timer under the account that owns the private identity. The drill can run without a collector or its TLS and endpoint credentials on that host.

```json
{
  "remote": "offsite:watchdog-backups/collector01",
  "rclone_config": "collector-drill-rclone.conf",
  "identity": "collector-drill-identity"
}
```

```sh
systemctl --user enable --now ai-watchdog-observe-collector-drill.timer
systemctl --user start ai-watchdog-observe-collector-drill.service
```

The weekly drill downloads the newest collector archive, checks its digest, decrypts it, and restores and reads the SQLite history in a private temporary directory. Both timers catch up after a missed schedule. Inspect each role's status on its own host. The status shows the last success and failure, plus whether success is overdue. Defaults are 26 hours for an upload and 170 hours for a drill. Set `--max-hours` when checking against a different schedule. Use each service's journal to diagnose failures.

```sh
# Collector
python3 -B -m watchdog off-host collector-remote-backup-status upload \
    --job-config "${XDG_CONFIG_HOME:-$HOME/.config}/ai-watchdog/collector-upload.json" \
    --state-directory "${XDG_STATE_HOME:-$HOME/.local/state}/ai-watchdog-collector-upload"

# Verifier
python3 -B -m watchdog off-host collector-remote-backup-status drill \
    --job-config "${XDG_CONFIG_HOME:-$HOME/.config}/ai-watchdog/collector-drill.json" \
    --state-directory "${XDG_STATE_HOME:-$HOME/.local/state}/ai-watchdog-collector-drill"
```

For a manually managed or system collector, run `backups publish --collector-directory /path/to/collector-state --job /path/to/collector-upload.json` as its owner. To drill a specific recovery point, run `backups drill --collector --job /path/to/collector-drill.json --archive ARCHIVE_NAME` on the verifier.

Keep the collector settings, TLS material, and endpoint keys in a secure configuration backup. On a replacement collector, provision those settings and credentials and download the selected archive. Restore into an empty private state directory:

```sh
python3 -B -m watchdog off-host restore-collector --archive /path/to/collector.age \
    --identity /path/to/private-identity --directory /path/to/empty-collector-state
```

#### Show collector backup health on the desktop dashboard

The desktop user's **Sensors → Off-host backups** panel reads the uploader's local receipt. Run the dashboard and the collector upload timer under the same account. The panel shows the last verified upload and, when verifier reporting is configured, the last successful Pi restore. Missed deadlines create activity alerts once per incident. A fresh success clears the overdue state and records a recovery event. The dashboard settings `backup_upload_max_hours` and `backup_drill_max_hours` default to 26 and 170 hours.

To add the Pi drill, run the updated user installer on both hosts and create `collector-verifier-report.json` on the Pi and `collector-verifier-import.json` on the desktop under `${XDG_CONFIG_HOME:-$HOME/.config}/ai-watchdog`. Use the same verifier name, signing key, and dedicated status prefix on both hosts. Use separate rclone configurations. Give the reporter permission to write the status object and give the desktop read access. Keep the status prefix separate from backup archives. The signing key is 32 random bytes encoded as 64 hexadecimal characters, which can be generated with `openssl rand -hex 32`. Keep the job files, key, and rclone configurations private with mode `0600`. The desktop needs neither the Pi's age identity nor access to its backup credentials.

```json
{
  "verifier": "rpi5",
  "remote": "offsite:watchdog-status/collector01",
  "rclone_config": "collector-verifier-rclone.conf",
  "key_file": "collector-verifier.key"
}
```

```sh
# Pi
systemctl --user enable --now ai-watchdog-observe-collector-verifier@report.timer
# Desktop
systemctl --user enable --now ai-watchdog-observe-collector-verifier@import.timer
```

For an immediate sync, start the Pi's `@report.service` and then the desktop's `@import.service`. Keep both clocks synchronized. A fresh report carries the recorded drill time, so publishing it again does not extend the drill deadline.

### Move a runtime telemetry canary to persistent services

Stage the shipped collector unit on the desktop and use the installed Watchdog package on the Pi. Keep the existing collector bind address, port, endpoint name, and credential pair during the cutover. The sender uses the collector host, port, and endpoint name to identify its saved enrollment. The same identity preserves the Pi's history choice and delivery queue. Keep the desktop sender timer inactive.

1. Copy the collector settings, TLS certificate and private key, and endpoint key from the runtime setup to `/etc/ai-watchdog` on the desktop. Copy the Pi sender settings, trusted certificate, and endpoint key to `/etc/ai-watchdog` on the Pi. Use service-account ownership and mode `0600`, and update any paths that referred to `/run`. Use `off-host enrollment-preview` on the Pi with the persistent settings and confirm `enrollment_required` is `false`.
2. Stop the Pi sender timer and wait for its oneshot service to finish. Stop the runtime desktop collector. Create the private persistent state directory and migrate the stopped collector database with the following commands from the current checkout on the desktop. Use the directory that contains the existing `telemetry.sqlite3`.

   ```sh
   sudo install -d -m 0700 -o ai-watchdog -g ai-watchdog /var/lib/ai-watchdog-collector
   sudo /usr/bin/python3 -B -m watchdog off-host migrate-collector \
       --from-directory "$XDG_RUNTIME_DIR/ai-watchdog-telemetry-canary/state"
   ```

   The migration verifies a SQLite snapshot and copies the received events, alert history, enrollment timestamps, and replay state. It refuses a running collector or an existing destination database. The source database remains available for rollback during this boot.

3. Remove the canary-specific sender service override from the Pi's runtime systemd configuration and reload systemd. Enable and start the shipped system collector on the desktop. Then enable and start `ai-watchdog-offhost-sender.timer` on the Pi. Confirm a fresh `last_heartbeat` from `off-host status` and delivery from `off-host sender-status` before rebooting. Both systems also need a persistent direct-link address configuration for their Ethernet interfaces.
4. After a reboot, check that the same enrollment is still reporting, the prior event history is present, and the sender queue drains. If the cutover fails before reboot, stop the persistent collector before restarting the runtime collector so only one listener receives telemetry.

### Coverage limits

This is a host-side detection and containment layer. It covers the host network namespace and the listed signals. Full-system hangs, a compromised kernel, and a sufficiently privileged attacker can defeat host-local enforcement. A separate switch, gateway, or management controller is required for containment when the host itself cannot execute. Payload inspection, malware scanning, and operating-system patch management are outside the implemented coverage.

## Run the test suite

From the checkout on Linux:

`Watchdog defensive tests` runs the Python suite serially on every pull request and merge-queue entry and fails on skips. It exercises encrypted collector backup and restore with real age and rclone, then runs the single-guest systemd, advisory feed, SSH correlation, CA audit, and off-host checks. After that guest exits, the job runs the two-host outage check with two disposable Ubuntu VMs, each allocated 1 GiB of RAM. To enforce the gate, a repository administrator must require **Watchdog defensive tests** on `main` in a branch protection rule or ruleset. [GitHub required status checks](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets#require-status-checks-to-pass-before-merging)

```sh
python3 -m unittest discover -s tests -v
```

The suite uses Python’s standard library. It checks traffic accounting, alert decisions, heartbeat validation, local-model responses, database upgrades and retention, and the real dashboard HTTP API. It also verifies that schedules and completed checks survive reopening the database.

The integration tests use temporary state. The SMTP test delivers to a localhost-only TLS sink and verifies that an untrusted certificate leaves the alert queued for retry. The firewall test uses a disposable network namespace to apply real IPv4/IPv6 leases and verify isolation and recovery. Local socket access is needed for HTTP and SMTP. SMTP also requires OpenSSL, and the firewall test requires iproute2, nftables, and unprivileged network namespaces. A test skips when its environment prerequisite is unavailable. The suite does not use the live Watchdog database, install services, or send external email.

The suite checks frontend asset delivery and traffic telemetry parsers, including the UDP collector’s output format. Run the real Firefox smoke test with Firefox and GeckoDriver installed.

```sh
WATCHDOG_BROWSER_SMOKE=1 python3 -m unittest discover -s tests -p test_browser_smoke.py -v
```

The browser uses a temporary profile and a token-protected, synthetic dashboard on a random loopback port. The test exercises unlocking, running a check, navigation, saving a recurring check, and locking. Set `WATCHDOG_FIREFOX` and `WATCHDOG_GECKODRIVER` to absolute executable paths for standalone binaries, for example when Snap confinement prevents driver cleanup. You can run the command in a disposable network namespace with its loopback device enabled.

Run the UDP smoke test on an x86-64 Linux host with QEMU, static BusyBox, cpio, gzip, bpftrace, Python, and a readable bootable kernel image with BTF, tracefs, IPv6, and BPF tracing enabled.

```sh
bash tests/smoke/udp_vm.sh /path/to/vmlinuz-VERSION
```

The runner builds an initramfs from local tools and boots a QEMU guest with no network adapter, disk, or host filesystem mount. The collector must reach readiness and publish the exact IPv4 and IPv6 UDP byte and datagram counts for the guest test process. Guest root loads the probes. The host runner uses no elevated privileges.

Run the antivirus smoke test on an x86-64 Linux host with QEMU, OVMF, xorriso, OpenSSH, Python, Firefox, and GeckoDriver. Use the official Ubuntu 24.04 amd64 cloud image and allow the guest to reach the Ubuntu package mirrors and ClamAV signature servers. [Ubuntu cloud images](https://cloud-images.ubuntu.com/releases/noble/release/)

```sh
bash tests/smoke/eicar_vm.sh /path/to/ubuntu-24.04-server-cloudimg-amd64.img
bash tests/smoke/eicar_vm.sh /path/to/ubuntu-24.04-server-cloudimg-amd64.img desktop-upgrade
bash tests/smoke/eicar_vm.sh /path/to/ubuntu-24.04-server-cloudimg-amd64.img system-upgrade
bash tests/smoke/eicar_vm.sh /path/to/ubuntu-24.04-server-cloudimg-amd64.img backup-restore
bash tests/smoke/eicar_vm.sh /path/to/ubuntu-24.04-server-cloudimg-amd64.img system-backup-restore
bash tests/smoke/eicar_vm.sh /path/to/ubuntu-24.04-server-cloudimg-amd64.img defensive
```

Each run creates a disposable disk overlay and verifies that FreshClam is enabled and downloads signatures. The Firefox test acknowledges an EICAR alert in **Open findings**, runs a clean scan after the sample is removed, checks retained coverage and timing for both results, and resolves the original finding. The upgrade modes install the pre-review commit `ae1fe37`, upgrade, use the operator rollback command and verify its state backup and dashboard health check, then reinstall the latest version to confirm the review and coverage history survived. The system-wide mode also checks per-path coverage under home-directory restrictions, reports scan limits and unreadable files, and exercises stale signature recovery using the disposable guest clock.

The runner uses a loopback-only SSH tunnel for dashboard access and discards the guest and its test data afterward. A successful run prints `WATCHDOG_EICAR_VM_PASS`. The Firefox executable overrides above also apply to this test. Set `WATCHDOG_OVMF_CODE` and `WATCHDOG_OVMF_VARS` if OVMF is installed outside `/usr/share/OVMF`.

Run the two-host outage check with the same verified Ubuntu image. It uses separate endpoint and collector guests, cuts only the endpoint's telemetry link, and checks for a silence alert, a recovery event, and delivery of the critical event queued during the outage.

```sh
python3 -B tests/smoke/offhost_vms.py /path/to/ubuntu-24.04-server-cloudimg-amd64.img
```

Use `--persistent-cutover` to rehearse a move from runtime directories to the shipped persistent services and reboot both disposable guests. It verifies that the original enrollment and stored event survive, a queued event drains after reboot, and retrying a prior export ID produces one stored copy.

```sh
python3 -B tests/smoke/offhost_vms.py /path/to/ubuntu-24.04-server-cloudimg-amd64.img --persistent-cutover
```

Use `--collector-recovery` to take and verify an online snapshot, then restore it into a fresh collector state directory in the disposable collector VM. The test checks prior events and alerts, replay state, preserved `new-only` enrollment, a fresh heartbeat, and delivery without duplicates.

```sh
python3 -B tests/smoke/offhost_vms.py /path/to/ubuntu-24.04-server-cloudimg-amd64.img --collector-recovery
```

Use `--desktop-collector` to run the desktop installer in the collector VM and verify that the opt-in user unit starts before login after a reboot. The second VM checks certificate-verified connectivity, preserved history and enrollment, a fresh heartbeat, and queued delivery while the desktop sender stays disabled. The test also checks online backup, failure reporting, retention of the last verified snapshot after failure, missed-run catch-up after reboot, rotation, and isolated restore.

```sh
python3 -B tests/smoke/offhost_vms.py /path/to/ubuntu-24.04-server-cloudimg-amd64.img --desktop-collector
```

Exercise encrypted collector uploads, read-back verification, retention, and isolated restore with real `age` and `rclone` against a temporary local storage fixture:

```sh
python3 -B tests/smoke/collector_backup_remote.py
```

To check real Ethernet delivery from a Raspberry Pi, run the smoke test on the collector machine with the Pi's trusted SSH alias and the collector machine's IPv4 address on that link. The collector machine needs Python, OpenSSH, OpenSSL, and `tar`. The Pi needs Python, `tar`, and a regular SSH account. Both clocks must be synchronized.

```sh
python3 -B tests/smoke/offhost_pi.py rpi5-test 192.168.253.1
python3 -B tests/smoke/offhost_pi.py rpi5-test 192.168.253.1 --history new-only
```

The test stages the current checkout's Python modules on the Pi and uses a synthetic heartbeat, synthetic events, and private temporary state on both machines. It checks the enrollment preview and the selected history choice. It pauses test sends while Ethernet stays up, verifies that `sender-status` shows the backlog growing and checks for a single silence alert. On recovery, it checks that the backlog drains and that the collector deduplicates the retried critical event. It needs no elevated account on either machine and cleans up the temporary collector and endpoint state when it exits. A successful run prints `WATCHDOG_OFFHOST_PI_PASS`.

Add `--pi-tools-directory /usr/bin` to rehearse encrypted recovery. This requires `age`, `age-keygen`, and `rclone` on the Pi, and `age` and `rclone` on the desktop. Use `--tools-directory` to point to another local tool directory.

```sh
python3 -B tests/smoke/offhost_pi.py rpi5-test 192.168.253.1 --history new-only \
    --pi-tools-directory /usr/bin
```

The Pi generates the identity and drills a snapshot fetched from a temporary read-only HTTPS storage fixture over Ethernet. The recovered database then starts a replacement collector at the original test address. The rehearsal verifies that two events acknowledged after the snapshot are recovered in bounded pages, including an event recorded before the snapshot. It repeats a page and replays across the snapshot boundary to verify deduplication. It also checks enrollment continuity, a fresh heartbeat, and queue draining. A pass prints `WATCHDOG_OFFHOST_PI_ENCRYPTED_RECOVERY_PASS`.

GitHub Actions runs the EICAR smoke test on pull requests and pushes to `main` that touch the installers, antivirus integration, or smoke test. The workflow also supports manual runs from the Actions tab.

The backup-restore scenario creates a real backup on one VM and verifies it on a separately installed VM with a different machine ID. It checks that configuration, dashboard access, acknowledged EICAR evidence, and timed antivirus history survive the restore.

The system-backup-restore scenario requires `age-keygen` and `rclone` on the host. It verifies EICAR detection under Ubuntu's unchanged ClamD AppArmor profile and exercises ClamScan fallback. The storage fixture tests normal retention and enforces write-once rules on a separate archive directory. The test checks missed uploads, overdue drills and their recoveries, confirms overwrites and deletes are refused, then restores pre-rotation and post-rotation archives on a fresh Ubuntu VM using their respective keys. A separate primary VM imports the verifier's signed report and shows the alerts in its dashboard. The temporary private age identities are supplied only to the restore VM.

### Opt-in ARM64 release check

Run the release check from a checkout on the machine connected to the Pi. Use a trusted SSH alias and two trusted local Git refs with distinct Watchdog package contents. Set `--baseline` to the previous release and `--candidate` to the commit you plan to release. The Pi needs Python, `tar`, and a regular SSH account with an active systemd user manager. With no arguments the release command prints a skip and exits before connecting.

```sh
python3 -B tests/release_check.py --arm64-pi rpi5-test --baseline 1155857 --candidate HEAD
```

The check runs the upgrade and desktop rollback with committed application files, private temporary state, and dedicated observe-only user services on a loopback port. It records the installed commit at each stage and verifies configuration, dashboard authentication, event history, and the rollback backup. After cleanup it compares the installed system Watchdog units' state, process IDs, and restart counts with their values before the test. A passing run prints `WATCHDOG_ARM64_UPGRADE_ROLLBACK_PASS`. A failed enabled check exits nonzero.

#### Two-host systemd collector check

Use the directly connected desktop and an ARM64 Pi with active systemd user managers, synchronized clocks, and a trusted Pi SSH alias. The check stages the current checkout and uses temporary units and storage. Both hosts need `age`, `age-keygen`, and `rclone`. The desktop also needs OpenSSL. Use the optional tool-directory flags when the binaries are outside `/usr/bin`.

```sh
python3 -B tests/release_check.py --collector-systemd-pi rpi5-test --collector-ip 192.168.253.1
```

The Pi sender timer delivers a synthetic heartbeat and event to the desktop collector. The desktop upload timer writes an encrypted archive, reads it back, and is stopped across its next scheduled run. Starting that timer again verifies systemd's persistent catch-up behavior. The Pi drill timer then restores the catch-up archive from a temporary read-only HTTPS endpoint using a private identity generated on the Pi. The test accelerates the calendar schedules, removes its units and state, and checks the live units' state and process IDs. It does not restart either user manager or touch the configured backup destinations. A passing run prints `WATCHDOG_PI_SYSTEMD_COLLECTOR_PASS`.

The check also uses the upload receipt and a signed Pi drill report to verify that both dashboard alerts fire once and clear independently after successful runs. It then runs the encrypted Ethernet recovery rehearsal in `new-only` mode to verify that replay recovers post-snapshot acknowledgments without duplicates. The full check also prints `WATCHDOG_OFFHOST_PI_ENCRYPTED_RECOVERY_PASS`.

#### System-wide upgrade smoke test

Run the verified system-wide upgrade smoke test with a Pi SSH account that has noninteractive sudo and an existing `ai-watchdog` service account.

```sh
python3 -B tests/smoke/system_upgrade_pi.py rpi5-test
```

The test uses a private deployment under `/run`, uniquely named systemd services in observe-only mode, and a dedicated loopback dashboard. It verifies a successful upgrade and recovery from a candidate that fails to start. A passing run prints `WATCHDOG_ARM64_SYSTEM_UPGRADE_PASS`.

### Benchmark multi-path antivirus scans

With matching ClamAV and ClamD binaries and the packaged signature database at `/var/lib/clamav`, run the comparison from the checkout. The benchmark starts a temporary daemon under the current account on a private Unix socket.

```sh
PYTHONPATH="$PWD" python3 -B tests/smoke/benchmark_clamav.py --clamd /path/to/clamd
```

One ClamAV 1.5.4 run used three trials with 24 benign 16 KiB files per path. The batch times below are medians, with each batch taken from the corresponding prefix of a four-path trial. Ubuntu VM tests were active on the same host, so these numbers describe the small-file startup cost on that host.

| Paths | Watchdog with `clamscan` | Warm private `clamd` |
| --- | ---: | ---: |
| 1 | 19.737 s | 0.328 s |
| 2 | 38.069 s | 0.454 s |
| 4 | 82.064 s | 0.610 s |

ClamD took 12.813 s to start and used 100.6 MiB of resident memory after the trials. These results support an opt-in daemon for frequent multi-path scans. Keep the existing backend until a daemon integration can reproduce per-path permission and limit reporting, verify signature freshness, and recover safely if the socket is unavailable. [ClamD protocol documentation](https://docs.clamav.net/manual/Usage/ClamdProtocol.html)

For additional source and deployment validation:

```sh
python3 -m compileall -q watchdog deploy/udp
for script in deploy/*.sh; do sh -n "$script" || exit; done
systemd-analyze verify --man=no deploy/*.service deploy/udp/*.service
```


## Vulnerability tracking

Both installers include a persistent systemd timer that runs daily while the monitor is installed and its timer is active. The system-wide timer starts with the monitor. After upgrading a running system-wide installation, restart the monitor using the [containment maintenance procedure](#enable-and-verify-containment) to load the new dependency. The desktop installer starts the user timer directly. Each timer uses a separate unprivileged worker with a 384 MiB memory limit. On Ubuntu, it refreshes Canonical OSV and the [CISA Known Exploited Vulnerabilities catalog](https://github.com/cisagov/kev-data). Other distributions can use the optional Watchdog manifest and CISA catalog.

Open **Sensors → Vulnerabilities** for the last successful public refresh of each feed, any refresh failure, the highest-priority known exploited findings, and fix verification. A feed is stale after 48 hours without a successful public refresh. Watchdog records stale and recovered transitions in **Activity**, including when the scheduled job never ran. Failed refreshes preserve the last successful data.

For an immediate scheduled-worker run, use the appropriate command for the installation:

```sh
systemctl --user start ai-watchdog-observe-vulnerability-refresh.service
sudo systemctl start ai-watchdog-vulnerability-refresh.service
```

Run these commands from the checkout. Use the service's state directory if it differs from the default observe-only checkout.

```sh
python3 -m watchdog vulnerabilities --directory .watchdog refresh
python3 -m watchdog vulnerabilities --directory .watchdog list
python3 -m watchdog vulnerabilities --directory .watchdog updates
python3 -m watchdog vulnerabilities --directory .watchdog evidence --hours 24
```

For the system-wide installation, run vulnerability commands as the service account so SQLite and the monitor have the same file ownership. From the installed application directory, the default state path is `/var/lib/ai-watchdog`.

```sh
cd /opt/ai-watchdog
sudo -u ai-watchdog -- python3 -B -m watchdog vulnerabilities refresh
sudo -u ai-watchdog -- python3 -B -m watchdog vulnerabilities list
```

`refresh` matches Canonical's [Ubuntu OSV feed](https://documentation.ubuntu.com/security/security-updates/osv/) against local dpkg source versions, including packaged Watchdog runtime dependencies. It accepts `--ubuntu-archive PATH` and `--kev-catalog PATH` for offline imports. Supplying a local Ubuntu archive suppresses the online CISA download. Offline imports leave public feed freshness unchanged. Ubuntu archive packages are covered. Snap, manually installed programs, external package feeds, and Ubuntu Pro-only ecosystems are outside current coverage. The downloads do not send the inventory. The archive is expanded incrementally and can take a few minutes.

Watchdog records findings, source status and scan time in the monitor database. The Sensors page and active AI check include the saved summary. A failed refresh preserves prior findings. `list --all` includes entries outside the affected range and removed packages. A `vendor-listed` finding has no known fix threshold and may still be awaiting vendor evaluation. APT update candidates reflect locally cached indexes. A missing or incomparable candidate is reported as unknown. Add `--advisory` to focus on one advisory, `--scope dependency` to filter package findings, or `--limit 0` to return all matching rows.

`list` and `updates` put applicable CISA catalog entries first. To verify remediation, run a refresh after installing updates or rebooting, then use `list --all --advisory CVE-YYYY-NNNN` to see the saved fix status. Watchdog checks the installed source version against the vendor's fix threshold. For a supported Ubuntu kernel, it also compares the [running build signature](https://ubuntu.com/kernel#identifying-a-kernel) with the relevant installed kernel build and advisory. A fixed kernel on disk with an affected build still running is reported as requiring a reboot. The console labels kernel evidence from an earlier boot.

### Verify userspace fixes in running services

After an advisory refresh recognizes a fixed Ubuntu package, the userspace check looks for its executable files and libraries in systemd service processes. It uses device and inode identity to compare loaded files with files owned by the installed package. A replaced mapping keeps the finding open as **Service restart required**. After an operator restarts the service, **Patched files loaded** means Watchdog observed the matching current mappings. An unreadable, stopped, or changed service can remain unverified. Prior observations help attribute removed versioned libraries to their original package. Watchdog observes native executable mappings in host system directories. It does not verify interpreted code, container filesystems, or live process memory contents, and it never restarts monitored services.

The installer adds a check every 15 minutes. The system-wide check collects mapping metadata through a separate, restricted local service. The desktop check sees only services readable by the desktop account. **Sensors → Known vulnerabilities** displays the last check, coverage, and service results. Results need a new check after a reboot, a new advisory report, or 30 minutes without fresh evidence.

Run a check immediately after a service restart, or use the corresponding timer on the next cycle:

```sh
systemctl --user start ai-watchdog-observe-userspace.service
sudo systemctl start ai-watchdog-userspace.service
```

View service details with `vulnerabilities list --all` using the monitor's state directory. Single-advisory details show the service cgroup and any replaced paths. From a desktop checkout, `python3 -m watchdog vulnerabilities --directory .watchdog verify-userspace` checks visible services directly.

To scan Watchdog's own release, place a trusted first-party manifest in `watchdog-advisories.json` in the state directory or pass `--watchdog-advisories PATH`. The optional `available_version` is the current release offered by that manifest. This example uses a fictional advisory.

```json
{
  "available_version": "0.1.1",
  "advisories": [
    {
      "id": "WD-2026-001",
      "severity": "high",
      "events": [{"introduced": "0.1.0"}, {"fixed": "0.1.1"}]
    }
  ]
}
```

For an evidence check, place reviewed rules in the state directory's `vulnerability-rules.json` or pass `--rules PATH`. Each rule must include an authoritative HTTPS reference. Each rule matches a Watchdog event kind with an exact subject, a literal detail substring, or both. A rule can instead match a literal message substring in a specific readable systemd service journal. This example uses fictional indicators.

```json
{
  "rules": [
    {
      "advisory": "WD-2026-001",
      "event_kind": "integrity",
      "subject": "/path/covered/by/the/vendor/notice",
      "reference": "https://example.invalid/vendor/advisory"
    },
    {
      "advisory": "WD-2026-001",
      "journal_unit": "example.service",
      "detail_contains": "vendor-documented diagnostic",
      "reference": "https://example.invalid/vendor/advisory"
    }
  ]
}
```

The evidence check reads existing records. It reports matching indicators, missing rules, and any journal coverage gap. No indicator rules ship enabled. The two [agent skills](skills/) can be installed by copying their directories into an agent's skills directory.
