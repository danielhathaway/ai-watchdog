"""ClamAV readiness, scan execution, and background scheduling."""
import logging
import os
import re
import subprocess
import tempfile
import threading
import time
from datetime import datetime, timezone

from . import clamd_backend, store, system_checks
from .common import BOOT_ID

CLAMSCAN = "/usr/bin/clamscan"
ANTIVIRUS_TIMEOUT = 900
ANTIVIRUS_SIGNATURE_MAX_DAYS = 7
ANTIVIRUS_RETRY_SECONDS = 300


def readiness(now):
    try:
        output = subprocess.run(
            [CLAMSCAN, "--version"], capture_output=True, text=True, errors="replace", check=True,
            timeout=3, env={**os.environ, "LC_ALL": "C", "TZ": "UTC"},
        ).stdout.strip()
    except FileNotFoundError:
        return {"state": "missing-scanner"}
    except (OSError, subprocess.SubprocessError):
        return {"state": "unavailable"}
    engine, build, date = (output.split("/", 2) + ["", ""])[:3]
    if not engine.startswith("ClamAV "):
        return {"state": "unavailable"}
    if not build and not date:
        return {"state": "missing-signatures", "engine": engine}
    try:
        published = datetime.strptime(date, "%a %b %d %H:%M:%S %Y").replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return {"state": "unavailable", "engine": engine}
    state = "stale-signatures" if now - published > ANTIVIRUS_SIGNATURE_MAX_DAYS * 86400 else "ready"
    return {"state": state, "engine": engine, "signatures_at": published, "signature_version": build}


def scan_path(path, timeout):
    report = {"path": path, "status": "warn", "files_scanned": None, "scan_errors": 0,
              "access_errors": 0, "limit_hits": 0, "detections": 0}
    if timeout <= 0:
        return {**report, "detail": "Scan time limit reached before this path was scanned."}
    try:
        with tempfile.TemporaryFile() as output:
            scan = subprocess.run(
                [CLAMSCAN, "--suppress-ok-results", "--recursive", "--cross-fs=no", "--follow-dir-symlinks=0",
                 "--follow-file-symlinks=0", "--official-db-only=yes", "--alert-exceeds-max=yes",
                 f"--fail-if-cvd-older-than={ANTIVIRUS_SIGNATURE_MAX_DAYS}", "--", path],
                stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT, timeout=timeout,
                env={**os.environ, "LC_ALL": "C"},
            )
            size = output.seek(0, os.SEEK_END)
            output.seek(max(0, size - 4096))
            summary = output.read().decode("utf-8", errors="replace").rpartition("----------- SCAN SUMMARY -----------")[2]
            output.seek(0)
            findings = []
            detection_lines = 0
            diagnostic = ""
            for raw in output:
                line = raw.decode("utf-8", errors="replace").rstrip("\n")
                if line.endswith(" FOUND"):
                    signature = line.rpartition(": ")[2]
                    if signature.startswith(("Heuristics.Limits.Exceeded.", "Heuristics.Limits.Exceeded FOUND")):
                        report["limit_hits"] += 1
                    else:
                        detection_lines += 1
                        if len(findings) < 5:
                            findings.append(line[:512])
                elif line.endswith(("Access denied", "Permission denied", "Can't open directory.")):
                    report["access_errors"] += 1
                    if not diagnostic:
                        diagnostic = line[:300]
                elif not diagnostic and ("ERROR:" in line or line.startswith("WARNING:")):
                    diagnostic = line[:300]
    except FileNotFoundError:
        return {**report, "detail": "ClamAV was not found at /usr/bin/clamscan."}
    except subprocess.TimeoutExpired:
        return {**report, "detail": f"The scan exceeded {ANTIVIRUS_TIMEOUT // 60} minutes."}
    except OSError:
        return {**report, "detail": "Watchdog could not run ClamAV or collect its report."}

    fields = dict(re.findall(r"^(Scanned files|Infected files|Total errors): (\d+)$", summary, re.MULTILINE))
    scanned = int(fields["Scanned files"]) if "Scanned files" in fields else None
    errors = int(fields.get("Total errors", 0))
    limits = report["limit_hits"]
    reported = int(fields.get("Infected files", 0))
    # ClamAV versions differ in whether limit alerts count as infected files or scan errors.
    detections = 0
    if reported or scan.returncode == 1:
        detections = max(min(detection_lines, reported or 1), reported - limits,
                         int(scan.returncode == 1 and not limits))
    report.update(files_scanned=scanned, scan_errors=errors, detections=detections)
    if detections:
        detail = f"ClamAV reported {detections} infected files."
        if findings:
            detail += " " + " · ".join(findings)
        return {**report, "status": "fail", "detail": detail}
    if limits:
        detail = f"ClamAV reported {limits} file or archive limit hits."
        return {**report, "detail": detail}
    if scan.returncode != 0 or errors or report["access_errors"]:
        detail = f"ClamAV could not complete the scan (exit {scan.returncode})."
        return {**report, "detail": (detail + " " + diagnostic).rstrip()}
    if scanned is None:
        return {**report, "detail": "ClamAV did not provide a scan summary."}
    if not scanned:
        return {**report, "status": "skipped", "detail": "ClamAV did not scan any files in this path."}
    return {**report, "status": "pass", "detail": f"No malware reported across {scanned} scanned files."}


def scan(paths, *, daemon=None):
    deadline = time.monotonic() + ANTIVIRUS_TIMEOUT
    coverage = []
    fallback = None
    if daemon is not None:
        try:
            daemon.prepare(readiness(time.time()), deadline)
        except (clamd_backend.ClamDError, OSError) as error:
            fallback = str(error)
    for path in paths:
        started = time.monotonic()
        remaining = timeout = deadline - started
        partial = None
        if daemon is not None and fallback is None:
            try:
                row = daemon.scan_path(path, deadline)
            except (clamd_backend.ClamDError, OSError) as error:
                fallback = str(error)
                partial = error.partial if isinstance(error, clamd_backend.ClamDError) else None
                timeout = deadline - time.monotonic()
        if daemon is None or fallback is not None:
            row = {**scan_path(path, timeout), "backend": "clamscan"}
            if partial is not None and row["status"] != "fail":
                row = {**partial, "detail": partial["detail"] + " The scan was interrupted after this detection."}
            if fallback:
                row["fallback"] = fallback
        coverage.append({**row, "duration_seconds": round(time.monotonic() - started, 3) if remaining > 0 else None})
    detections = [row for row in coverage if row["status"] == "fail"]
    incomplete = [row for row in coverage if row["status"] == "warn"]
    scanned = [row["files_scanned"] for row in coverage if row["files_scanned"] is not None]
    totals = {key: sum(row[key] for row in coverage) for key in ("scan_errors", "limit_hits", "access_errors")}
    if detections:
        status = "fail"
        detail = " · ".join(row["detail"] for row in detections[:5])
        if incomplete or any(totals.values()):
            detail += " Some files could not be scanned."
    elif incomplete:
        status = "warn"
        detail = incomplete[0]["detail"] if len(coverage) == 1 else f"ClamAV could not complete {len(incomplete)} scan paths."
    elif sum(scanned):
        status = "pass"
        detail = f"No malware reported across {sum(scanned)} scanned files."
    else:
        status = "skipped"
        detail = "ClamAV did not scan any files in the configured paths."
    return {**system_checks.result("clamav", "ClamAV malware scan", status, detail), **totals,
            "files_scanned": sum(scanned) if scanned else None, "coverage": coverage}


def next_scan_at(report, now):
    at = report.get("at", 0)
    if report.get("boot_id") != BOOT_ID or not 0 < at <= now:
        return now
    interval = report["interval_minutes"] * 60
    if any(row["status"] == "warn" or row.get("scan_errors") or row.get("limit_hits") or
           any(path["status"] == "warn" for path in row.get("coverage", [])) for row in report["checks"]):
        interval = min(interval, ANTIVIRUS_RETRY_SECONDS)
    return at + interval


class AntivirusWorker:
    def __init__(self, monitor):
        self.monitor = monitor
        self.paths = monitor.settings["antivirus_paths"]
        self.lock = threading.Lock()
        self.requested = threading.Event()
        self.running = False
        self.readiness = {"state": "checking"}
        self.daemon = clamd_backend.ClamD() if monitor.settings.get("antivirus_clamd") else None

    def shutdown(self):
        if self.daemon is not None:
            self.daemon.close()

    def request(self):
        with self.lock:
            if self.running or self.requested.is_set():
                return False
            self.requested.set()
            return True

    def status(self, report, now):
        with self.lock:
            return {**report, "paths": self.paths, "readiness": self.readiness,
                    "running": self.running or self.requested.is_set(), "next_at": next_scan_at(report, now)}

    def scan_if_due(self):
        with store.connect(self.monitor.database) as db:
            report = system_checks.read(db, self.monitor.settings)["antivirus"]
        now = time.time()
        with self.lock:
            if self.running or (not self.requested.is_set() and now < next_scan_at(report, now)):
                return
            self.running = True
            self.requested.clear()
        try:
            row = scan(self.paths, daemon=self.daemon)
            system_checks.save(self.monitor.database, "antivirus", time.time(), [row], paths=self.paths)
        finally:
            with self.lock:
                self.running = False

    def run(self):
        next_probe = 0
        while not self.monitor.stop.is_set():
            if not self.monitor.ready.is_set():
                self.monitor.stop.wait(1)
                continue
            try:
                if time.monotonic() >= next_probe:
                    state = readiness(time.time())
                    with self.lock:
                        self.readiness = state
                    next_probe = time.monotonic() + 60
                self.scan_if_due()
            except Exception:
                logging.exception("Antivirus check failed")
                self.monitor.stop.wait(5)
            self.requested.wait(5)
