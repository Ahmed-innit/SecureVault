"""
net_monitor.py — Defensive ARP / IP-to-MAC Anomaly Monitor for SecureVault.

Monitors local OS ARP cache observations (read-only — never sends attack packets
or modifies network state). Detects:
  1. Repeated unexpected IP-to-MAC mapping changes within a sliding time window
     (potential ARP spoofing / Man-in-the-Middle indicator).
  2. Duplicate non-broadcast MAC addresses claiming multiple distinct unicast IPs
     above a configurable threshold (possible spoofing or misconfiguration).

Confirmed alerts are written directly to SecureVault's existing SHA-256
hash-chained `audit_log` table — NO separate database is created.

Usage examples:
  python net_monitor.py --once
  python net_monitor.py --watch --interval 10 --threshold 2 --window 60
  python net_monitor.py --simulate gateway-spoof
  python net_monitor.py --simulate duplicate-mac --dry-run
"""

import argparse
import os
import re
import subprocess
import sys
import time
from collections import defaultdict, deque
from datetime import datetime, timezone

from crypto_utils import AuditChainCorruptedError, BASE_DIR, append_audit_event

DEFAULT_DB = os.path.join(BASE_DIR, "securevault.db")
DEFAULT_THRESHOLD = 2      # Suspicious MAC changes per IP within window before alerting
DEFAULT_WINDOW_SEC = 60    # Sliding window in seconds (balances detection vs. DHCP noise)
DEFAULT_INTERVAL_SEC = 10  # Polling interval in watch mode

# Regex matches Windows `arp -a` rows: 192.168.1.1   aa-bb-cc-dd-ee-ff   dynamic
WIN_ARP_RE = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})\s+(\w+)"
)
# Regex matches Linux/macOS `arp -n` rows
NIX_ARP_RE = re.compile(
    r"(\d{1,3}(?:\.\d{1,3}){3})\s+.*?([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})"
)


def normalize_mac(mac: str) -> str:
    return mac.strip().lower().replace("-", ":")


def is_ignored_entry(ip: str, mac: str) -> bool:
    """Exclude broadcast, multicast, incomplete, and loopback entries to avoid false alarms."""
    if mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
        return True
    first_octet = int(ip.split(".")[0])
    if first_octet >= 224 or first_octet == 127:
        return True
    # Ignore IPv4 multicast MAC prefix 01:00:5e:*
    if mac.startswith("01:00:5e:"):
        return True
    return False


def parse_arp_output(output: str) -> dict[str, str]:
    """Parse OS ARP command output into a {ip: normalized_mac} dictionary."""
    table: dict[str, str] = {}
    for line in output.splitlines():
        m = WIN_ARP_RE.match(line)
        if m:
            ip, mac, entry_type = m.group(1), normalize_mac(m.group(2)), m.group(3).lower()
            if entry_type == "static" and is_ignored_entry(ip, mac):
                continue
            if not is_ignored_entry(ip, mac):
                table[ip] = mac
            continue
        m2 = NIX_ARP_RE.search(line)
        if m2:
            ip, mac = m2.group(1), normalize_mac(m2.group(2))
            if not is_ignored_entry(ip, mac):
                table[ip] = mac
    return table


def read_local_arp_table() -> tuple[dict[str, str], str | None]:
    """Read local ARP cache safely using built-in OS tools. Never elevates privileges."""
    try:
        if os.name == "nt":
            proc = subprocess.run(
                ["arp", "-a"], capture_output=True, text=True, timeout=5, check=False
            )
        else:
            proc = subprocess.run(
                ["arp", "-n"], capture_output=True, text=True, timeout=5, check=False
            )
        if proc.returncode != 0:
            err = (proc.stderr or "ARP command returned non-zero status").strip()
            return {}, f"Unable to read ARP table: {err}"
        return parse_arp_output(proc.stdout), None
    except FileNotFoundError:
        return {}, "System 'arp' utility is not available on this host."
    except PermissionError:
        return {}, "Insufficient permissions to query network ARP cache."
    except subprocess.TimeoutExpired:
        return {}, "Timed out while reading local ARP cache."
    except Exception as exc:
        return {}, f"Unexpected error reading ARP table: {exc}"


class ArpAnomalyDetector:
    """Stateful threshold-based ARP anomaly detector.

    Detection vs. false-positive rule:
      - A single MAC change (e.g., DHCP lease renewal or VM NIC restart) is recorded
        as baseline drift and does NOT trigger a high-severity alert.
      - Reaching `change_threshold` changes for the same IP within `window_seconds`
        triggers an alert (default: 2 changes within 60 seconds).
      - A single unicast MAC mapping to `duplicate_threshold` or more distinct IPs
        (default: 2) triggers a duplicate-MAC alert (note: can also occur on NAT/router
        proxies, so treat as an indicator for operator investigation).
    """

    def __init__(
        self,
        change_threshold: int = DEFAULT_THRESHOLD,
        window_seconds: int = DEFAULT_WINDOW_SEC,
        duplicate_threshold: int = 2,
    ):
        self.change_threshold = max(1, int(change_threshold))
        self.window_seconds = max(1, int(window_seconds))
        self.duplicate_threshold = max(2, int(duplicate_threshold))
        self.last_seen: dict[str, str] = {}
        self.change_history: dict[str, deque[float]] = defaultdict(deque)
        self.alerted_duplicates: set[tuple[str, tuple[str, ...]]] = set()

    def process_snapshot(
        self,
        snapshot: dict[str, str],
        *,
        timestamp: float | None = None,
        simulated: bool = False,
    ) -> list[dict]:
        """Evaluate one ARP snapshot and return any confirmed alert dicts."""
        now_ts = timestamp if timestamp is not None else time.time()
        alerts: list[dict] = []
        source_tag = "SIMULATED" if simulated else "OBSERVED"
        action = "NETWORK_ALERT_SIMULATED" if simulated else "NETWORK_ALERT"

        # 1. Track repeated IP -> MAC flaps within sliding time window
        for ip, mac in sorted(snapshot.items()):
            prev_mac = self.last_seen.get(ip)
            if prev_mac is None:
                self.last_seen[ip] = mac
                continue

            if mac != prev_mac:
                self.last_seen[ip] = mac
                dq = self.change_history[ip]
                dq.append(now_ts)
                # Drop observations outside the sliding window
                while dq and (now_ts - dq[0]) > self.window_seconds:
                    dq.popleft()

                if len(dq) >= self.change_threshold:
                    alerts.append({
                        "action": action,
                        "source": source_tag,
                        "rule": "ARP_MAC_FLAP",
                        "ip": ip,
                        "timestamp": datetime.fromtimestamp(now_ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                        "explanation": (
                            f"Single MAC changes can occur during DHCP renewal; "
                            f"{len(dq)} transitions in {self.window_seconds}s exceeded threshold={self.change_threshold}."
                        ),
                        "details": (
                            f"[{source_tag}] ARP spoofing indicator: {ip} changed MAC "
                            f"{len(dq)} time(s) within {self.window_seconds}s "
                            f"(latest transition {prev_mac} -> {mac}; threshold={self.change_threshold})"
                        ),
                    })

        # 2. Detect one MAC claiming multiple distinct unicast IP addresses
        mac_to_ips: dict[str, list[str]] = defaultdict(list)
        for ip, mac in sorted(snapshot.items()):
            mac_to_ips[mac].append(ip)

        for mac, ips in sorted(mac_to_ips.items()):
            if len(ips) >= self.duplicate_threshold:
                sig = (mac, tuple(sorted(ips)))
                if sig not in self.alerted_duplicates:
                    self.alerted_duplicates.add(sig)
                    alerts.append({
                        "action": action,
                        "source": source_tag,
                        "rule": "DUPLICATE_MAC",
                        "ip": ", ".join(ips),
                        "timestamp": datetime.fromtimestamp(now_ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                        "explanation": (
                            "One unicast MAC address claimed multiple distinct IPs; verify this is not "
                            "a proxy-ARP router or NAT bridge before treating as malicious."
                        ),
                        "details": (
                            f"[{source_tag}] Duplicate MAC indicator: {mac} claimed "
                            f"{len(ips)} IPs ({', '.join(ips)}) "
                            f"(threshold={self.duplicate_threshold}; verify gateway/proxy)"
                        ),
                    })

        return alerts


def build_simulated_snapshots(scenario: str) -> list[tuple[float, dict[str, str]]]:
    """Return safe, deterministic synthetic ARP observations for viva demonstration."""
    base = time.time()
    if scenario == "gateway-spoof":
        return [
            (base, {"192.168.10.1": "aa:bb:cc:11:22:01", "192.168.10.20": "aa:bb:cc:11:22:20"}),
            # First MAC change: single transition (below default threshold=2 -> no alert yet)
            (base + 12, {"192.168.10.1": "de:ad:be:ef:00:99", "192.168.10.20": "aa:bb:cc:11:22:20"}),
            # Second MAC change within 60s window -> crosses threshold -> ALERT
            (base + 25, {"192.168.10.1": "aa:bb:cc:11:22:01", "192.168.10.20": "aa:bb:cc:11:22:20"}),
        ]
    elif scenario == "duplicate-mac":
        return [
            (base, {
                "192.168.10.1": "de:ad:be:ef:00:99",
                "192.168.10.10": "de:ad:be:ef:00:99",
                "192.168.10.20": "aa:bb:cc:11:22:20",
            }),
        ]
    raise ValueError(f"Unknown simulation scenario: {scenario}")


def record_alerts(alerts: list[dict], db_path: str, *, dry_run: bool = False) -> int:
    logged = 0
    for alert in alerts:
        ts_utc = alert.get("timestamp") or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        print(f"[ALERT] [{ts_utc}] {alert['action']}: {alert['details']}")
        if not dry_run:
            try:
                append_audit_event(db_path, "NET_MONITOR", alert["action"], alert["details"])
                logged += 1
            except AuditChainCorruptedError as exc:
                print(f"[CRITICAL] Refused to append alert because audit chain is corrupted: {exc}")
    return logged


def main() -> int:
    parser = argparse.ArgumentParser(description="SecureVault defensive ARP anomaly monitor.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--once", action="store_true", help="Inspect current ARP table once and exit.")
    mode.add_argument("--watch", action="store_true", help="Continuously poll ARP table.")
    mode.add_argument(
        "--simulate",
        choices=["gateway-spoof", "duplicate-mac"],
        help="Run a safe simulated attack observation (never touches real network traffic).",
    )
    parser.add_argument("--interval", type=int, default=DEFAULT_INTERVAL_SEC, help="Poll interval in seconds (default: 10).")
    parser.add_argument("--threshold", type=int, default=DEFAULT_THRESHOLD, help="MAC changes per IP before alerting (default: 2).")
    parser.add_argument("--window", type=int, default=DEFAULT_WINDOW_SEC, help="Sliding window in seconds (default: 60).")
    parser.add_argument("--db", default=DEFAULT_DB, help="Path to SecureVault SQLite database.")
    parser.add_argument("--dry-run", action="store_true", help="Print alerts without writing to audit_log.")
    args = parser.parse_args()

    detector = ArpAnomalyDetector(change_threshold=args.threshold, window_seconds=args.window)

    if args.simulate:
        print(f"[*] Running SAFE SIMULATED scenario '{args.simulate}' (threshold={args.threshold}, window={args.window}s)...")
        total_alerts = 0
        for idx, (ts, snap) in enumerate(build_simulated_snapshots(args.simulate), start=1):
            print(f"    Observation #{idx}: {snap}")
            alerts = detector.process_snapshot(snap, timestamp=ts, simulated=True)
            if not alerts:
                print("    -> Below alert threshold (no alert triggered; avoids false positives).")
            else:
                record_alerts(alerts, args.db, dry_run=args.dry_run)
                total_alerts += len(alerts)
        status = "dry-run (not written to DB)" if args.dry_run else f"logged to {args.db}"
        print(f"[+] Simulation complete: {total_alerts} alert(s) triggered ({status}).")
        return 0

    if not args.watch:
        snapshot, err = read_local_arp_table()
        if err:
            print(f"[!] {err}")
            return 1
        ts_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        print(f"[*] {ts_str} — Observed {len(snapshot)} valid unicast ARP entries.")
        for ip, mac in sorted(snapshot.items()):
            print(f"    {ip:<16} -> {mac}")
        alerts = detector.process_snapshot(snapshot, simulated=False)
        if alerts:
            record_alerts(alerts, args.db, dry_run=args.dry_run)
        else:
            print("[+] No ARP anomalies detected in single snapshot.")
        return 0

    print(
        f"[*] Watching local ARP table every {args.interval}s "
        f"(threshold={args.threshold} changes / {args.window}s). Press Ctrl+C to stop."
    )
    try:
        while True:
            snapshot, err = read_local_arp_table()
            if err:
                print(f"[!] {err}")
            else:
                alerts = detector.process_snapshot(snapshot, simulated=False)
                if alerts:
                    record_alerts(alerts, args.db, dry_run=args.dry_run)
            time.sleep(max(1, args.interval))
    except KeyboardInterrupt:
        print("\n[*] Network monitor stopped cleanly.")
        return 0


if __name__ == "__main__":
    sys.exit(main())
