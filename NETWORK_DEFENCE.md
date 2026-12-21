# SecureVault Micro-Finance — Network & Endpoint Defence Guide

**Course:** CSC232 — Information Security (Fall 2026)  
**Scenario Topology:** Modest office network of **three machines** (`1` application/DB server + `2` staff workstations) on a private LAN (example subnet: `192.168.10.0/24`).

---

## 1. Office Network Architecture

```text
 [ Office Router / Gateway: 192.168.10.1 ]
             |
   (Private LAN Switch — 192.168.10.0/24)
   +---------+----------------+------------------+
   |                          |                  |
[SecureVault Server]   [Officer PC #1]    [Auditor/Admin PC #2]
 192.168.10.10          192.168.10.20      192.168.10.21
 - HTTPS TCP 8443 ONLY  - Browser only     - Browser only
 - Host firewall ON     - Standard user    - Standard user
 - net_monitor.py       - No DB/key access - No DB/key access
```

> **Development safety default:** `app.py` binds to `127.0.0.1:8443` by default so your laptop never exposes the app to untrusted Wi-Fi networks unintentionally. To serve the office LAN on the dedicated server machine, explicitly set `SECUREVAULT_HOST=192.168.10.10` in `.env` **after** applying the firewall rule restricting port `8443` to `192.168.10.0/24`.

---

## 2. Firewall Policy (`firewall_policy.ps1`)

The provided PowerShell script defaults to **`-DryRun`** (prints rules safely without modifying your firewall). Apply only as Administrator on the dedicated server machine:

| Rule Name | Direction | Protocol / Port | Remote Scope | Action | Purpose |
| --- | --- | --- | --- | --- | --- |
| `SecureVault-Allow-HTTPS-LAN` | Inbound | TCP `8443` | `192.168.10.0/24` (Private/Domain) | **Allow** | Permit authorized office staff to reach HTTPS portal |
| `SecureVault-Block-HTTPS-External` | Inbound | TCP `8443` | Internet / outside LAN | **Block** | Prevent external exposure if router port-forwarded accidentally |
| `SecureVault-Block-Plain-HTTP` | Inbound | TCP `80`, `5000` | Any | **Block** | Prevent accidental unencrypted HTTP fallback |

### Safe Commands
```powershell
# Preview rules safely (no changes made)
.\firewall_policy.ps1

# Apply on dedicated server machine (Administrator PowerShell only)
.\firewall_policy.ps1 -OfficeSubnet "192.168.10.0/24" -Apply

# Verify applied rules
Get-NetFirewallRule -DisplayName "SecureVault-*" | Format-Table DisplayName, Enabled, Action, Direction

# Rollback completely
.\firewall_policy.ps1 -Rollback
```

---

## 3. Server & Workstation Hardening Checklist

| Area | Control | Stakeholder Protected |
| --- | --- | --- |
| **OS Updates** | Enable automatic security updates on Windows/Linux server & both workstations; patch monthly. | IT Operations |
| **Firewall** | Keep host firewall enabled with default-deny inbound; apply `firewall_policy.ps1` rules on server. | IT Ops, Customers |
| **Account Hygiene** | Unique strong passphrases; disable Guest/unused local accounts; enable screen auto-lock (5 min). | All |
| **Least Privilege** | Loan officers & auditors run as **standard OS users** (no local Admin); server app runs under a dedicated low-privilege account. | Customers, Compliance |
| **Minimal Services** | Disable unnecessary inbound services (SMB sharing on public/guest, Telnet, FTP, unused dev servers on port 5000). | IT Operations |
| **Endpoint Protection** | Windows Defender (or equivalent AV) real-time protection enabled + weekly quick scan; block USB autorun. | IT Operations |
| **Backups** | Daily encrypted backup of `securevault.db` stored offline / separate drive; test restore quarterly. | Compliance, IT Ops |
| **Key Storage** | Restrict NTFS/POSIX permissions on `.env`, `key.pem`, and `ed25519_private.pem` to the server service account only; exclude from Git (`.gitignore`). | Customers, Auditors |
| **Restricted Admin Access** | No remote RDP/SSH exposed to the internet; administrative actions require physical console or LAN + MFA. | IT Operations |

---

## 4. ARP Anomaly Monitor (`net_monitor.py`)

`net_monitor.py` is a **read-only, defensive** Python tool that inspects local OS ARP tables (`arp -a` on Windows, `arp -n` on Linux/macOS) and integrates directly with SecureVault's existing SHA-256 hash-chained `audit_log` (**no second database**).

### Commands
```powershell
# Single read-only snapshot of current host ARP table
.\venv\Scripts\python.exe net_monitor.py --once

# Continuous monitoring (default: poll every 10s, threshold=2 changes in 60s)
.\venv\Scripts\python.exe net_monitor.py --watch --interval 10 --threshold 2 --window 60

# Safe simulated ARP-spoofing demo (never sends attack packets!)
.\venv\Scripts\python.exe net_monitor.py --simulate gateway-spoof
.\venv\Scripts\python.exe net_monitor.py --simulate duplicate-mac --dry-run
```

Observed alerts log as **`NETWORK_ALERT`** with `[OBSERVED]`. Simulated demonstration alerts log as **`NETWORK_ALERT_SIMULATED`** with `[SIMULATED]` so auditors can never confuse a viva demo with a real attack.

---

## 5. Read-Only Endpoint Security Audit (`endpoint_audit.py`)

In addition to the hardening checklist, SecureVault includes a **read-only** Windows endpoint audit accessible both from the CLI and from the Admin web portal (`/endpoint-audit`). It never modifies services, policies, or firewall rules, and never falsely reports an unverified control as `PASS`.

```powershell
.\venv\Scripts\python.exe endpoint_audit.py
```

Checks performed: Windows Firewall profiles, Windows Defender / Antivirus & Real-Time Protection, Windows Update service, BitLocker OS volume (`C:`), SMBv1 protocol status, Remote Registry service, RDP exposure (`fDenyTSConnections`), and risky non-loopback listening TCP ports (`21, 23, 80, 139, 445, 3389, 5000`).

Statuses returned: **`PASS`**, **`WARNING`** (including unverified/unprivileged checks such as BitLocker without elevation), **`FAIL`**, or **`NOT APPLICABLE`** (on non-Windows hosts).

Actual host baseline recorded on 2026-12-21: **`PASS=6, WARNING=2, FAIL=0, N/A=0`** (BitLocker unverified without elevation; local non-loopback SMB/NetBIOS ports `139`/`445` flagged for LAN firewall review).

---

## 6. Detection vs. False-Positive Trade-Off

| Parameter | Default | Rationale |
| --- | --- | --- |
| **Monitored signal** | Unicast IP → MAC mappings in local ARP cache (ignores broadcast `ff:ff:ff:ff:ff:ff`, multicast `224.*` / `01:00:5e:*`, loopback `127.*`) | Focuses strictly on spoofable unicast hosts (server, gateway, staff PCs). |
| **MAC-flap threshold** | **`2` changes per IP within `60` seconds** | A single change (`1`) can happen harmlessly during DHCP lease renewal, NIC reconnect, or VM reboot. Requiring **≥2 changes inside 60s** suppresses routine churn while catching active ARP-spoofing re-broadcasts. |
| **Duplicate-MAC threshold** | **`2` distinct unicast IPs sharing one MAC** | Immediately flags classic spoofers impersonating both gateway and host. |

### Expected False Positives
* **Proxy ARP / Router / Hotspot environments:** A legitimate Wi-Fi router or VM bridge may map multiple IPs to its own MAC.
* **Rapid Failover / Load Balancers:** Virtual IPs intentionally swap MACs during failover (not present on this 3-machine LAN, so low risk here).
* **DHCP Re-assignments:** Occasional IP reuse during short lease renewals can trigger a single change (absorbed by `threshold=2`).

### Known Limitations (Explicit Honesty)
* `net_monitor.py` is **not** a complete IDS/IPS (such as Suricata/Snort): it does not perform deep packet inspection, detect encrypted C2 traffic, detect DNS spoofing, or block malicious frames automatically.
* A slow, patient attacker sending only **1 forged ARP frame every 2 minutes** could stay under the `2 changes / 60s` sliding window. Tightening the window to 300s improves catch rate at the cost of slightly higher DHCP noise.
* On a production switch, pair host monitoring with **Dynamic ARP Inspection (DAI)**, **DHCP Snooping**, and **static ARP entries** for the gateway and server.
