"""
endpoint_audit.py — Read-only Windows Endpoint Security Audit for SecureVault.

Performs SAFE, READ-ONLY checks only:
  - Never disables services, modifies firewall rules, or changes OS policies.
  - Clearly distinguishes PASS, WARNING, FAIL, and NOT APPLICABLE.
  - Never reports a control as enabled/PASS if status could not be verified.
  - Uses injectable command runner so unit tests can mock OS output cleanly.
"""

import json
import os
import platform
import subprocess
from datetime import datetime, timezone
from typing import Callable

Runner = Callable[[list[str]], tuple[int, str, str]]


def default_runner(cmd: list[str]) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=8, check=False)
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except FileNotFoundError:
        return 127, "", "Command not found."
    except PermissionError:
        return 126, "", "Insufficient permissions."
    except subprocess.TimeoutExpired:
        return 124, "", "Command timed out."
    except Exception as exc:
        return 1, "", str(exc)


def _ps_json(runner: Runner, script: str) -> tuple[bool, object, str]:
    rc, out, err = runner(["powershell", "-NoProfile", "-NonInteractive", "-Command", script])
    if rc != 0:
        return False, None, (err or out or f"Exit code {rc}").strip()
    raw = out.strip()
    if not raw:
        return False, None, "No data returned (may require elevated privileges)."
    try:
        return True, json.loads(raw), ""
    except json.JSONDecodeError:
        return False, None, "Unable to parse PowerShell JSON output."


def _check(name: str, status: str, summary: str, detail: str = "") -> dict:
    return {"name": name, "status": status, "summary": summary, "detail": detail}


def run_endpoint_audit(
    *,
    runner: Runner = default_runner,
    os_name: str | None = None,
    allowed_ports: tuple[int, ...] = (8443,),
) -> dict:
    """Execute read-only host hardening checks and return a structured report."""
    detected_os = os_name or platform.system()
    checked_at = datetime.now(timezone.utc).isoformat()
    checks: list[dict] = []

    if detected_os != "Windows":
        for name in (
            "Windows Firewall Profiles",
            "Windows Defender / Antivirus",
            "Windows Update Service",
            "BitLocker Drive Encryption",
            "SMBv1 Protocol",
            "Remote Registry Service",
            "RDP Exposure",
            "Listening TCP Ports",
        ):
            checks.append(_check(name, "NOT APPLICABLE", f"Host OS is {detected_os}; Windows-specific check skipped."))
        return _summarize(detected_os, checked_at, checks)

    # 1. Windows Firewall active profiles
    ok, data, err = _ps_json(
        runner,
        "Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Json -Compress",
    )
    if not ok:
        checks.append(_check("Windows Firewall Profiles", "WARNING", "Could not verify firewall status.", err))
    else:
        profiles = data if isinstance(data, list) else [data]
        disabled = [p.get("Name") for p in profiles if not p.get("Enabled")]
        if disabled:
            checks.append(_check("Windows Firewall Profiles", "FAIL", f"Disabled profile(s): {', '.join(map(str, disabled))}", "Enable all profiles."))
        else:
            names = ", ".join(str(p.get("Name")) for p in profiles)
            checks.append(_check("Windows Firewall Profiles", "PASS", f"All active firewall profiles enabled ({names})."))

    # 2. Windows Defender / Antivirus status
    ok, data, err = _ps_json(
        runner,
        "Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,AMServiceEnabled | ConvertTo-Json -Compress",
    )
    if not ok:
        checks.append(_check("Windows Defender / Antivirus", "WARNING", "Could not verify Defender status.", err))
    else:
        av = bool(data.get("AntivirusEnabled"))
        rtp = bool(data.get("RealTimeProtectionEnabled"))
        if av and rtp:
            checks.append(_check("Windows Defender / Antivirus", "PASS", "Antivirus and Real-Time Protection are enabled."))
        elif av and not rtp:
            checks.append(_check("Windows Defender / Antivirus", "WARNING", "Antivirus enabled, but Real-Time Protection is OFF."))
        else:
            checks.append(_check("Windows Defender / Antivirus", "FAIL", "Windows Defender Antivirus appears disabled."))

    # 3. Windows Update service status
    ok, data, err = _ps_json(
        runner,
        "Get-Service wuauserv | Select-Object Status,StartType | ConvertTo-Json -Compress",
    )
    if not ok:
        checks.append(_check("Windows Update Service", "WARNING", "Could not verify Windows Update service.", err))
    else:
        start_type = str(data.get("StartType", "")).lower()
        status_str = str(data.get("Status", ""))
        if start_type in ("disabled", "4"):
            checks.append(_check("Windows Update Service", "FAIL", "Windows Update service is Disabled."))
        else:
            checks.append(_check("Windows Update Service", "PASS", f"Windows Update service configured (Status={status_str}, StartType={data.get('StartType')})."))

    # 4. BitLocker drive encryption (OS volume C:)
    ok, data, err = _ps_json(
        runner,
        "Get-BitLockerVolume -MountPoint 'C:' | Select-Object ProtectionStatus,VolumeStatus | ConvertTo-Json -Compress",
    )
    if not ok:
        checks.append(_check("BitLocker Drive Encryption", "WARNING", "Unverified (commonly requires Administrator privileges).", err))
    else:
        prot = str(data.get("ProtectionStatus", "")).lower()
        if prot in ("on", "1"):
            checks.append(_check("BitLocker Drive Encryption", "PASS", "OS drive C: BitLocker protection is ON."))
        else:
            checks.append(_check("BitLocker Drive Encryption", "WARNING", f"OS drive C: BitLocker ProtectionStatus={data.get('ProtectionStatus')}."))

    # 5. SMBv1 protocol status
    ok, data, err = _ps_json(
        runner,
        "Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol | ConvertTo-Json -Compress",
    )
    if not ok:
        checks.append(_check("SMBv1 Protocol", "WARNING", "Could not verify SMBv1 configuration.", err))
    else:
        smb1 = bool(data.get("EnableSMB1Protocol"))
        if smb1:
            checks.append(_check("SMBv1 Protocol", "FAIL", "Legacy SMBv1 is ENABLED (high ransomware/worm risk)."))
        else:
            checks.append(_check("SMBv1 Protocol", "PASS", "Legacy SMBv1 is disabled."))

    # 6. Remote Registry service
    ok, data, err = _ps_json(
        runner,
        "Get-Service RemoteRegistry | Select-Object Status,StartType | ConvertTo-Json -Compress",
    )
    if not ok:
        checks.append(_check("Remote Registry Service", "WARNING", "Could not verify RemoteRegistry service.", err))
    else:
        st = str(data.get("Status", "")).lower()
        if st in ("running", "4"):
            checks.append(_check("Remote Registry Service", "WARNING", "RemoteRegistry service is currently Running."))
        else:
            checks.append(_check("Remote Registry Service", "PASS", f"RemoteRegistry is not running (Status={data.get('Status')}, StartType={data.get('StartType')})."))

    # 7. RDP exposure
    ok, data, err = _ps_json(
        runner,
        "(Get-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -Name fDenyTSConnections).fDenyTSConnections | ConvertTo-Json -Compress",
    )
    if not ok:
        checks.append(_check("RDP Exposure", "WARNING", "Could not verify RDP setting.", err))
    else:
        # 1 = RDP denied (safer), 0 = RDP enabled
        if int(data) == 1:
            checks.append(_check("RDP Exposure", "PASS", "Remote Desktop (RDP) connections are disabled."))
        else:
            checks.append(_check("RDP Exposure", "WARNING", "Remote Desktop (RDP) is ENABLED — restrict to LAN/VPN only."))

    # 8. Listening TCP ports check (flags non-loopback high-risk listeners)
    ok, data, err = _ps_json(
        runner,
        "Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort | Sort-Object LocalPort -Unique | ConvertTo-Json -Compress",
    )
    if not ok:
        checks.append(_check("Listening TCP Ports", "WARNING", "Could not inspect listening TCP ports.", err))
    else:
        rows = data if isinstance(data, list) else [data]
        risky_ports = {21, 23, 80, 139, 445, 3389, 5000}
        flagged = []
        for r in rows:
            addr = str(r.get("LocalAddress", ""))
            port = int(r.get("LocalPort", 0))
            if addr not in ("127.0.0.1", "::1") and port in risky_ports and port not in allowed_ports:
                flagged.append(f"{addr}:{port}")
        if flagged:
            checks.append(_check(
                "Listening TCP Ports",
                "WARNING",
                f"Non-loopback sensitive listener(s): {', '.join(flagged[:6])}",
                "Verify only needed services are exposed and restricted by firewall policy.",
            ))
        else:
            checks.append(_check("Listening TCP Ports", "PASS", f"No high-risk non-loopback listeners found ({len(rows)} unique port(s) checked)."))

    return _summarize(detected_os, checked_at, checks)


def _summarize(os_name: str, checked_at: str, checks: list[dict]) -> dict:
    counts = {"PASS": 0, "WARNING": 0, "FAIL": 0, "NOT APPLICABLE": 0}
    for c in checks:
        counts[c["status"]] = counts.get(c["status"], 0) + 1
    return {
        "os": os_name,
        "checked_at": checked_at,
        "checks": checks,
        "counts": counts,
    }


def main() -> int:
    report = run_endpoint_audit()
    print(f"\n=== SecureVault Read-Only Endpoint Security Audit ({report['os']}) ===")
    print(f"Checked at: {report['checked_at']}")
    c = report["counts"]
    print(f"Summary   : PASS={c['PASS']}  WARNING={c['WARNING']}  FAIL={c['FAIL']}  N/A={c['NOT APPLICABLE']}\n")
    for item in report["checks"]:
        print(f"[{item['status']:<14}] {item['name']}: {item['summary']}")
        if item["detail"]:
            print(f"                 Note: {item['detail']}")
    print("\nNote: Read-only audit only. No OS services or policies were modified.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
