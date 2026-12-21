# SecureVault Micro-Finance

**CSC232 — Information Security Final Lab Project (Fall 2026)**  
*COMSATS University Islamabad — Department of Computer Science*

> *"Trust is built on evidence."*

SecureVault is an internal micro-finance lending portal designed for a three-machine office network (`1` server + `2` staff workstations). It integrates **Argon2id + TOTP MFA (with replay protection)**, **AES-256-GCM field encryption with AAD binding**, **Ed25519 canonical v2 loan signatures**, **RBAC + IDOR enforcement**, **CSRF & strict security headers**, **masked PII with logged Reveal controls**, **defensive ARP anomaly monitoring**, **read-only Windows endpoint security auditing**, and a **versioned SHA-256 → keyed HMAC-SHA256 audit chain** into one cohesive system.

---

## Project Structure

```text
securevault/
├── app.py                        # Hardened Flask HTTPS app, RBAC, CSRF, Reveal, Timeline & Endpoint Audit
├── crypto_utils.py               # Key validation/separation, Argon2id, TOTP replay check, AES-GCM AAD, Ed25519 v1/v2, HMAC-SHA256 audit chain
├── endpoint_audit.py             # Read-only Windows host hardening audit (PASS/WARNING/FAIL/N/A)
├── net_monitor.py                # Defensive ARP anomaly monitor -> audit_log integration
├── firewall_policy.ps1           # Dry-run-first Windows Firewall policy for 3-machine LAN
├── harden_key_permissions.ps1    # Read-only-first NTFS ACL hardening helper for key files
├── benchmark_crypto.py           # Real hardware crypto performance benchmark
├── migrate_aad.py                # Non-destructive legacy -> v2 AAD ciphertext migration tool
├── migrate_security_v2.py        # Non-destructive v1 -> v2 HMAC-SHA256 audit & canonical signing migration
├── init_db.py                    # Fresh DB initializer (refuses overwrite without --force)
├── schema.sql                    # SQLite schema (includes v2 audit, signing & TOTP step columns)
├── generate_keys.py              # Generates separated keys (refuses overwrite without --force)
├── generate_tls.py               # Generates self-signed RSA-2048 TLS certificate
├── requirements.txt              # Pinned runtime dependencies
├── .env.example                  # Config template (AES_MASTER_KEY, FLASK_SECRET_KEY, AUDIT_HMAC_KEY)
├── .gitignore                    # Excludes secrets, keys, DB files, backups, venv
├── static/
│   ├── styles.css                # CSP-compliant muted navy/slate/sage fintech design system
│   └── app.js                    # Password toggle + controlled PII Reveal & 30s auto-hide
├── templates/                    # base, login, dashboard, customer_detail, audit, timeline, mfa_setup, endpoint_audit, error
├── tests/
│   ├── test_securevault.py       # 19 original isolated security tests (preserved untouched)
│   └── test_v2_security.py       # 15 new v2 HMAC, signing, key-mgmt, replay & endpoint audit tests
├── DESIGN_NOTE.md                # Academic design note (source)
├── DESIGN_NOTE.pdf               # Formatted 2–4 page PDF design note
├── SecureVault_Presentation.pptx # 10-slide viva presentation
├── THREAT_MITIGATION.md          # Top 3 architecture-specific threats & mitigations
├── PHISHING_EXERCISE_REPORT.md   # Ethical phishing kit (PENDING live consented run)
├── NETWORK_DEFENCE.md            # Hardening checklist, firewall policy & ARP threshold notes
├── VIVA_DEMO_GUIDE.md            # Step-by-step live viva demo script
├── VIVA_QA.md                    # 32 likely examiner questions & model answers
└── TEST_REPORT.md                # Actual automated test & verification results
```

*(Sensitive runtime files — `.env`, `*.pem`, `securevault.db`, `*.bak` — exist locally and are excluded from Git by `.gitignore`.)*

---

## Quick Start (Windows PowerShell)

### 1. Open Project & Activate Virtual Environment
```powershell
cd C:\Users\alifo\Downloads\securevault
.\venv\Scripts\Activate.ps1
```

*(If PowerShell blocks `Activate.ps1` due to execution policy, invoke Python directly as `.\venv\Scripts\python.exe` without changing system policy.)*

### 2. Install Dependencies (Only If Setting Up Fresh)
```powershell
.\venv\Scripts\python.exe -m pip install -r requirements.txt
```

### 3. Verify Required Environment & Files (Preserving Existing Data!)
Ensure `.env` (with separated `AES_MASTER_KEY`, `FLASK_SECRET_KEY`, and `AUDIT_HMAC_KEY`), `cert.pem`, `key.pem`, `ed25519_private.pem`, `ed25519_public.pem`, and `securevault.db` are present. SecureVault **fails closed** if required keys are missing or reused — it never auto-generates replacement keys over live data.
* **Existing database:** Do **NOT** run `init_db.py` unless you want a brand-new empty dataset (it blocks overwrites without `--force`).
* **Fresh install only:** Run `generate_keys.py`, `generate_tls.py`, then `init_db.py`.

### 4. Start the HTTPS Server
```powershell
.\venv\Scripts\python.exe app.py
```

By default, SecureVault binds securely to **`127.0.0.1:8443`** (loopback only).

Open **`https://127.0.0.1:8443`** in your browser.
* Use **`https://`** (not `http://`) — session cookies enforce `Secure=True`.
* Because `cert.pem` is a **self-signed** certificate for local/LAN use, your browser will show a trust warning (*"Your connection is not private"* / *"Potential Security Risk"*). Click **Advanced → Proceed to 127.0.0.1 (unsafe)** to continue.

### If Port 8443 Is Already Occupied
```powershell
# Find process ID using port 8443
netstat -ano | findstr :8443
# Inspect process name (replace <PID>)
tasklist /FI "PID eq <PID>"
# Stop only if safe, OR set SECUREVAULT_PORT=8444 in your shell temporarily:
$env:SECUREVAULT_PORT="8444"; .\venv\Scripts\python.exe app.py
```

---

## Running Tests, Network Monitor & Benchmark

```powershell
# 1. Automated isolated security test suite (uses temporary DBs; never touches securevault.db)
.\venv\Scripts\python.exe -m unittest discover -s tests -v

# 2. Real hardware cryptographic performance benchmark
.\venv\Scripts\python.exe benchmark_crypto.py

# 3. Network monitor — single read-only ARP snapshot
.\venv\Scripts\python.exe net_monitor.py --once

# 4. Network monitor — SAFE simulated ARP spoof alert (logs NETWORK_ALERT_SIMULATED)
.\venv\Scripts\python.exe net_monitor.py --simulate gateway-spoof

# 5. Firewall policy preview (DRY-RUN only — makes zero changes)
powershell -ExecutionPolicy Bypass -File .\firewall_policy.ps1

# 6. Read-only Windows endpoint security audit
.\venv\Scripts\python.exe endpoint_audit.py

# 7. Read-only key-file NTFS permission inspection (pass -Apply to restrict ACLs)
powershell -ExecutionPolicy Bypass -File .\harden_key_permissions.ps1
```

---

## Seed Accounts & MFA Lookup

Accounts present in the existing database: `admin1` (`admin`, MFA mandatory), `officer1` (`officer`, MFA mandatory), `auditor1` (`auditor`, MFA optional), `customer1` (`customer`, MFA optional), `customer2` (`customer`, MFA optional).

Passwords and TOTP secrets are **never hardcoded in documentation** or displayed in the web UI. Check [init_db.py](file:///c:/Users/alifo/Downloads/securevault/init_db.py) for the local lab seed setup, and if you need to re-read the existing authenticator keys from `securevault.db` privately before your viva (do not display on projector):

```powershell
.\venv\Scripts\python.exe -c "import sqlite3; c=sqlite3.connect('file:securevault.db?mode=ro', uri=True); print(c.execute('SELECT username, totp_secret FROM users WHERE totp_secret IS NOT NULL').fetchall())"
```

---

## Known Limitations
* Self-signed TLS certificate requires manual browser trust exception (use an internal CA / Let's Encrypt in production).
* Single server-level Ed25519 signing key (`ed25519_private.pem`) stored locally without HSM/TPM sealing.
* `net_monitor.py` inspects the local ARP table only (not a full DPI IDS/IPS).
* The human-layer phishing exercise (`PHISHING_EXERCISE_REPORT.md`) is **PENDING** real consented teammate execution and contains blank results fields.
