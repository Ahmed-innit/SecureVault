# SecureVault Micro-Finance — Viva Live Demonstration Guide

**Target Duration:** 8–10 minutes (completely offline — zero internet required)  
**Pre-check before viva:**
1. Open PowerShell in `C:\Users\alifo\Downloads\securevault`.
2. Verify `.env`, `cert.pem`, `key.pem`, `ed25519_private.pem`, `ed25519_public.pem`, and `securevault.db` exist.
3. Have your authenticator app ready with `officer1` and `admin1` TOTP codes (if you need to inspect existing secrets privately right before the viva, run the read-only lookup command in `README.md` — **do not show secrets on the projector**).
4. **NEVER run `init_db.py --force` before the demo** — it wipes existing history.

---

## Step 1 — Start the Application Over HTTPS
* **Objective:** Launch SecureVault with TLS enabled on loopback (`127.0.0.1:8443`).
* **Steps:**
  ```powershell
  cd C:\Users\alifo\Downloads\securevault
  .\venv\Scripts\Activate.ps1
  python app.py
  ```
  Open **`https://127.0.0.1:8443`** → click **Advanced → Proceed** (self-signed cert).
* **Expected Result:** Styled navy/emerald SecureVault login screen over HTTPS.
* **Security Concept:** Encryption in transit (RSA-2048/SHA-256 TLS) + Secure cookies require HTTPS.
* **What to Explain:** *"We enforce HTTPS even on a small office LAN so credentials and cookies are never sent in plaintext. We bind to loopback by default and documented the subnet-restricted firewall rule for the 3-machine LAN."*

## Step 2 — Customer Login, Masked Profile & IDOR Block
* **Objective:** Show customer confidentiality, masked PII, personal activity scope, and **blocked IDOR attack**.
* **Steps:**
  1. Sign in as `customer1` (password `Cust1@Secure2026!`, optional MFA blank unless enrolled).
  2. Notice CNIC (`37405-*******-1`), income (`PKR ••,•••`), and account are **masked by default**.
  3. Try visiting **`https://127.0.0.1:8443/customer/2`** directly in the address bar.
  4. Try visiting **`https://127.0.0.1:8443/audit`** directly.
* **Expected Result:** Both return **HTTP 403 Access Denied** on the themed error page (no leaked data).
* **Security Concept:** RBAC + ownership enforcement against Insecure Direct Object Reference (IDOR).
* **What to Explain:** *"Hiding links isn't security — we enforce role and ownership checks server-side on every route and log every blocked attempt to the hash-chained audit log."*

## Step 3 — Officer MFA, Controlled PII Reveal & Loan Decision
* **Objective:** Show mandatory staff MFA, masked-by-default PII Reveal logging, and Ed25519 signing.
* **Steps:**
  1. Sign out, then try signing in as `officer1` (`Officer@Secure2026!`) **with a wrong/blank 6-digit code** → fails with generic error.
  2. Sign in as `officer1` with the **valid 6-digit TOTP code** from your authenticator app.
  3. Open **Sara Khan (`customer_id=2`)** Details (note Loan #2 is `PENDING`).
  4. Click **Reveal** next to **CNIC** → value decrypts live via AES-256-GCM (AAD) and displays `Auto-hide 30s`! Refresh the page → automatically masked again.
  5. Return to Dashboard and click **Approve** or **Reject** on Loan #2 *(optional — skip if keeping Loan #2 pending; otherwise use a test loan)*.
* **Expected Result:** MFA blocks password-only login; PII reveals cleanly without exposing ciphertext; page refresh re-masks; loan approval locks and signs with Ed25519.
* **Security Concept:** Multi-factor authentication, confidentiality vs. auditability, non-repudiation.
* **What to Explain:** *"Instead of dumping every borrower's CNIC on screen, officers see masked values and explicitly reveal only what they need. Every reveal writes a `PII_VIEWED` audit entry **without** storing the plaintext CNIC."*

## Step 4 — Safe Network Attack Detection (`net_monitor.py`) → Audit Chain
* **Objective:** Demonstrate Task #5 (ARP spoofing indicator) integrated into the same audit ledger.
* **Steps:** In a second PowerShell window:
  ```powershell
  .\venv\Scripts\python.exe net_monitor.py --simulate gateway-spoof
  ```
* **Expected Result:**
  * Observation #1: baseline recorded.
  * Observation #2 (1st MAC change): *"Below alert threshold (no alert triggered; avoids false positives)."*
  * Observation #3 (2nd MAC change within 60s): **`[ALERT] NETWORK_ALERT_SIMULATED`** logged directly to `securevault.db`.
* **Security Concept:** Network anomaly detection + threshold tuning (detection vs. false positives) + unified auditing.
* **What to Explain:** *"A single MAC change can be normal DHCP drift, so we set threshold = 2 changes in 60 seconds. Simulated alerts are clearly tagged `[SIMULATED]` so auditors never confuse a test with a real incident."*

## Step 5 — Auditor Verification (Ed25519 + Hash Chain + Security Timeline)
* **Objective:** Prove read-only compliance visibility with zero decrypted PII.
* **Steps:**
  1. Sign in as `auditor1` (`Auditor@Secure2026!`).
  2. Point out **no CNIC/income/account** appears on the Auditor dashboard, and **Ed25519 Signature = Valid Signature** for approved loans.
  3. Open **Audit Log** → click **Verify Hash Chain Integrity** → green **`VERIFIED`** banner. Show the `IDOR_ATTEMPT_BLOCKED`, `MFA_FAILED`, `PII_VIEWED`, and `NETWORK_ALERT_SIMULATED` entries!
  4. Open **Security Timeline** → filter Category = `network`, then `rbac`.
* **Security Concept:** Separation of duties, tamper detection, unified evidence timeline.
* **What to Explain:** *"Even though auditors can verify every decision and every PII access, they never see the customer's decrypted personal data — balancing confidentiality with auditability."*

## Step 6 — Adverse Condition: Tamper Detection (On a Disposable Copy!)
* **Objective:** Demonstrate graceful failure & detection if an attacker edits the database directly.
* **Steps (safe — never tamper with live DB permanently!):**
  ```powershell
  Copy-Item securevault.db demo_tamper.db -Force
  .\venv\Scripts\python.exe -c "import sqlite3; c=sqlite3.connect('demo_tamper.db'); c.execute(\"UPDATE audit_log SET details='forged' WHERE id=2\"); c.commit(); c.close()"
  .\venv\Scripts\python.exe -c "import sqlite3; from crypto_utils import verify_audit_chain; c=sqlite3.connect('demo_tamper.db'); c.row_factory=sqlite3.Row; print(verify_audit_chain(c.execute('SELECT * FROM audit_log ORDER BY id').fetchall()))"
  Remove-Item demo_tamper.db -Force
  ```
* **Expected Result:** Returns `{'valid': False, 'broken_id': 2, 'reason': 'Entry hash mismatch (record content was modified).'}`
* **What to Explain:** *"Preventing unauthorized access isn't enough against an insider or host attacker with DB write access. SHA-256 hash chaining detects silent edits immediately and pinpoints the exact altered record ID."*

## Step 7 — Lockout & Admin Recovery *(Bonus, 60 seconds)*
* **Objective:** Show brute-force lockout and admin unlock without bypassing MFA.
* **Steps:**
  1. Fail login 5 times on `customer2` → *"Account locked for 15 minutes."*
  2. Sign in as `admin1` (`Admin@Secure2026!` + valid TOTP) → show live **System Security Status** (TLS cert validity, AAD coverage, audit chain, locked count).
  3. Click **Unlock / Reset** on `customer2` → logs `ADMIN_UNLOCK_USER`.
* **What to Explain:** *"Admins manage availability and lockouts, but cannot approve loans, read hashes/TOTP secrets, or rewrite audit history."*

## Step 8 — Read-Only Endpoint Audit & Crypto Benchmark (Optional, 20 seconds)
* Run `.\venv\Scripts\python.exe endpoint_audit.py` (or click **Endpoint Audit** as `admin1`) to show live read-only Windows host checks (`PASS`/`WARNING`/`FAIL` without altering OS state).
* Run `.\venv\Scripts\python.exe benchmark_crypto.py` to show real measured timings from this laptop backing the design note.
* Note on **Audit Integrity Upgrade**: Show the Audit Log page badge transitioning from legacy **`v1 SHA-256`** entries (`#1–#17`) cleanly into keyed **`v2 HMAC`** entries (`#18+`) with key ID — demonstrating zero history loss during upgrade.
