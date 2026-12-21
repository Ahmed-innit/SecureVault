# SecureVault Micro-Finance — Security Design Note

**Course:** CSC232 — Information Security (Fall 2026) | COMSATS University Islamabad  
**Scope:** Internal lending portal (`login`, customer records, loan workflow) on a 3-machine office LAN (`1` server + `2` workstations), supporting **4 stakeholders**: Customers, Loan Officers, Auditors/Compliance, and IT Operations.

---

## 1. Design Philosophy & Stakeholder Balance

SecureVault is built around one unifying principle: **prevention stops ordinary attacks, and tamper-evident detection keeps insiders and host compromises accountable.** Every security mechanism writes evidence into a single SHA-256 hash-chained `audit_log` ledger, serving regulators without forcing heavy infrastructure onto a seed-stage team.

---

## 2. Authentication & Credential Security

* **Implemented:** **Argon2id** (`argon2-cffi`, `64 MiB` memory, `time_cost=3`, `parallelism=4`); **mandatory TOTP MFA** (RFC 6238, `valid_window=1`, with **30s time-step replay protection** via `users.last_totp_step`) for `officer` and `admin`; **optional opt-in QR MFA** (SVG QR via `qrcode`, verified before saving) for `customer` and `auditor`; **5-attempt → 15-minute lockout** across both password and MFA failures; constant-work dummy Argon2id check on unknown usernames; generic error messages.
* **Stakeholder:** Protects *Customers* from account takeover and *IT Ops* from credential stuffing while keeping *Loan Officers* fast (one 6-digit code per session, not per approval).
* **Alternative Rejected:** Fast hashes (SHA-256/MD5) are GPU-crackable; SMS OTP incurs telecom cost, SIM-swap risk, and external dependency; FIDO2 hardware keys were rejected for iteration 1 due to seed-stage cost/provisioning overhead.
* **Trade-Off (Security vs. Usability):** Mandatory MFA adds ~5 seconds at login for staff, and 5-attempt lockout risks minor temporary denial-of-service if someone mistypes repeatedly — mitigated by the Admin **Unlock / Reset** workflow.

---

## 3. Data Protection at Rest & in Transit

* **At Rest:** **AES-256-GCM** field-level encryption for `cnic_enc`, `income_enc`, and `account_enc` with fresh 96-bit random nonces (`os.urandom(12)`), keys stored outside source code (`.env`), and **versioned `v2:` Additional Authenticated Data (AAD)** binding each value to `securevault:customer:<id>:<field>`. Legacy unprefixed ciphertexts remain readable for backward compatibility; existing live records were upgraded safely via `migrate_aad.py` with backup verification. `full_name` remains plaintext to support operational search and audit legibility.
* **In Transit:** Self-signed **RSA-2048 + SHA-256 TLS** certificate (`cert.pem`, `key.pem`) serving HTTPS on port `8443` with **HSTS** enabled. `app.py` binds to `127.0.0.1` by default until LAN firewall rules are applied.
* **Why One Algorithm Was Not Used Everywhere:** Passwords require *slow, one-way, memory-hard hashing* (Argon2id); stored PII requires *fast, reversible AEAD encryption* (AES-256-GCM); loan decisions require *asymmetric non-repudiation* (Ed25519); audit links require *fast collision-resistant hashing* (SHA-256); transit needs *negotiated channel encryption + certificate authentication* (TLS).
* **Symmetric vs. Asymmetric Cryptography:** Symmetric **AES-256-GCM** encrypts stored records at ~85k ops/s; asymmetric **Ed25519** signs decisions so auditors verify integrity with only the public key, and **RSA-2048** inside TLS authenticates the server and negotiates session keys.
* **Alternative Rejected:** Full-disk encryption alone fails if the database file is copied while unlocked; AES-CBC lacks built-in integrity and risks padding-oracle bugs; unencrypted HTTP exposes credentials and session cookies on the LAN.
* **Trade-Off:** Using a self-signed certificate removes CA cost and works offline, but triggers browser trust warnings that must be replaced with an internal CA or ACME cert before public rollout.

---

## 4. Integrity, Key Separation, Sessions, CSRF & Security Headers

* **Loan Decisions (Ed25519 v1 + Canonical v2):** Existing approved loans remain verifiable under the legacy v1 pipe-delimited format (`Loan #1` preserved intact). All **new** decisions use **canonical deterministic JSON (`v2`)** binding `loan_id`, `customer_id`, `amount`, `status`, `officer_id`, `timestamp`, optional `decision_notes`, and `sig_key_id`. *Honest trust model:* SecureVault uses a **single server-side Ed25519 keypair** (`ed25519_private.pem`), so signatures attest that *the server authenticated the officer and locked the decision* — not per-officer HSM non-repudiation.
* **Keyed Audit Chain (v1 SHA-256 → v2 HMAC-SHA256):** Historical v1 unkeyed SHA-256 rows (#1–#17) remain intact and verifiable. New entries (#18 onward) use **keyed HMAC-SHA256** with a dedicated `AUDIT_HMAC_KEY`, strictly separated from `AES_MASTER_KEY` and `FLASK_SECRET_KEY`. Verification enforces sequential `prev_hash` linkage, blocks **version downgrade** (`v1` after `v2`), validates `key_id`, detects deletion/insertion/reordering, and **refuses to append new entries** (`AuditChainCorruptedError`) when corruption is detected. Safe additive migration was performed via `migrate_security_v2.py` with verified backup.
* **Key Management:** Missing, malformed, or reused keys fail closed (`KeyConfigurationError`) — SecureVault never auto-generates replacement keys over live data. Non-secret key fingerprints (`aes-*`, `hmac-*`, `ed25519-*`) appear on the Admin dashboard; `harden_key_permissions.ps1` inspects/tightens NTFS ACLs on `.env`, `key.pem`, and `ed25519_private.pem`.
* **Session & Web Hardening:** `sv_session` uses `Secure`, `HttpOnly`, `SameSite=Lax`, regenerated on login, with **15-minute server-side idle timeout**. Every state-changing `POST` checks a per-session `csrf_token` via `hmac.compare_digest`. Responses enforce strict CSP (`default-src 'self'; script-src 'self'; style-src 'self'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, and `Cache-Control: no-store`.
* **Prevention vs. Detection:** Access control and encryption *prevent* ordinary unauthorized access; Ed25519 signatures and keyed HMAC-SHA256 chaining *detect* insider or host-level tampering after the fact — even if an attacker computes ordinary SHA-256 hashes, they cannot forge v2 entries without `AUDIT_HMAC_KEY`.

---

## 5. Access Control, Masked PII & Controlled Reveal

* **Model:** **RBAC + Ownership/Assignment Enforcement** (hybrid RBAC/ABAC) across four roles: `customer` (self only, submit loans), `officer` (assigned borrowers, approve/reject pending loans, masked PII), `auditor` (read-only verification, **zero decrypted PII**), and `admin` (system posture & account unlocks, **cannot approve loans or edit logs**).
* **Trade-Off (Confidentiality vs. Auditability):** Auditors verify signatures, hash chains, and `PII_VIEWED` access records *without* reading decrypted CNICs/IBANs. On authorized detail pages, officers see **masked PII by default** (`37405-*******-1`) and click **Reveal** to decrypt a single field. Each reveal logs actor, customer ID, field, and outcome — **never plaintext PII** — and auto-hides after 30 seconds or page refresh.

---

## 6. Network & Endpoint Defence

* **Firewall Policy (`firewall_policy.ps1`):** Dry-run by default; allows TCP `8443` **only** from the office LAN (`192.168.10.0/24`), blocks external `8443` and plain HTTP (`80`, `5000`).
* **Endpoint Security Audit (`endpoint_audit.py` + `/endpoint-audit`):** Read-only Windows host audit checking Firewall profiles, Defender/AV, Windows Update, BitLocker, SMBv1, Remote Registry, RDP exposure, and listening TCP ports. Distinguishes `PASS`, `WARNING`, `FAIL`, and `NOT APPLICABLE` — never reports an unverified control as `PASS` and never modifies OS state.
* **ARP Anomaly Monitor (`net_monitor.py`):** Read-only inspection of OS ARP tables feeding confirmed alerts directly into the HMAC-SHA256 `audit_log` (**no separate database**). Supports safe `--simulate gateway-spoof` and `--simulate duplicate-mac` modes tagged `[SIMULATED]` (`NETWORK_ALERT_SIMULATED`) vs. real `[OBSERVED]` (`NETWORK_ALERT`), with UTC timestamps, rule explanations, and graceful refusal if the audit chain is corrupted.
* **Detection vs. False-Positive Trade-Off:** Default threshold is **`≥2` MAC changes per IP within `60` seconds** (ignoring broadcast/multicast/loopback). A single change (`1`) can occur harmlessly during DHCP renewals or NIC reconnects; requiring two rapid changes reduces noise while catching active spoofing flaps. Known limits: proxy-ARP/NAT routers can still cause false positives, slow attackers (1 change / 2 min) can evade the window, and it is **not** a full DPI IDS.

---

## 7. Cryptographic Performance Benchmark (Actual Host Measurements)

Measured via `benchmark_crypto.py` on the actual project laptop (**Windows 11 AMD64, 8 logical CPUs, Python 3.13.14**) using synthetic ephemeral data:

| Operation | Runs | Mean (ms) | Median (ms) | Approx Ops/s |
| --- | ---: | ---: | ---: | ---: |
| Argon2id hash (`64 MiB`, `t=3`, `p=4`) | 10 | 101.60 | 94.05 | 9.8 |
| Argon2id verify | 10 | 180.77* | 159.10* | 5.5 |
| AES-256-GCM encrypt (with AAD) | 500 | 0.0117 | 0.0125 | 85,232.6 |
| AES-256-GCM decrypt (with AAD) | 500 | 0.0121 | 0.0119 | 82,347.9 |
| Ed25519 sign (loan decision) | 500 | 0.0937 | 0.0981 | 10,672.0 |
| Ed25519 verify (loan decision) | 500 | 0.1879 | 0.1693 | 5,321.3 |
| SHA-256 audit block hash | 2,000 | 0.0020 | 0.0018 | 487,864.4 |

*\*Argon2id verify ran concurrently with background test load, raising mean slightly; typical idle login stays ~100 ms.*

**Justification (Performance vs. Strength):** On modest office hardware, ~100 ms per login is imperceptible for a handful of staff while throttling offline cracking to single-digit hashes/second per core. All high-frequency operations (field encryption, signing, audit hashing) execute in **microseconds**, supporting far beyond 500 seed customers with negligible CPU load.

---

## 8. Human-Layer Defence, Top Threats & Deliberate Exclusions

* **Phishing Exercise (`PHISHING_EXERCISE_REPORT.md`):** Ethical, consented simulation kit (consent form, harmless non-credential lure, 6 indicator keys, countermeasures) prepared for teammates only. **Status: PENDING** live execution — no participant data or click rates fabricated.
* **Top Three Threats (`THREAT_MITIGATION.md`):** (1) *Privileged account takeover* (Argon2id + mandatory TOTP + lockout + audit logging); (2) *Office LAN interception / ARP spoofing* (TLS/HSTS + firewall + `net_monitor.py`); (3) *Unauthorized DB access / tampering* (AES-256-GCM AAD + Ed25519 + SHA-256 audit chain + masked PII reveals).
* **Deliberately Excluded in Iteration 1:** Public-internet volumetric DDoS protection (LAN-scoped deployment), kernel-level EDR/HSM hardware (budget constraint), per-officer Ed25519 private keys (single server signing key accepted for seed scope — residual OS-admin risk documented), and automated off-host WORM log shipping.
