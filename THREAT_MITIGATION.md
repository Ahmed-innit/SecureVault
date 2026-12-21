# SecureVault Micro-Finance — Threat & Mitigation Review

**Course:** CSC232 — Information Security (Fall 2026), COMSATS University Islamabad  
**Assessment Scope:** Actual SecureVault Flask application, SQLite encrypted database, Ed25519 signing flow, session layer, and 3-machine office LAN (`1 server + 2 workstations`).

## Qualitative Risk Scale

| Rating | Likelihood Definition | Impact Definition |
| --- | --- | --- |
| **Low** | Requires rare prerequisites, physical access, or multiple bypassed controls. | Minor inconvenience or isolated non-sensitive metadata exposure. |
| **Medium** | Plausible against an internal/targeted user using common tooling. | Limited PII exposure, temporary service disruption, or single compromised workflow. |
| **High** | Realistic, actively exploited attack class against fintech portals. | Bulk PII disclosure (CNIC/IBAN), fraudulent loan disbursement, or loss of regulatory trust. |

---

## Top Three Threats Specific to SecureVault

| # | Threat | Affected Asset & Stakeholder | Likelihood | Impact | Attack Path / Existing Vulnerability | Implemented Mitigation | Residual Risk & Justification |
| :-: | --- | --- | :-: | :-: | --- | --- | --- |
| **1** | **Privileged Account Takeover (Credential Stuffing, Brute Force, or Phishing)** | Officer/Admin accounts, customer PII (CNIC, income, IBAN), loan approval authority (**Customers, Loan Officers, IT Ops**) | **Medium–High** (phishing targets staff directly; seed users share predictable internal naming) | **High** (fraudulent approvals, bulk PII viewing via Reveal) | Attacker obtains or guesses `officer1` password and attempts login on `/login`, or sends a spear-phishing email to steal credentials and approve unauthorized loans. | **Argon2id** hashing (`64 MiB`, `t=3`, `p=4`) resists offline cracking; **mandatory RFC 6238 TOTP MFA** blocks password-only takeover for `officer` and `admin`; **5-attempt → 15-min lockout** halts online brute force; **constant-work dummy hash** + generic errors reduce enumeration; every login/MFA failure and `PII_VIEWED` reveal writes to the hash-chained audit log; **consented phishing exercise** addresses human risk. | **Low–Medium.** A real-time adversary-in-the-middle (AiTM) phishing proxy could still steal both a session cookie and a live TOTP code. FIDO2/WebAuthn hardware keys are deferred for cost/maintenance reasons on a 3-machine seed-stage setup (documented in `DESIGN_NOTE.md`). |
| **2** | **Network Interception / ARP Spoofing on the Office LAN** | Session cookies (`sv_session`), login credentials, decrypted PII displayed during officer review (**Customers, IT Ops**) | **Medium** (flat 3-machine office LAN lacks 802.1X / Dynamic ARP Inspection on typical budget switches) | **High** (session hijacking, credential interception, silent eavesdropping) | A rogue device or compromised workstation on the office subnet sends forged ARP replies claiming the server or gateway IP, redirecting traffic through the attacker machine. | **HTTPS/TLS** (RSA-2048/SHA-256 certificate on port `8443`) + **HSTS** encrypts traffic in transit even if packets are intercepted; **Secure, HttpOnly, SameSite=Lax** cookies prevent HTTP downgrade and JS theft; **`firewall_policy.ps1`** restricts port `8443` to the office LAN and blocks plain HTTP (`80`, `5000`); **`net_monitor.py`** monitors ARP tables for repeated MAC flaps (`≥2 changes / 60s`) and duplicate MACs, logging alerts into the SHA-256 `audit_log`. | **Medium.** Because the certificate is **self-signed**, a user who habitually clicks past browser warnings could accept a rogue MITM certificate. Additionally, `net_monitor.py` only inspects the local ARP cache (not full packet DPI). Deploying an internal CA or ACME-issued cert is planned for production. |
| **3** | **Unauthorized Database Access, Insider Abuse, or Tampering with Records / Audit Trail** | SQLite DB (`securevault.db`), encrypted PII columns, approved loan decisions, `audit_log` (**Customers, Auditors / Compliance**) | **Low–Medium** (single-file SQLite DB sits on the server host; shared server signing key `ed25519_private.pem`) | **High** (regulatory non-compliance, altered loan amounts, swapped customer income fields, hidden insider snooping) | Someone with file/DB access alters a loan amount or deletes an audit row to hide fraud, swaps Customer 2's encrypted `income_enc` into Customer 1's row, or an officer casually browses PII without business need. | **AES-256-GCM field encryption with `v2:` AAD binding** (`customer:<id>:<field>`) blocks decryption without `.env` and cross-row/field substitution; **Ed25519 signatures (v1 legacy + v2 canonical JSON binding `decision_notes` & `sig_key_id`)** detect modified loans; **versioned SHA-256 → keyed HMAC-SHA256 audit chain** blocks tampering, deletion, reordering, downgrade, and unkeyed re-hashing (refuses appends when corrupted); **strict key separation** (`AES_MASTER_KEY` ≠ `AUDIT_HMAC_KEY` ≠ `FLASK_SECRET_KEY`) + `harden_key_permissions.ps1`; **masked PII by default + logged `PII_VIEWED` reveals**. | **Medium.** Because SecureVault uses a **single server-side Ed25519 private key** (not per-officer hardware keys) and local `.env`/`.pem` files, an attacker achieving full OS administrator compromise on the server could read keys and forge future signatures (though altering *previously exported* chain tips remains detectable). |

---

## Deliberately Excluded Threats (Iteration 1 Scope)

1. **Volumetric DDoS / internet-facing botnets:** SecureVault is bound to `127.0.0.1` / an internal office LAN behind a subnet-restricted firewall, not exposed publicly.
2. **Nation-state / kernel-level malware & memory scraping:** Full EDR, hardware TPM sealing, and HSMs exceed a 3-machine seed-stage fintech budget.
3. **Full Multi-Device Internal CA / PKI:** A self-signed RSA-2048 certificate protects transit encryption for the lab/LAN demo; trusting a managed CA is recommended before onboarding 500 live mobile customers.
4. **External SIEM Replication:** Audit logs are verified via sequential SHA-256 chaining locally; off-host immutable backup shipping (WORM storage) is a planned production upgrade.
