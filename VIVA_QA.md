# SecureVault Micro-Finance — Viva Questions & Model Answers (32 Q&A)

Short, technically accurate answers designed for oral explanation during a 4th-semester CSC232 viva.

1. **Why did you use Argon2id instead of SHA-256 for passwords?**  
   SHA-256 is designed to be *fast*, so attackers with GPUs can test billions of guesses per second. Argon2id is **memory-hard** (64 MiB RAM, 3 iterations, 4 lanes per hash), making large-scale parallel cracking expensive while still feeling instant (~100 ms) for normal logins.

2. **Why not use one algorithm for everything (e.g., AES everywhere or SHA-256 everywhere)?**  
   Each task has a different goal: passwords need slow, irreversible memory-hard hashing (Argon2id); stored PII needs fast, reversible authenticated encryption (AES-256-GCM); loan decisions need public-verifiable non-repudiation (Ed25519); audit links need fast collision-resistant hashing (SHA-256); transit needs negotiated session encryption + server identity (TLS).

3. **Why AES-256-GCM instead of AES-CBC?**  
   AES-CBC only provides confidentiality and needs a separate HMAC (plus careful padding-oracle defence). AES-GCM is **AEAD** — it provides both confidentiality and a built-in 128-bit authentication tag in one step, so any flipped bit causes decryption to fail cleanly.

4. **Why a random 96-bit (12-byte) nonce for AES-GCM?**  
   NIST SP 800-38D recommends 96-bit nonces for GCM because they map directly into the counter without extra hashing overhead. Reusing a nonce with the same key breaks GCM security completely, so we generate a fresh `os.urandom(12)` per encryption and store it alongside the ciphertext.

5. **What is AAD (Additional Authenticated Data) and why did you add it?**  
   AAD is unencrypted context authenticated by the GCM tag. We bind each ciphertext to `securevault:customer:<id>:<field>` (prefixed `v2:`), so even someone with SQLite write access cannot silently swap Customer 2's encrypted income into Customer 1's row.

6. **How did you keep existing database records working when adding AAD?**  
   We used versioned ciphertexts: new payloads start with `v2:` and require matching AAD, while legacy unprefixed rows decrypt cleanly with `aad=None`. Our `migrate_aad.py` script safely upgrades legacy rows with an automatic backup and round-trip check.

7. **Why did you choose Ed25519 over RSA-2048 for loan decision signatures?**  
   Ed25519 gives ~128-bit security with tiny 64-byte signatures and 32-byte keys, very fast signing/verification, and deterministic nonces that eliminate weak-RNG signature bugs (unlike ECDSA).

8. **What is the difference between hashing and encryption?**  
   **Hashing** is one-way (you cannot recover the original input) — used for passwords and integrity chains. **Encryption** is two-way with a secret key — used for CNIC, income, and bank accounts that authorized users must decrypt later.

9. **Where do you use symmetric vs. asymmetric cryptography?**  
   *Symmetric* (AES-256-GCM): fast encryption of stored customer PII. *Asymmetric*: Ed25519 for signing/verifying loan decisions (anyone with the public key can verify without holding the signing key) and RSA-2048 inside the TLS certificate for server identity and key exchange.

10. **What does SHA-256 hash chaining do for the audit log?**  
    Each entry's hash includes the previous entry's hash (`prev_hash|timestamp|actor|action|details`). Changing, inserting, or deleting any old row breaks its hash and every link after it, so verification pinpoints the exact tampered row ID.

11. **What happens if an attacker modifies row #2 of `audit_log`?**  
    Clicking **Verify Hash Chain Integrity** recomputes hashes from the genesis block (`0` × 64) and flags a **CRITICAL ALERT** at ID #2. We also avoid appending new entries to a broken chain so forensic evidence stays clean.

12. **What happens if someone tampers with the amount of an already-approved loan?**  
    The Auditor dashboard re-verifies the Ed25519 signature over the canonical string `LOAN|CUST|AMT|STATUS|OFFICER|TIME`. The modified amount fails signature verification and turns red as **Tamper Detected**.

13. **What is the difference between authentication and authorization (RBAC)?**  
    Authentication proves *who you are* (password + TOTP MFA). Authorization/RBAC decides *what you are allowed to do* (e.g., `officer` approves assigned loans; `auditor` verifies logs read-only; `customer` views only their own data).

14. **What is IDOR and how did you prevent it?**  
    Insecure Direct Object Reference happens when a user changes an ID in a URL (e.g., `/customer/1` → `/customer/2`) to read another person's data. We enforce ownership (`row.user_id == session.user_id`) for customers and assignment (`row.assigned_officer_id == session.user_id`) for officers, returning HTTP 403 and logging `IDOR_ATTEMPT_BLOCKED`.

15. **How does your TOTP MFA work?**  
    Based on RFC 6238: the server and authenticator app share a random Base32 secret and compute a 6-digit code from the current 30-second time step (`valid_window=1` tolerates minor clock skew). It is mandatory for `officer` and `admin`, and optionally enrollable via SVG QR code for `customer` and `auditor`.

16. **How do you defend against brute-force attacks and username enumeration?**  
    Five failed password or MFA attempts lock the account for 15 minutes. For unknown usernames, we run a dummy Argon2id check so timing looks similar to a real user and show the same generic error message (`Invalid credentials or authenticator code.`).

17. **What is CSRF and how did you stop it?**  
    Cross-Site Request Forgery tricks a logged-in user's browser into submitting an unintended POST request from another site. We combine `SameSite=Lax` cookies with a per-session random `csrf_token` checked in constant time on every state-changing POST request.

18. **How do you protect against session hijacking?**  
    HTTPS prevents cookie sniffing, `HttpOnly` blocks JavaScript (`XSS`) from reading cookies, `Secure` prevents HTTP transmission, `SameSite=Lax` limits cross-site sends, session regeneration clears old state on login, and a 15-minute server-side idle timeout expires stale sessions.

19. **What security headers did you add and why?**  
    `HSTS` (forces HTTPS), `Content-Security-Policy` (`default-src 'self'`, blocks inline scripts/XSS), `X-Frame-Options: DENY` (blocks clickjacking), `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, and `Cache-Control: no-store` (prevents browser back-button leaking PII).

20. **How does Masked PII + Controlled Reveal balance confidentiality and auditability?**  
    Officers see masked values (`37405-*******-1`) by default, limiting shoulder-surfing and accidental exposure. Clicking **Reveal** decrypts only that single field, logs a `PII_VIEWED` entry **without** storing plaintext PII, and auto-hides after 30 seconds (or immediately on refresh).

21. **Why can't the auditor see decrypted CNIC, income, or bank account numbers?**  
    Compliance needs proof of *who accessed what* and *whether decisions were tampered with* — not raw personal identifiers. Separating verification metadata from customer PII minimizes insider exposure while keeping regulatory auditability intact.

22. **Why is our TLS certificate self-signed, and what is its limitation?**  
    It's free, offline, and works on an internal office LAN without a public domain. Its limitation is that browsers don't trust it automatically and display a warning — if staff blindly click through warnings, an active MITM could substitute a fake cert. In production, we would use an internal CA or Let's Encrypt.

23. **How does `net_monitor.py` detect ARP spoofing?**  
    It reads the local ARP table periodically (read-only) and watches for repeated IP-to-MAC changes on the same host (default: `≥2 changes in 60 seconds`) or one unicast MAC claiming multiple IPs. Confirmed alerts write directly to the SHA-256 `audit_log`.

24. **Why did you set the ARP alert threshold to 2 changes in 60 seconds?**  
    It balances **detection vs. false positives**. A single MAC change happens harmlessly during DHCP renewals or NIC reconnects; requiring two changes inside 60 seconds filters routine churn while catching active ARP-spoofing flaps.

25. **What are false positives and known limits of `net_monitor.py`?**  
    Proxy-ARP routers, VM bridges, or rapid DHCP reassignments can trigger false alerts. Also, a very slow attacker sending 1 spoof every 2 minutes could stay below the threshold. It is **not** a full IDS (no DPI, DNS spoofing, or automated blocking).

26. **How did you keep the phishing exercise ethical?**  
    We only target **consenting teammates** with signed consent forms, never collect real passwords or impersonate real organizations, use a harmless educational landing notice, report results anonymously in aggregate, and clearly mark unexecuted results as `PENDING`.

27. **Why do you need *both* prevention (RBAC/encryption) and detection (audit chain/signatures/ARP monitor)?**  
    Prevention stops ordinary unauthorized attacks, but no system is invincible against stolen credentials, insiders, or host compromise. Detection ensures tampering or snooping leaves undeniable evidence so the organization can respond and comply with regulations.

28. **What happens if `AES_MASTER_KEY` in `.env` is lost?**  
    All AES-256-GCM encrypted CNIC, income, and bank account values become **permanently unrecoverable** — there is no backdoor. That's why secure offline key backup and access control on `.env` are essential in production.

29. **What happens if an attacker corrupts ciphertext in SQLite?**  
    AES-GCM authentication fails and raises our safe `DecryptionError`. The UI shows *"Integrity error — protected field unreadable"*, logs `DECRYPTION_FAILED`, and never exposes raw ciphertext, keys, or misleading garbage values.

30. **Why is our Ed25519 signing key a limitation?**  
    Currently one server-level `ed25519_private.pem` signs all loan decisions, proving *"the server authenticated officer X and locked the decision"* — not per-officer HSM non-repudiation. New decisions use canonical v2 JSON binding `decision_notes` and `sig_key_id`, while legacy v1 signatures remain valid.

31. **What threats did you deliberately choose *not* to defend against in this iteration?**  
    Internet-facing volumetric DDoS (system is LAN-scoped), kernel-level malware/EDR, automated off-host WORM log replication, and FIDO2 hardware keys — all deferred to keep maintenance and cost realistic for a 3-machine seed-stage deployment.

32. **Why should the admin NOT be able to edit audit logs or approve loans?**  
    **Separation of duties.** Limiting `admin` to system health, key fingerprints, read-only endpoint audits, and account unlocking means no single compromised account can both approve a fraudulent loan and erase its own trail.

33. **Why did you upgrade the audit chain from SHA-256 to HMAC-SHA256?**  
    An unkeyed SHA-256 hash chain lets an attacker with database access modify an old row *and* recompute every hash after it. Adding a dedicated `AUDIT_HMAC_KEY` prevents anyone without that secret from forging new or recomputed `v2` entries, while legacy `v1` entries (#1–#17) remain verifiable with downgrade protection blocking `v1` after `v2`.

34. **What does TOTP replay protection do?**  
    RFC 6238 accepts codes for a 30-second window. Recording `users.last_totp_step` ensures the exact same 6-digit code cannot be intercepted and reused for a second login within that same time window.
