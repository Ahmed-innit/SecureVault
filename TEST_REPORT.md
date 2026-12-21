# SecureVault Micro-Finance — Automated Test Report

**Test Suites:**  
- [tests/test_securevault.py](file:///c:/Users/alifo/Downloads/securevault/tests/test_securevault.py) (19 original tests — preserved untouched)  
- [tests/test_v2_security.py](file:///c:/Users/alifo/Downloads/securevault/tests/test_v2_security.py) (15 new v2 regression & hardening tests)

**Environment:** Windows 11 AMD64, Python 3.13.14 (`.\venv\Scripts\python.exe`)  
**Isolation:** Every test uses ephemeral temporary SQLite databases, synthetic/ephemeral keys, and mocked OS command runners. The live `securevault.db`, `.env`, PEM keys, TLS certificates, and Windows firewall were **never modified** by tests.  
**Command:** `.\venv\Scripts\python.exe -m unittest discover -s tests -v`  
**Skipped tests:** `0`

---

## Run Summary

| Run | Date (UTC) | Tests | Passed | Failed | Skipped | Duration |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Baseline (pre-changes) | 2026-12-21 | 19 | 19 | 0 | 0 | 12.554s |
| Mid-phase regression (after Phase 2/3) | 2026-12-21 | 19 | 19 | 0 | 0 | 9.978s |
| Expanded suite — Initial | 2026-12-21 | 34 | 33 | 1* | 0 | 22.082s |
| **Final Run 1** | 2026-12-21 | **34** | **34** | **0** | **0** | **11.946s** |
| **Final Run 2** | 2026-12-21 | **34** | **34** | **0** | **0** | **11.914s** |

*\*Initial expanded run failed solely in the new test helper (`test_admin_cannot_approve_loans_and_rbac_on_endpoint_audit`) because the Admin dashboard has no CSRF form when zero accounts are locked. Updated helper to read CSRF token from `/endpoint-audit`; zero application bugs found.*

---

## Complete Coverage Table (34 Tests)

### Original Suite — `tests/test_securevault.py` (19/19 PASS)
1. `test_argon2id_hash_and_verify` — PASS
2. `test_totp_valid_and_invalid_codes` — PASS
3. `test_aes_gcm_roundtrip_and_aad_protection` — PASS
4. `test_aes_gcm_invalid_tag_and_legacy_compat` — PASS
5. `test_ed25519_sign_verify_and_tamper_detection` — PASS
6. `test_audit_chain_valid_and_tamper_detection` — PASS
7. `test_legacy_aad_migration_preserves_data` — PASS
8. `test_security_headers_and_cookie_flags` — PASS
9. `test_csrf_protection_rejects_missing_token` — PASS
10. `test_lockout_after_five_failed_attempts` — PASS
11. `test_session_idle_expiration` — PASS
12. `test_customer_rbac_idor_and_own_activity_scope` — PASS
13. `test_officer_pii_reveal_logging_and_assignment_rbac` — PASS
14. `test_auditor_readonly_and_no_decrypted_pii` — PASS
15. `test_optional_customer_mfa_enrollment_flow` — PASS
16. `test_customer_loan_application_and_validation` — PASS
17. `test_parse_windows_arp_and_ignore_multicast` — PASS
18. `test_threshold_prevents_single_flap_false_positive_and_logs_alert` — PASS
19. `test_duplicate_mac_detection` — PASS

### Expanded v2 Suite — `tests/test_v2_security.py` (15/15 PASS)
20. `test_v1_to_v2_migration_preserves_records_and_creates_backup` — PASS
21. `test_migration_aborts_safely_on_corrupted_chain` — PASS
22. `test_hmac_wrong_key_deletion_reorder_and_downgrade_detected` — PASS
23. `test_append_refused_when_chain_corrupted` — PASS
24. `test_key_validation_and_metadata_hides_secrets` — PASS
25. `test_aes_wrong_key_and_invalid_nonce` — PASS
26. `test_ed25519_v2_canonical_signature_binds_notes_and_key_id` — PASS
27. `test_totp_replay_protection` — PASS
28. `test_unknown_username_invalid_csrf_and_logout` — PASS
29. `test_lockout_expiry_and_successful_reset` — PASS
30. `test_officer_v2_signed_decision_with_notes_and_replay_block` — PASS
31. `test_admin_cannot_approve_loans_and_rbac_on_endpoint_audit` — PASS
32. `test_endpoint_audit_statuses_with_mocked_windows_runner` — PASS
33. `test_endpoint_audit_non_windows_reports_not_applicable` — PASS
34. `test_firewall_script_dry_run_safe` — PASS

---

## Live Environment & Non-Destructive Checks

| Check | Result |
| --- | --- |
| Live DB migration (`migrate_security_v2.py`) | Backup saved (`securevault.db.pre_v2_20261221T112211Z.bak`); fresh `AUDIT_HMAC_KEY` appended to `.env`; 6 additive columns added; **17 v1 SHA-256 + 1 v2 HMAC-SHA256** entries verified valid. |
| Existing Loan #1 signature | Verified `valid=True` (`v1`, `legacy-ed25519`). |
| Existing Customer PII (v2 AAD) | Customers #1 and #2 decrypt cleanly with AAD binding. |
| Key separation metadata | `aes-7a9c5a7f9369`, `hmac-a7a2f9370d98`, `ed25519-d0bbc33f7706` — `separated=True`. |
| Read-only `endpoint_audit.py` | `PASS=6, WARNING=2, FAIL=0, N/A=0` (BitLocker unverified without elevation; local SMB/NetBIOS ports `139`/`445` flagged). |
| Live HTTPS probe (`https://127.0.0.1:8443/login`) | HTTP `200 OK`; CSP, HSTS, CSRF verified; refined CSS `#171c26` served `200 OK`. |
