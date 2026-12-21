"""
tests/test_securevault.py — Comprehensive isolated security test suite for SecureVault.

Uses a temporary SQLite database for every test class/case — NEVER modifies
the real production/demo securevault.db, keys, or certificates.
"""

import os
import re
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

import pyotp

from app import create_app
from crypto_utils import (
    DecryptionError,
    append_audit_event,
    compute_audit_hash,
    decrypt_field,
    encrypt_field,
    hash_password,
    make_customer_aad,
    sign_decision,
    verify_audit_chain,
    verify_decision_signature,
    verify_password,
    verify_totp,
)
from init_db import init_database
from migrate_aad import migrate_customer_fields
from net_monitor import ArpAnomalyDetector, build_simulated_snapshots, parse_arp_output, record_alerts

CSRF_RE = re.compile(r'(?:name="csrf_token"\s+value="|data-csrf=")([^"]+)"')


def extract_csrf(html: str) -> str:
    m = CSRF_RE.search(html)
    assert m, "CSRF token input not found in HTML response"
    return m.group(1)


class CryptoPrimitivesTest(unittest.TestCase):
    def test_argon2id_hash_and_verify(self):
        pw = "StrongTestPass@2026!"
        hashed = hash_password(pw)
        self.assertTrue(hashed.startswith("$argon2id$"))
        self.assertTrue(verify_password(hashed, pw))
        self.assertFalse(verify_password(hashed, "WrongPassword!"))
        self.assertFalse(verify_password("not-a-valid-hash", pw))

    def test_totp_valid_and_invalid_codes(self):
        secret = pyotp.random_base32()
        valid_code = pyotp.TOTP(secret).now()
        self.assertTrue(verify_totp(secret, valid_code))
        self.assertFalse(verify_totp(secret, "000000" if valid_code != "000000" else "999999"))
        self.assertFalse(verify_totp(secret, "abc"))
        self.assertFalse(verify_totp(secret, ""))

    def test_aes_gcm_roundtrip_and_aad_protection(self):
        aad1 = make_customer_aad(1, "cnic")
        aad2 = make_customer_aad(2, "cnic")
        aad_income = make_customer_aad(1, "income")
        ct = encrypt_field("37405-1234567-1", aad=aad1)
        self.assertTrue(ct.startswith("v2:"))
        self.assertEqual(decrypt_field(ct, aad=aad1), "37405-1234567-1")

        # Ciphertext substitution to a different customer MUST fail
        with self.assertRaises(DecryptionError):
            decrypt_field(ct, aad=aad2)
        # Substitution to a different field MUST fail
        with self.assertRaises(DecryptionError):
            decrypt_field(ct, aad=aad_income)
        # Missing AAD on v2 payload MUST fail
        with self.assertRaises(DecryptionError):
            decrypt_field(ct, aad=None)

    def test_aes_gcm_invalid_tag_and_legacy_compat(self):
        aad = make_customer_aad(1, "account")
        ct = encrypt_field("PK36SCBL0000001123456702", aad=aad)
        # Flip a character inside the Base64 tag area
        corrupted = ct[:-2] + ("A" if ct[-2] != "A" else "B") + ct[-1]
        with self.assertRaises(DecryptionError):
            decrypt_field(corrupted, aad=aad)
        # Malformed / truncated input
        with self.assertRaises(DecryptionError):
            decrypt_field("v2:AAAA", aad=aad)
        # Legacy ciphertext (without prefix / aad=None) remains readable
        legacy_ct = encrypt_field("85000", aad=None)
        self.assertFalse(legacy_ct.startswith("v2:"))
        self.assertEqual(decrypt_field(legacy_ct, aad=aad), "85000")

    def test_ed25519_sign_verify_and_tamper_detection(self):
        ts = "2026-12-19T12:00:00+00:00"
        sig = sign_decision(1, 1, 50000.0, "APPROVED", 2, ts)
        self.assertTrue(verify_decision_signature(1, 1, 50000.0, "APPROVED", 2, ts, sig))
        # Modifying amount, status, officer, or timestamp must invalidate signature
        self.assertFalse(verify_decision_signature(1, 1, 90000.0, "APPROVED", 2, ts, sig))
        self.assertFalse(verify_decision_signature(1, 1, 50000.0, "REJECTED", 2, ts, sig))
        self.assertFalse(verify_decision_signature(1, 1, 50000.0, "APPROVED", 3, ts, sig))
        self.assertFalse(verify_decision_signature(1, 1, 50000.0, "APPROVED", 2, ts, "invalid-sig"))

    def test_audit_chain_valid_and_tamper_detection(self):
        with tempfile.TemporaryDirectory() as td:
            db = os.path.join(td, "chain.db")
            init_database(db_path=db, force=True, quiet=True)
            append_audit_event(db, "officer1", "LOGIN_SUCCESS", "test login")
            append_audit_event(db, "officer1", "PII_VIEWED", "field=cnic customer_id=1")

            conn = sqlite3.connect(db)
            conn.row_factory = sqlite3.Row
            rows = conn.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()
            ok_res = verify_audit_chain(rows)
            self.assertTrue(ok_res["valid"])
            self.assertEqual(ok_res["count"], 3)

            # Tamper with row #2 details directly in SQLite
            conn.execute("UPDATE audit_log SET details = 'forged record' WHERE id = 2")
            conn.commit()
            rows_tampered = conn.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()
            conn.close()

            bad_res = verify_audit_chain(rows_tampered)
            self.assertFalse(bad_res["valid"])
            self.assertEqual(bad_res["broken_id"], 2)

    def test_legacy_aad_migration_preserves_data(self):
        with tempfile.TemporaryDirectory() as td:
            db = os.path.join(td, "mig.db")
            init_database(db_path=db, force=True, quiet=True)
            # Downgrade customer 1 cnic_enc to legacy ciphertext without AAD
            conn = sqlite3.connect(db)
            legacy_cnic = encrypt_field("37405-1234567-1", aad=None)
            conn.execute("UPDATE customers SET cnic_enc = ? WHERE id = 1", (legacy_cnic,))
            conn.commit()
            conn.close()

            res = migrate_customer_fields(db_path=db, backup=True)
            self.assertEqual(res["migrated"], 1)
            self.assertEqual(res["already_v2"], 5)
            self.assertTrue(os.path.exists(res["backup_path"]))

            conn = sqlite3.connect(db)
            new_ct = conn.execute("SELECT cnic_enc FROM customers WHERE id = 1").fetchone()[0]
            conn.close()
            self.assertTrue(new_ct.startswith("v2:"))
            self.assertEqual(decrypt_field(new_ct, aad=make_customer_aad(1, "cnic")), "37405-1234567-1")
            with self.assertRaises(DecryptionError):
                decrypt_field(new_ct, aad=make_customer_aad(2, "cnic"))


class WebApplicationSecurityTest(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test_sv.db")
        self.secrets = init_database(db_path=self.db_path, force=True, quiet=True)
        # Reassign customer 2 to a second officer for cross-officer isolation testing
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "INSERT INTO users (username, password_hash, role, totp_secret) VALUES (?, ?, ?, ?)",
            ("officer2", hash_password("Officer2@Secure2026!"), "officer", pyotp.random_base32()),
        )
        officer2_id = conn.execute("SELECT id FROM users WHERE username='officer2'").fetchone()[0]
        conn.execute("UPDATE customers SET assigned_officer_id = ? WHERE id = 2", (officer2_id,))
        conn.commit()
        conn.close()

        self.app = create_app(
            db_path=self.db_path,
            test_config={"TESTING": True, "SESSION_COOKIE_SECURE": True, "ENABLE_HSTS": True},
        )
        self.client = self.app.test_client()

    def tearDown(self):
        self.tmpdir.cleanup()

    def _login(self, username: str, password: str, totp_code: str = ""):
        page = self.client.get("/login", base_url="https://127.0.0.1:8443")
        csrf = extract_csrf(page.get_data(as_text=True))
        return self.client.post(
            "/login",
            data={"username": username, "password": password, "totp_code": totp_code, "csrf_token": csrf},
            base_url="https://127.0.0.1:8443",
            follow_redirects=False,
        )

    def _audit_actions(self) -> list[tuple[str, str, str]]:
        conn = sqlite3.connect(self.db_path)
        rows = conn.execute("SELECT actor, action, details FROM audit_log ORDER BY id ASC").fetchall()
        conn.close()
        return rows

    def test_security_headers_and_cookie_flags(self):
        resp = self.client.get("/login", base_url="https://127.0.0.1:8443")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
        self.assertIn("default-src 'self'", resp.headers.get("Content-Security-Policy", ""))
        self.assertIn("max-age=31536000", resp.headers.get("Strict-Transport-Security", ""))
        self.assertIn("no-store", resp.headers.get("Cache-Control", ""))
        set_cookie = resp.headers.get("Set-Cookie", "")
        self.assertIn("HttpOnly", set_cookie)
        self.assertIn("Secure", set_cookie)
        self.assertIn("SameSite=Lax", set_cookie)

    def test_csrf_protection_rejects_missing_token(self):
        resp = self.client.post(
            "/login",
            data={"username": "customer1", "password": "Cust1@Secure2026!"},
            base_url="https://127.0.0.1:8443",
        )
        self.assertEqual(resp.status_code, 403)
        self.assertTrue(any(a == "CSRF_REJECTED" for _, a, _ in self._audit_actions()))

    def test_lockout_after_five_failed_attempts(self):
        for i in range(5):
            r = self._login("customer1", "WrongPass!")
            self.assertEqual(r.status_code, 200)
        # 6th attempt even with CORRECT password must be blocked by lockout
        blocked = self._login("customer1", "Cust1@Secure2026!")
        self.assertEqual(blocked.status_code, 200)
        self.assertIn("temporarily locked", blocked.get_data(as_text=True).lower())
        self.assertTrue(any(a == "LOGIN_BLOCKED_LOCKOUT" for _, a, _ in self._audit_actions()))

        # Admin can unlock account
        admin_code = pyotp.TOTP(self.secrets["admin_totp"]).now()
        self.assertEqual(self._login("admin1", "Admin@Secure2026!", admin_code).status_code, 302)
        dash = self.client.get("/dashboard", base_url="https://127.0.0.1:8443")
        csrf = extract_csrf(dash.get_data(as_text=True))
        cust1_id = 4
        unlock = self.client.post(
            f"/admin/user/{cust1_id}/unlock",
            data={"csrf_token": csrf},
            base_url="https://127.0.0.1:8443",
            follow_redirects=False,
        )
        self.assertEqual(unlock.status_code, 302)
        self.assertTrue(any(a == "ADMIN_UNLOCK_USER" for _, a, _ in self._audit_actions()))

    def test_session_idle_expiration(self):
        self.assertEqual(self._login("customer1", "Cust1@Secure2026!").status_code, 302)
        with self.client.session_transaction(base_url="https://127.0.0.1:8443") as sess:
            sess["last_activity"] = (datetime.now(timezone.utc) - timedelta(minutes=20)).isoformat()
        resp = self.client.get("/dashboard", base_url="https://127.0.0.1:8443", follow_redirects=False)
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login", resp.headers.get("Location", ""))
        self.assertTrue(any(a == "SESSION_EXPIRED" for _, a, _ in self._audit_actions()))

    def test_customer_rbac_idor_and_own_activity_scope(self):
        self.assertEqual(self._login("customer1", "Cust1@Secure2026!").status_code, 302)
        # Own record allowed (masked by default!)
        own = self.client.get("/customer/1", base_url="https://127.0.0.1:8443")
        self.assertEqual(own.status_code, 200)
        body = own.get_data(as_text=True)
        self.assertNotIn("37405-1234567-1", body)  # CNIC must be masked!
        self.assertIn("37405-*******-1", body)

        # Other customer record blocked (IDOR)
        idor = self.client.get("/customer/2", base_url="https://127.0.0.1:8443")
        self.assertEqual(idor.status_code, 403)
        self.assertTrue(any(a == "IDOR_ATTEMPT_BLOCKED" for _, a, _ in self._audit_actions()))

        # Cannot access audit log
        self.assertEqual(self.client.get("/audit", base_url="https://127.0.0.1:8443").status_code, 403)

        # Cannot approve a loan
        csrf = extract_csrf(body)
        self.assertEqual(
            self.client.post("/loan/1/decide", data={"decision": "APPROVED", "csrf_token": csrf}, base_url="https://127.0.0.1:8443").status_code,
            403,
        )

        # Timeline shows customer1 events only, not SYSTEM DB_INIT
        tl = self.client.get("/timeline", base_url="https://127.0.0.1:8443").get_data(as_text=True)
        self.assertNotIn("DB_INIT", tl)
        self.assertIn("CUSTOMER_RECORD_VIEWED", tl)

    def test_officer_pii_reveal_logging_and_assignment_rbac(self):
        officer_code = pyotp.TOTP(self.secrets["officer_totp"]).now()
        self.assertEqual(self._login("officer1", "Officer@Secure2026!", officer_code).status_code, 302)

        # Assigned customer #1 allowed, masked by default
        detail = self.client.get("/customer/1", base_url="https://127.0.0.1:8443")
        self.assertEqual(detail.status_code, 200)
        html = detail.get_data(as_text=True)
        self.assertNotIn("37405-1234567-1", html)
        csrf = extract_csrf(html)

        # Reveal single field via JSON endpoint
        rev = self.client.post(
            "/customer/1/reveal",
            data={"field": "cnic", "csrf_token": csrf},
            headers={"Accept": "application/json", "X-CSRF-Token": csrf},
            base_url="https://127.0.0.1:8443",
        )
        self.assertEqual(rev.status_code, 200)
        data = rev.get_json()
        self.assertEqual(data["value"], "37405-1234567-1")

        # Audit log MUST record PII_VIEWED WITHOUT plaintext CNIC!
        actions = self._audit_actions()
        pii_logs = [d for _, a, d in actions if a == "PII_VIEWED"]
        self.assertTrue(len(pii_logs) >= 1)
        self.assertNotIn("37405-1234567-1", pii_logs[-1])
        self.assertIn("field=cnic", pii_logs[-1])

        # Unassigned customer #2 blocked for officer1 (both view and reveal!)
        self.assertEqual(self.client.get("/customer/2", base_url="https://127.0.0.1:8443").status_code, 403)
        self.assertEqual(
            self.client.post(
                "/customer/2/reveal",
                data={"field": "cnic", "csrf_token": csrf},
                headers={"Accept": "application/json", "X-CSRF-Token": csrf},
                base_url="https://127.0.0.1:8443",
            ).status_code,
            403,
        )

        # Officer blocked from /audit
        self.assertEqual(self.client.get("/audit", base_url="https://127.0.0.1:8443").status_code, 403)

        # Officer can approve assigned loan #1 -> Ed25519 signature stored
        dec = self.client.post(
            "/loan/1/decide",
            data={"decision": "APPROVED", "csrf_token": csrf},
            base_url="https://127.0.0.1:8443",
            follow_redirects=False,
        )
        self.assertEqual(dec.status_code, 302)
        conn = sqlite3.connect(self.db_path)
        loan_row = conn.execute("SELECT status, signature FROM loans WHERE id = 1").fetchone()
        conn.close()
        self.assertEqual(loan_row[0], "APPROVED")
        self.assertIsNotNone(loan_row[1])

    def test_auditor_readonly_and_no_decrypted_pii(self):
        self.assertEqual(self._login("auditor1", "Auditor@Secure2026!").status_code, 302)
        dash = self.client.get("/dashboard", base_url="https://127.0.0.1:8443")
        self.assertEqual(dash.status_code, 200)
        body = dash.get_data(as_text=True)
        # Auditor MUST NOT see decrypted CNIC/income/account
        self.assertNotIn("37405-1234567-1", body)
        self.assertNotIn("PK36SCBL0000001123456702", body)
        self.assertNotIn("85000", body)

        # Auditor cannot view customer detail or decide loans
        self.assertEqual(self.client.get("/customer/1", base_url="https://127.0.0.1:8443").status_code, 403)
        csrf = extract_csrf(self.client.get("/audit", base_url="https://127.0.0.1:8443").get_data(as_text=True))
        self.assertEqual(
            self.client.post("/loan/1/decide", data={"decision": "REJECTED", "csrf_token": csrf}, base_url="https://127.0.0.1:8443").status_code,
            403,
        )
        # Audit verify works cleanly
        ver = self.client.post("/audit/verify", data={"csrf_token": csrf}, base_url="https://127.0.0.1:8443", follow_redirects=True)
        self.assertIn("VERIFIED", ver.get_data(as_text=True))

    def test_optional_customer_mfa_enrollment_flow(self):
        self.assertEqual(self._login("customer1", "Cust1@Secure2026!").status_code, 302)
        setup_page = self.client.get("/mfa/setup", base_url="https://127.0.0.1:8443")
        self.assertEqual(setup_page.status_code, 200)
        html = setup_page.get_data(as_text=True)
        self.assertIn("data:image/svg+xml;base64,", html)
        csrf = extract_csrf(html)
        with self.client.session_transaction(base_url="https://127.0.0.1:8443") as sess:
            pending_secret = sess["pending_totp_secret"]
        code = pyotp.TOTP(pending_secret).now()
        enable = self.client.post(
            "/mfa/enable",
            data={"totp_code": code, "csrf_token": csrf},
            base_url="https://127.0.0.1:8443",
            follow_redirects=True,
        )
        self.assertIn("enabled", enable.get_data(as_text=True).lower())
        # Logout and verify MFA is now enforced on login
        self.client.get("/logout", base_url="https://127.0.0.1:8443")
        fail_no_mfa = self._login("customer1", "Cust1@Secure2026!", "")
        self.assertEqual(fail_no_mfa.status_code, 200)
        ok_with_mfa = self._login("customer1", "Cust1@Secure2026!", pyotp.TOTP(pending_secret).now())
        self.assertEqual(ok_with_mfa.status_code, 302)

    def test_customer_loan_application_and_validation(self):
        self.assertEqual(self._login("customer1", "Cust1@Secure2026!").status_code, 302)
        dash = self.client.get("/dashboard", base_url="https://127.0.0.1:8443")
        csrf = extract_csrf(dash.get_data(as_text=True))
        ok = self.client.post(
            "/loan/apply",
            data={"amount": "25000", "purpose": "Tailoring machine repair", "csrf_token": csrf},
            base_url="https://127.0.0.1:8443",
            follow_redirects=True,
        )
        self.assertIn("queued for officer review", ok.get_data(as_text=True).lower())
        self.assertTrue(any(a == "LOAN_SUBMITTED" for _, a, _ in self._audit_actions()))


class NetworkMonitorTest(unittest.TestCase):
    def test_parse_windows_arp_and_ignore_multicast(self):
        sample = """
Interface: 192.168.10.20 --- 0x6
  Internet Address      Physical Address      Type
  192.168.10.1          aa-bb-cc-11-22-01     dynamic
  192.168.10.255        ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
"""
        parsed = parse_arp_output(sample)
        self.assertEqual(parsed, {"192.168.10.1": "aa:bb:cc:11:22:01"})

    def test_threshold_prevents_single_flap_false_positive_and_logs_alert(self):
        with tempfile.TemporaryDirectory() as td:
            db = os.path.join(td, "net.db")
            init_database(db_path=db, force=True, quiet=True)
            detector = ArpAnomalyDetector(change_threshold=2, window_seconds=60)
            snaps = build_simulated_snapshots("gateway-spoof")
            self.assertEqual(detector.process_snapshot(snaps[0][1], timestamp=snaps[0][0], simulated=True), [])
            # Single change should NOT alert (threshold=2)
            self.assertEqual(detector.process_snapshot(snaps[1][1], timestamp=snaps[1][0], simulated=True), [])
            # Second change within 60s MUST alert
            alerts = detector.process_snapshot(snaps[2][1], timestamp=snaps[2][0], simulated=True)
            self.assertEqual(len(alerts), 1)
            self.assertEqual(alerts[0]["action"], "NETWORK_ALERT_SIMULATED")
            logged = record_alerts(alerts, db, dry_run=False)
            self.assertEqual(logged, 1)

            conn = sqlite3.connect(db)
            conn.row_factory = sqlite3.Row
            rows = conn.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()
            conn.close()
            self.assertTrue(verify_audit_chain(rows)["valid"])
            self.assertEqual(rows[-1]["action"], "NETWORK_ALERT_SIMULATED")

    def test_duplicate_mac_detection(self):
        detector = ArpAnomalyDetector(change_threshold=2, window_seconds=60)
        snaps = build_simulated_snapshots("duplicate-mac")
        alerts = detector.process_snapshot(snaps[0][1], timestamp=snaps[0][0], simulated=True)
        self.assertEqual(len(alerts), 1)
        self.assertIn("Duplicate MAC", alerts[0]["details"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
