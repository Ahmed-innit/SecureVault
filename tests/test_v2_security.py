"""
tests/test_v2_security.py — Expanded regression & Phase 2/3 security tests.

Complements tests/test_securevault.py (all 19 original tests preserved untouched).
Uses isolated temporary SQLite databases, ephemeral keys, and mocked OS runners.
Never touches live securevault.db, .env, PEM keys, TLS certs, or firewall rules.
"""

import json
import os
import re
import sqlite3
import subprocess
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone

import pyotp

from app import create_app
from crypto_utils import (
    AUDIT_VERSION_HMAC,
    AUDIT_VERSION_LEGACY,
    ED25519_KEY_ID,
    GENESIS_HASH,
    SIG_VERSION_CANONICAL,
    SIG_VERSION_LEGACY,
    AuditChainCorruptedError,
    DecryptionError,
    KeyConfigurationError,
    _parse_hex_key,
    append_audit_event,
    compute_audit_hash,
    compute_audit_hmac,
    compute_key_fingerprint,
    decrypt_field,
    encrypt_field,
    get_key_metadata,
    hash_password,
    make_customer_aad,
    sign_decision,
    sign_decision_v2,
    verify_audit_chain,
    verify_decision_signature_detailed,
    verify_totp_with_step,
)
from endpoint_audit import run_endpoint_audit
from init_db import init_database
from migrate_security_v2 import migrate_database_v2

CSRF_RE = re.compile(r'(?:name="csrf_token"\s+value="|data-csrf=")([^"]+)"')


def extract_csrf(html: str) -> str:
    m = CSRF_RE.search(html)
    assert m, "CSRF token not found in HTML response"
    return m.group(1)


class V2AuditHmacTest(unittest.TestCase):
    def setUp(self):
        self.key_a = os.urandom(32)
        self.key_b = os.urandom(32)
        self.kid_a = compute_key_fingerprint(self.key_a, "hmac")

    def _create_legacy_db(self, db_path: str):
        conn = sqlite3.connect(db_path)
        conn.executescript("""
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                totp_secret TEXT,
                failed_attempts INTEGER DEFAULT 0,
                locked_until TEXT
            );
            CREATE TABLE customers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER UNIQUE NOT NULL,
                full_name TEXT NOT NULL,
                cnic_enc TEXT NOT NULL,
                income_enc TEXT NOT NULL,
                account_enc TEXT NOT NULL,
                assigned_officer_id INTEGER
            );
            CREATE TABLE loans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                customer_id INTEGER NOT NULL,
                amount REAL NOT NULL,
                purpose TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'PENDING',
                decided_by INTEGER,
                decided_at TEXT,
                signature TEXT
            );
            CREATE TABLE audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                details TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            );
        """)
        t1 = "2026-11-21T10:00:00+00:00"
        h1 = compute_audit_hash(GENESIS_HASH, t1, "SYSTEM", "DB_INIT", "legacy genesis")
        conn.execute(
            "INSERT INTO audit_log (timestamp, actor, action, details, prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?)",
            (t1, "SYSTEM", "DB_INIT", "legacy genesis", GENESIS_HASH, h1),
        )
        t2 = "2026-11-21T10:05:00+00:00"
        h2 = compute_audit_hash(h1, t2, "officer1", "LOGIN_SUCCESS", "legacy login")
        conn.execute(
            "INSERT INTO audit_log (timestamp, actor, action, details, prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?)",
            (t2, "officer1", "LOGIN_SUCCESS", "legacy login", h1, h2),
        )
        ts_sig = "2026-11-21T10:10:00+00:00"
        sig_v1 = sign_decision(1, 1, 50000.0, "APPROVED", 2, ts_sig, version=SIG_VERSION_LEGACY)
        conn.execute(
            "INSERT INTO loans (customer_id, amount, purpose, status, decided_by, decided_at, signature) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (1, 50000.0, "Legacy shop loan", "APPROVED", 2, ts_sig, sig_v1),
        )
        conn.commit()
        conn.close()

    def test_v1_to_v2_migration_preserves_records_and_creates_backup(self):
        with tempfile.TemporaryDirectory() as td:
            db = os.path.join(td, "legacy.db")
            self._create_legacy_db(db)

            res = migrate_database_v2(db_path=db, hmac_key=self.key_a, backup=True, record_transition=True)
            self.assertTrue(os.path.exists(res["backup_path"]))
            self.assertEqual(res["post_check"]["v1_count"], 2)
            self.assertEqual(res["post_check"]["v2_count"], 1)
            self.assertEqual(res["post_check"]["transition_id"], 3)
            self.assertTrue(res["post_check"]["valid"])

            # Verify historical v1 loan signature still validates cleanly
            conn = sqlite3.connect(db)
            conn.row_factory = sqlite3.Row
            loan = conn.execute("SELECT * FROM loans WHERE id = 1").fetchone()
            conn.close()
            lv = verify_decision_signature_detailed(
                loan["id"], loan["customer_id"], loan["amount"], loan["status"],
                loan["decided_by"], loan["decided_at"], loan["signature"],
                sig_version=loan["sig_version"], sig_key_id=loan["sig_key_id"],
            )
            self.assertTrue(lv["valid"])

    def test_migration_aborts_safely_on_corrupted_chain(self):
        with tempfile.TemporaryDirectory() as td:
            db = os.path.join(td, "bad.db")
            self._create_legacy_db(db)
            conn = sqlite3.connect(db)
            conn.execute("UPDATE audit_log SET details = 'tampered' WHERE id = 1")
            conn.commit()
            conn.close()

            with self.assertRaises(RuntimeError):
                migrate_database_v2(db_path=db, hmac_key=self.key_a, backup=True)

    def test_hmac_wrong_key_deletion_reorder_and_downgrade_detected(self):
        with tempfile.TemporaryDirectory() as td:
            db = os.path.join(td, "hmac.db")
            self._create_legacy_db(db)
            migrate_database_v2(db_path=db, hmac_key=self.key_a, backup=False, record_transition=True)
            append_audit_event(db, "officer1", "PII_VIEWED", "field=cnic customer_id=1", hmac_key=self.key_a)

            conn = sqlite3.connect(db)
            conn.row_factory = sqlite3.Row
            rows = [dict(r) for r in conn.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()]
            conn.close()

            # Valid with matching key
            self.assertTrue(verify_audit_chain(rows, hmac_key=self.key_a)["valid"])

            # Wrong HMAC key rejected
            bad_key = verify_audit_chain(rows, hmac_key=self.key_b)
            self.assertFalse(bad_key["valid"])

            # Deletion detected
            deleted = [rows[0], rows[2], rows[3]]
            self.assertFalse(verify_audit_chain(deleted, hmac_key=self.key_a)["valid"])

            # Reordering detected
            reordered = [rows[0], rows[2], rows[1], rows[3]]
            self.assertFalse(verify_audit_chain(reordered, hmac_key=self.key_a)["valid"])

            # Version downgrade (v1 entry appended after v2) rejected
            last_h = rows[-1]["entry_hash"]
            t_fake = "2026-12-21T12:00:00+00:00"
            h_fake = compute_audit_hash(last_h, t_fake, "attacker", "FAKE", "downgrade")
            downgraded = rows + [{
                "id": 99,
                "timestamp": t_fake,
                "actor": "attacker",
                "action": "FAKE",
                "details": "downgrade",
                "prev_hash": last_h,
                "entry_hash": h_fake,
                "hash_version": AUDIT_VERSION_LEGACY,
                "key_id": None,
            }]
            dg = verify_audit_chain(downgraded, hmac_key=self.key_a)
            self.assertFalse(dg["valid"])
            self.assertIn("downgrade", dg["reason"].lower())

    def test_append_refused_when_chain_corrupted(self):
        with tempfile.TemporaryDirectory() as td:
            db = os.path.join(td, "corrupt.db")
            init_database(db_path=db, force=True, quiet=True)
            conn = sqlite3.connect(db)
            conn.execute("UPDATE audit_log SET details = 'altered' WHERE id = 1")
            conn.commit()
            conn.close()

            with self.assertRaises(AuditChainCorruptedError):
                append_audit_event(db, "officer1", "LOGIN_SUCCESS", "should be refused")

            # Confirm row count stayed 1 (nothing appended)
            conn = sqlite3.connect(db)
            count = conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
            conn.close()
            self.assertEqual(count, 1)


class V2CryptoAndKeyManagementTest(unittest.TestCase):
    def test_key_validation_and_metadata_hides_secrets(self):
        with self.assertRaises(KeyConfigurationError):
            _parse_hex_key("TEST_KEY", None, required=True)
        with self.assertRaises(KeyConfigurationError):
            _parse_hex_key("TEST_KEY", "not-hex!", required=True)
        with self.assertRaises(KeyConfigurationError):
            _parse_hex_key("TEST_KEY", "ab" * 16, expected_bytes=32, required=True)

        meta = get_key_metadata()
        self.assertTrue(meta["separated"])
        serialized = json.dumps(meta)
        self.assertNotIn(os.environ.get("AES_MASTER_KEY", "___NONE___"), serialized)
        self.assertIn("aes-", meta["aes"]["key_id"])
        self.assertIn("hmac-", meta["audit_hmac"]["key_id"])
        self.assertIn("ed25519-", meta["ed25519"]["key_id"])

    def test_aes_wrong_key_and_invalid_nonce(self):
        k1 = os.urandom(32)
        k2 = os.urandom(32)
        aad = make_customer_aad(1, "cnic")
        ct = encrypt_field("37405-1234567-1", aad=aad, key=k1)
        with self.assertRaises(DecryptionError):
            decrypt_field(ct, aad=aad, key=k2)
        with self.assertRaises(ValueError):
            encrypt_field("37405-1234567-1", aad=aad, key=k1, nonce=b"short")

    def test_ed25519_v2_canonical_signature_binds_notes_and_key_id(self):
        ts = "2026-12-21T10:00:00+00:00"
        signed = sign_decision_v2(1, 1, 50000.0, "APPROVED", 2, ts, decision_notes="Verified income slip")
        self.assertEqual(signed["sig_version"], SIG_VERSION_CANONICAL)
        self.assertEqual(signed["sig_key_id"], ED25519_KEY_ID)

        ok = verify_decision_signature_detailed(
            1, 1, 50000.0, "APPROVED", 2, ts, signed["signature"],
            decision_notes="Verified income slip",
            sig_version=signed["sig_version"], sig_key_id=signed["sig_key_id"],
        )
        self.assertTrue(ok["valid"])

        # Modifying decision notes invalidates v2 signature
        bad_notes = verify_decision_signature_detailed(
            1, 1, 50000.0, "APPROVED", 2, ts, signed["signature"],
            decision_notes="Forged override note",
            sig_version=signed["sig_version"], sig_key_id=signed["sig_key_id"],
        )
        self.assertFalse(bad_notes["valid"])

        # Unknown key ID rejected explicitly
        bad_kid = verify_decision_signature_detailed(
            1, 1, 50000.0, "APPROVED", 2, ts, signed["signature"],
            decision_notes="Verified income slip",
            sig_version=signed["sig_version"], sig_key_id="ed25519-000000000000",
        )
        self.assertFalse(bad_kid["valid"])
        self.assertIn("Unknown signing key", bad_kid["reason"])

    def test_totp_replay_protection(self):
        secret = pyotp.random_base32()
        now = time.time()
        code = pyotp.TOTP(secret).at(now)
        ok, step = verify_totp_with_step(secret, code, last_used_step=None, for_time=now)
        self.assertTrue(ok)
        self.assertIsNotNone(step)
        # Replaying the exact same code/step must be rejected
        replay_ok, _ = verify_totp_with_step(secret, code, last_used_step=step, for_time=now)
        self.assertFalse(replay_ok)
        # Next 30s time step code succeeds
        next_code = pyotp.TOTP(secret).at(now + 30)
        next_ok, next_step = verify_totp_with_step(secret, next_code, last_used_step=step, for_time=now + 30)
        self.assertTrue(next_ok)
        self.assertGreater(next_step, step)


class V2WebAuthAndRbacTest(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test_v2.db")
        self.secrets = init_database(db_path=self.db_path, force=True, quiet=True)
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

    def test_unknown_username_invalid_csrf_and_logout(self):
        # Unknown user gets generic error
        r_unk = self._login("nonexistent_user", "GuessPass123!")
        self.assertEqual(r_unk.status_code, 200)
        self.assertIn("invalid credentials", r_unk.get_data(as_text=True).lower())

        # Invalid CSRF token rejected
        self.client.get("/login", base_url="https://127.0.0.1:8443")
        bad_csrf = self.client.post(
            "/login",
            data={"username": "customer1", "password": "Cust1@Secure2026!", "csrf_token": "wrong-token"},
            base_url="https://127.0.0.1:8443",
        )
        self.assertEqual(bad_csrf.status_code, 403)

        # Valid login -> logout clears session
        self.assertEqual(self._login("customer1", "Cust1@Secure2026!").status_code, 302)
        self.client.get("/logout", base_url="https://127.0.0.1:8443")
        dash = self.client.get("/dashboard", base_url="https://127.0.0.1:8443", follow_redirects=False)
        self.assertEqual(dash.status_code, 302)
        self.assertIn("/login", dash.headers.get("Location", ""))

    def test_lockout_expiry_and_successful_reset(self):
        # Trigger 5 failed attempts
        for _ in range(5):
            self._login("customer1", "Wrong!")
        # Move locked_until into the past to verify automatic expiry
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "UPDATE users SET locked_until = ? WHERE username = 'customer1'",
            ((datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(),),
        )
        conn.commit()
        conn.close()
        self.assertEqual(self._login("customer1", "Cust1@Secure2026!").status_code, 302)
        conn = sqlite3.connect(self.db_path)
        fa, lu = conn.execute("SELECT failed_attempts, locked_until FROM users WHERE username='customer1'").fetchone()
        conn.close()
        self.assertEqual(fa, 0)
        self.assertIsNone(lu)

    def test_officer_v2_signed_decision_with_notes_and_replay_block(self):
        code = pyotp.TOTP(self.secrets["officer_totp"]).now()
        self.assertEqual(self._login("officer1", "Officer@Secure2026!", code).status_code, 302)
        # Logout and try replaying the EXACT same TOTP code -> must be rejected
        self.client.get("/logout", base_url="https://127.0.0.1:8443")
        replay = self._login("officer1", "Officer@Secure2026!", code)
        self.assertEqual(replay.status_code, 200)

        # Log back in with next valid time-step code by clearing step for test determinism
        conn = sqlite3.connect(self.db_path)
        conn.execute("UPDATE users SET last_totp_step = NULL, failed_attempts = 0 WHERE username='officer1'")
        conn.commit()
        conn.close()
        self.assertEqual(self._login("officer1", "Officer@Secure2026!", pyotp.TOTP(self.secrets["officer_totp"]).now()).status_code, 302)

        dash = self.client.get("/dashboard", base_url="https://127.0.0.1:8443")
        csrf = extract_csrf(dash.get_data(as_text=True))
        self.client.post(
            "/loan/1/decide",
            data={"decision": "APPROVED", "decision_notes": "Approved after cashflow check", "csrf_token": csrf},
            base_url="https://127.0.0.1:8443",
        )
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        loan = conn.execute("SELECT * FROM loans WHERE id = 1").fetchone()
        conn.close()
        self.assertEqual(loan["sig_version"], SIG_VERSION_CANONICAL)
        self.assertEqual(loan["decision_notes"], "Approved after cashflow check")
        self.assertTrue(
            verify_decision_signature_detailed(
                loan["id"], loan["customer_id"], loan["amount"], loan["status"],
                loan["decided_by"], loan["decided_at"], loan["signature"],
                decision_notes=loan["decision_notes"],
                sig_version=loan["sig_version"], sig_key_id=loan["sig_key_id"],
            )["valid"]
        )

    def test_admin_cannot_approve_loans_and_rbac_on_endpoint_audit(self):
        # Customer blocked from /endpoint-audit
        self.assertEqual(self._login("customer1", "Cust1@Secure2026!").status_code, 302)
        self.assertEqual(self.client.get("/endpoint-audit", base_url="https://127.0.0.1:8443").status_code, 403)
        self.client.get("/logout", base_url="https://127.0.0.1:8443")

        # Admin can view /dashboard key metadata & /endpoint-audit, but CANNOT approve loans
        admin_code = pyotp.TOTP(self.secrets["admin_totp"]).now()
        self.assertEqual(self._login("admin1", "Admin@Secure2026!", admin_code).status_code, 302)
        dash = self.client.get("/dashboard", base_url="https://127.0.0.1:8443")
        html = dash.get_data(as_text=True)
        self.assertIn("aes-", html)
        self.assertIn("hmac-", html)
        self.assertIn("ed25519-", html)
        ep_page = self.client.get("/endpoint-audit", base_url="https://127.0.0.1:8443")
        self.assertEqual(ep_page.status_code, 200)
        csrf = extract_csrf(ep_page.get_data(as_text=True))
        self.assertEqual(
            self.client.post("/loan/1/decide", data={"decision": "APPROVED", "csrf_token": csrf}, base_url="https://127.0.0.1:8443").status_code,
            403,
        )


class EndpointAndFirewallDefenceTest(unittest.TestCase):
    def test_endpoint_audit_statuses_with_mocked_windows_runner(self):
        def mock_runner(cmd):
            s = " ".join(cmd)
            if "Get-NetFirewallProfile" in s:
                return 0, json.dumps([{"Name": "Domain", "Enabled": True}, {"Name": "Private", "Enabled": False}]), ""
            if "Get-MpComputerStatus" in s:
                return 0, json.dumps({"AntivirusEnabled": True, "RealTimeProtectionEnabled": True, "AMServiceEnabled": True}), ""
            if "Get-Service wuauserv" in s:
                return 0, json.dumps({"Status": 4, "StartType": 2}), ""
            if "Get-BitLockerVolume" in s:
                return 1, "", "Access denied"
            if "Get-SmbServerConfiguration" in s:
                return 0, json.dumps({"EnableSMB1Protocol": False}), ""
            if "Get-Service RemoteRegistry" in s:
                return 0, json.dumps({"Status": 1, "StartType": 4}), ""
            if "fDenyTSConnections" in s:
                return 0, "1", ""
            if "Get-NetTCPConnection" in s:
                return 0, json.dumps([{"LocalAddress": "0.0.0.0", "LocalPort": 445}]), ""
            return 1, "", "Unknown command"

        rep = run_endpoint_audit(runner=mock_runner, os_name="Windows")
        statuses = {c["name"]: c["status"] for c in rep["checks"]}
        self.assertEqual(statuses["Windows Firewall Profiles"], "FAIL")
        self.assertEqual(statuses["Windows Defender / Antivirus"], "PASS")
        self.assertEqual(statuses["BitLocker Drive Encryption"], "WARNING")  # Never falsely PASS!
        self.assertEqual(statuses["SMBv1 Protocol"], "PASS")
        self.assertEqual(statuses["Listening TCP Ports"], "WARNING")

    def test_endpoint_audit_non_windows_reports_not_applicable(self):
        rep = run_endpoint_audit(os_name="Linux")
        self.assertEqual(rep["counts"]["NOT APPLICABLE"], 8)
        self.assertEqual(rep["counts"]["PASS"], 0)

    def test_firewall_script_dry_run_safe(self):
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "firewall_policy.ps1"],
            capture_output=True, text=True, timeout=10, check=False,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("[DRY-RUN]", proc.stdout)
        self.assertIn("No firewall changes made", proc.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
