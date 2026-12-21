"""
init_db.py — Initialize a fresh SecureVault SQLite database.

Safety guard: Refuses to overwrite an existing securevault.db unless
explicitly passed `--force`, preventing accidental destruction of live data.
"""

import os
import sqlite3
import sys
from datetime import datetime, timezone

from crypto_utils import (
    AUDIT_KEY_ID,
    AUDIT_VERSION_HMAC,
    AUDIT_VERSION_LEGACY,
    BASE_DIR,
    GENESIS_HASH,
    SIG_VERSION_CANONICAL,
    compute_audit_hash,
    compute_audit_hmac,
    encrypt_field,
    generate_totp_secret,
    hash_password,
    make_customer_aad,
)


def init_database(db_path: str | None = None, *, force: bool = False, quiet: bool = False):
    target_db = db_path or os.path.join(BASE_DIR, "securevault.db")
    if os.path.exists(target_db) and not force:
        print(f"[!] Refusing to overwrite existing database: {target_db}")
        print("    Pass --force only if you intentionally want to reset all records.")
        sys.exit(1)

    schema_path = os.path.join(BASE_DIR, "schema.sql")
    conn = sqlite3.connect(target_db)
    with open(schema_path, "r", encoding="utf-8") as f:
        conn.executescript(f.read())

    cur = conn.cursor()

    # Generate TOTP secrets for mandatory staff MFA
    admin_totp = generate_totp_secret()
    officer_totp = generate_totp_secret()

    users = [
        ("admin1", hash_password("Admin@Secure2026!"), "admin", admin_totp),
        ("officer1", hash_password("Officer@Secure2026!"), "officer", officer_totp),
        ("auditor1", hash_password("Auditor@Secure2026!"), "auditor", None),
        ("customer1", hash_password("Cust1@Secure2026!"), "customer", None),
        ("customer2", hash_password("Cust2@Secure2026!"), "customer", None),
    ]
    cur.executemany(
        "INSERT INTO users (username, password_hash, role, totp_secret) VALUES (?, ?, ?, ?)",
        users,
    )

    # Encrypt sensitive PII with AES-256-GCM bound via AAD (customer:<id>:<field>)
    customers = [
        (
            1, 4, "Ali Raza",
            encrypt_field("37405-1234567-1", aad=make_customer_aad(1, "cnic")),
            encrypt_field("85000", aad=make_customer_aad(1, "income")),
            encrypt_field("PK36SCBL0000001123456702", aad=make_customer_aad(1, "account")),
            2,
        ),
        (
            2, 5, "Sara Khan",
            encrypt_field("37405-9876543-2", aad=make_customer_aad(2, "cnic")),
            encrypt_field("120000", aad=make_customer_aad(2, "income")),
            encrypt_field("PK89HABB0000009988776655", aad=make_customer_aad(2, "account")),
            2,
        ),
    ]
    cur.executemany(
        """INSERT INTO customers
           (id, user_id, full_name, cnic_enc, income_enc, account_enc, assigned_officer_id)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        customers,
    )

    loans = [
        (1, 50000.0, "Small Shop Inventory", "PENDING", None, None, None, "", SIG_VERSION_CANONICAL, None),
        (2, 150000.0, "Solar Panel Setup", "PENDING", None, None, None, "", SIG_VERSION_CANONICAL, None),
    ]
    cur.executemany(
        """INSERT INTO loans
           (customer_id, amount, purpose, status, decided_by, decided_at, signature, decision_notes, sig_version, sig_key_id)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        loans,
    )

    now = datetime.now(timezone.utc).isoformat()
    details = "Database initialized with cryptographic controls"
    if AUDIT_KEY_ID is not None:
        genesis_hash = compute_audit_hmac(GENESIS_HASH, now, "SYSTEM", "DB_INIT", details)
        cur.execute(
            """INSERT INTO audit_log
               (timestamp, actor, action, details, prev_hash, entry_hash, hash_version, key_id)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (now, "SYSTEM", "DB_INIT", details, GENESIS_HASH, genesis_hash, AUDIT_VERSION_HMAC, AUDIT_KEY_ID),
        )
    else:
        genesis_hash = compute_audit_hash(GENESIS_HASH, now, "SYSTEM", "DB_INIT", details)
        cur.execute(
            """INSERT INTO audit_log
               (timestamp, actor, action, details, prev_hash, entry_hash, hash_version, key_id)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (now, "SYSTEM", "DB_INIT", details, GENESIS_HASH, genesis_hash, AUDIT_VERSION_LEGACY, None),
        )

    conn.commit()
    conn.close()

    if not quiet:
        print("\n[+] Database initialized with Argon2id, AES-256-GCM (AAD), Ed25519 (v2), and HMAC-SHA256 audit chain.")
        print("==================================================================")
        print(f"officer1 TOTP Key (enroll once in authenticator): {officer_totp}")
        print(f"admin1   TOTP Key (enroll once in authenticator): {admin_totp}")
        print("Store these securely — they are not displayed in the web UI.")
        print("==================================================================\n")

    return {"officer_totp": officer_totp, "admin_totp": admin_totp}


if __name__ == "__main__":
    init_database(force="--force" in sys.argv)
