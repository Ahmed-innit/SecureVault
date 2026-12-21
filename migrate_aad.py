"""
migrate_aad.py — Safely upgrade legacy AES-256-GCM customer fields to v2 AAD-bound ciphertext.

Preserves all users, TOTP secrets, loans, Ed25519 signatures, and audit_log rows.
Always creates a timestamped backup before making changes and verifies every
re-encrypted field (both valid AAD decryption and invalid AAD rejection).
"""

import os
import shutil
import sqlite3
from datetime import datetime, timezone

from crypto_utils import (
    BASE_DIR,
    DecryptionError,
    append_audit_event,
    decrypt_field,
    encrypt_field,
    is_legacy_ciphertext,
    make_customer_aad,
)

FIELDS = (("cnic_enc", "cnic"), ("income_enc", "income"), ("account_enc", "account"))


def migrate_customer_fields(db_path: str | None = None, *, backup: bool = True) -> dict:
    target = db_path or os.path.join(BASE_DIR, "securevault.db")
    if not os.path.exists(target):
        raise FileNotFoundError(f"Database not found: {target}")

    backup_path = None
    if backup:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup_path = f"{target}.{stamp}.bak"
        shutil.copy2(target, backup_path)

    conn = sqlite3.connect(target, timeout=10.0)
    conn.row_factory = sqlite3.Row
    migrated = 0
    already_v2 = 0

    try:
        rows = conn.execute("SELECT id, cnic_enc, income_enc, account_enc FROM customers ORDER BY id ASC").fetchall()
        conn.execute("BEGIN IMMEDIATE")
        for row in rows:
            cid = row["id"]
            updates = {}
            for col, field_name in FIELDS:
                raw_val = row[col]
                if not is_legacy_ciphertext(raw_val):
                    already_v2 += 1
                    continue
                aad = make_customer_aad(cid, field_name)
                plaintext = decrypt_field(raw_val)  # Legacy decode (aad=None)
                new_ct = encrypt_field(plaintext, aad=aad)
                # Verify round-trip with correct AAD
                assert decrypt_field(new_ct, aad=aad) == plaintext
                # Verify mismatch AAD fails closed
                try:
                    decrypt_field(new_ct, aad=make_customer_aad(cid + 999, field_name))
                    raise RuntimeError("AAD mismatch check unexpectedly succeeded!")
                except DecryptionError:
                    pass
                updates[col] = new_ct
                migrated += 1

            if updates:
                set_clause = ", ".join(f"{k} = ?" for k in updates)
                conn.execute(
                    f"UPDATE customers SET {set_clause} WHERE id = ?",
                    (*updates.values(), cid),
                )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    if migrated > 0:
        append_audit_event(
            target,
            "SYSTEM",
            "DB_AAD_MIGRATION",
            f"Upgraded {migrated} customer field(s) to AES-256-GCM v2 with AAD binding",
        )

    return {"migrated": migrated, "already_v2": already_v2, "backup_path": backup_path}


if __name__ == "__main__":
    result = migrate_customer_fields()
    print(f"[+] AAD migration complete: {result['migrated']} field(s) upgraded, {result['already_v2']} already v2.")
    if result["backup_path"]:
        print(f"    Backup saved at: {result['backup_path']}")
