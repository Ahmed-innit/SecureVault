"""
migrate_security_v2.py — Non-destructive upgrade to v2 HMAC-SHA256 audit & canonical loan signing.

Safety guarantees:
  1. Never modifies AES_MASTER_KEY, FLASK_SECRET_KEY, Ed25519 keys, or TLS certs.
  2. Appends a dedicated AUDIT_HMAC_KEY to .env ONLY if absent.
  3. Creates a verified timestamped backup of the SQLite database BEFORE any DDL change.
  4. Verifies existing audit_log integrity and refuses to migrate if corrupted.
  5. Adds only additive columns (never deletes, rewrites, or re-hashes historical rows).
  6. Records the first keyed v2 HMAC-SHA256 entry marking the v1 -> v2 transition.
"""

import os
import shutil
import sqlite3
from datetime import datetime, timezone

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def ensure_audit_hmac_key_in_env(env_path: str | None = None) -> tuple[bytes, bool]:
    """Append a fresh dedicated AUDIT_HMAC_KEY to .env if absent; never overwrite existing keys."""
    target = env_path or os.path.join(BASE_DIR, ".env")
    if not os.path.exists(target):
        raise FileNotFoundError(f"Environment file not found: {target}")

    existing = {}
    with open(target, "r", encoding="utf-8") as f:
        raw_content = f.read()
    for line in raw_content.splitlines():
        s = line.strip()
        if s and not s.startswith("#") and "=" in s:
            k, v = s.split("=", 1)
            existing[k.strip()] = v.strip()

    if existing.get("AUDIT_HMAC_KEY"):
        return bytes.fromhex(existing["AUDIT_HMAC_KEY"]), False

    new_key = os.urandom(32)
    # Enforce key separation even during migration
    if existing.get("AES_MASTER_KEY") and new_key.hex() == existing["AES_MASTER_KEY"].lower():
        new_key = os.urandom(32)

    sep = "" if (not raw_content or raw_content.endswith("\n")) else "\n"
    with open(target, "a", encoding="utf-8") as f:
        f.write(f"{sep}AUDIT_HMAC_KEY={new_key.hex()}\n")
    return new_key, True


def _cols(conn: sqlite3.Connection, table: str) -> set[str]:
    return {r[1] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}


def migrate_database_v2(
    db_path: str | None = None,
    *,
    hmac_key: bytes | None = None,
    backup: bool = True,
    record_transition: bool = True,
) -> dict:
    """Safely add v2 audit HMAC, canonical signing, and TOTP replay-protection columns."""
    from crypto_utils import (
        AUDIT_VERSION_LEGACY,
        SIG_VERSION_LEGACY,
        append_audit_event,
        compute_key_fingerprint,
        verify_audit_chain,
        verify_decision_signature_detailed,
    )

    target = db_path or os.path.join(BASE_DIR, "securevault.db")
    if not os.path.exists(target):
        raise FileNotFoundError(f"Database not found: {target}")

    key_added = False
    if hmac_key is None:
        env_key = os.environ.get("AUDIT_HMAC_KEY")
        if env_key:
            hmac_key = bytes.fromhex(env_key)
        else:
            hmac_key, key_added = ensure_audit_hmac_key_in_env()

    hmac_kid = compute_key_fingerprint(hmac_key, "hmac")

    # 1. Verify existing database integrity BEFORE touching schema or creating edits
    conn_ro = sqlite3.connect(f"file:{target}?mode=ro", uri=True)
    conn_ro.row_factory = sqlite3.Row
    pre_logs = conn_ro.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()
    pre_loans = conn_ro.execute("SELECT * FROM loans ORDER BY id ASC").fetchall()
    conn_ro.close()

    pre_check = verify_audit_chain(pre_logs, hmac_key=hmac_key, expected_key_id=hmac_kid)
    if pre_logs and not pre_check["valid"]:
        raise RuntimeError(
            f"Migration aborted: existing audit chain is corrupted at ID #{pre_check['broken_id']}: {pre_check['reason']}"
        )

    # Verify existing signed loan records stay valid before migration
    for loan in pre_loans:
        if loan["status"] != "PENDING" and loan["signature"]:
            lv = verify_decision_signature_detailed(
                loan["id"], loan["customer_id"], loan["amount"], loan["status"],
                loan["decided_by"], loan["decided_at"], loan["signature"],
                sig_version=SIG_VERSION_LEGACY,
            )
            if not lv["valid"]:
                raise RuntimeError(f"Migration aborted: existing Loan #{loan['id']} signature is invalid.")

    # 2. Create verified timestamped backup
    backup_path = None
    if backup:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup_path = f"{target}.pre_v2_{stamp}.bak"
        shutil.copy2(target, backup_path)
        if os.path.getsize(backup_path) != os.path.getsize(target):
            raise RuntimeError("Backup verification failed: file size mismatch.")

    # 3. Apply strictly additive schema changes inside a transaction
    added_columns: list[str] = []
    conn = sqlite3.connect(target, timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("BEGIN IMMEDIATE")

        user_cols = _cols(conn, "users")
        if "last_totp_step" not in user_cols:
            conn.execute("ALTER TABLE users ADD COLUMN last_totp_step INTEGER")
            added_columns.append("users.last_totp_step")

        loan_cols = _cols(conn, "loans")
        if "decision_notes" not in loan_cols:
            conn.execute("ALTER TABLE loans ADD COLUMN decision_notes TEXT DEFAULT ''")
            added_columns.append("loans.decision_notes")
        if "sig_version" not in loan_cols:
            conn.execute(f"ALTER TABLE loans ADD COLUMN sig_version TEXT DEFAULT '{SIG_VERSION_LEGACY}'")
            added_columns.append("loans.sig_version")
        if "sig_key_id" not in loan_cols:
            conn.execute("ALTER TABLE loans ADD COLUMN sig_key_id TEXT")
            added_columns.append("loans.sig_key_id")

        audit_cols = _cols(conn, "audit_log")
        if "hash_version" not in audit_cols:
            conn.execute(f"ALTER TABLE audit_log ADD COLUMN hash_version TEXT NOT NULL DEFAULT '{AUDIT_VERSION_LEGACY}'")
            added_columns.append("audit_log.hash_version")
        if "key_id" not in audit_cols:
            conn.execute("ALTER TABLE audit_log ADD COLUMN key_id TEXT")
            added_columns.append("audit_log.key_id")

        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    # 4. Append first v2 HMAC-SHA256 entry marking the transition cleanly
    transition_entry = None
    if record_transition and pre_check["v2_count"] == 0:
        transition_entry = append_audit_event(
            target,
            "SYSTEM",
            "AUDIT_HMAC_ENABLED",
            f"Upgraded audit integrity to keyed v2 HMAC-SHA256 (key_id={hmac_kid}); {len(pre_logs)} legacy v1 SHA-256 entries preserved intact",
            hmac_key=hmac_key,
        )

    # 5. Post-migration verification
    conn_verify = sqlite3.connect(f"file:{target}?mode=ro", uri=True)
    conn_verify.row_factory = sqlite3.Row
    post_logs = conn_verify.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()
    conn_verify.close()
    post_check = verify_audit_chain(post_logs, hmac_key=hmac_key, expected_key_id=hmac_kid)
    if not post_check["valid"]:
        raise RuntimeError(f"Post-migration verification failed: {post_check['reason']}")

    return {
        "key_added": key_added,
        "hmac_key_id": hmac_kid,
        "backup_path": backup_path,
        "added_columns": added_columns,
        "transition_entry_id": transition_entry["id"] if transition_entry else None,
        "post_check": post_check,
    }


if __name__ == "__main__":
    # Ensure .env has AUDIT_HMAC_KEY BEFORE crypto_utils imports on first run
    key_bytes, added = ensure_audit_hmac_key_in_env()
    if added:
        print("[+] Appended fresh dedicated AUDIT_HMAC_KEY to .env (existing keys untouched).")
    res = migrate_database_v2(hmac_key=key_bytes, backup=True, record_transition=True)
    print(f"[+] Migration complete! Added columns: {res['added_columns'] or 'none (already migrated)'}")
    print(f"    Backup: {res['backup_path']}")
    print(f"    Audit chain verified: {res['post_check']}")
