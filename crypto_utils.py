"""
crypto_utils.py — Cryptographic primitives & key management for SecureVault.

Controls implemented:
  1. Key separation & validation: dedicated AES_MASTER_KEY, FLASK_SECRET_KEY,
     AUDIT_HMAC_KEY, and Ed25519 keypair with non-secret key IDs/fingerprints.
     Missing or malformed keys fail closed (never auto-generated on startup).
  2. Password hashing: Argon2id (64 MiB memory, 3 iterations, 4 lanes).
  3. Multi-Factor Authentication: TOTP (RFC 6238), SVG QR provisioning,
     and time-step replay check helper.
  4. Data at rest: AES-256-GCM authenticated encryption with versioned
     Additional Authenticated Data (AAD) binding ("v2:" prefix) while
     remaining backward-compatible with legacy unprefixed ciphertexts.
  5. Loan decision signatures: Ed25519 with backward-compatible v1 pipe format
     and canonical v2 deterministic JSON binding loan details + notes + key_id.
  6. Tamper-evident audit trail: versioned chain verifying legacy v1 SHA-256
     entries seamlessly into keyed v2 HMAC-SHA256 entries, blocking downgrade
     transitions and refusing to append when chain corruption is detected.
  7. Safe PII masking helpers for controlled reveal workflows.
"""

import base64
import hashlib
import hmac
import io
import json
import os
import sqlite3
import time
from datetime import datetime, timezone

import pyotp
import qrcode
import qrcode.image.svg
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CIPHERTEXT_V2_PREFIX = "v2:"
GENESIS_HASH = "0" * 64
AUDIT_VERSION_LEGACY = "v1"
AUDIT_VERSION_HMAC = "v2"
SIG_VERSION_LEGACY = "v1"
SIG_VERSION_CANONICAL = "v2"


class DecryptionError(Exception):
    """Raised when ciphertext is corrupted, tampered, or fails AAD verification."""


class AuditChainCorruptedError(Exception):
    """Raised when attempting to append to a corrupted or tampered audit chain."""


class KeyConfigurationError(RuntimeError):
    """Raised when required cryptographic keys are missing, malformed, or reused."""


def _load_env(env_path: str | None = None) -> dict[str, str]:
    """Load simple KEY=VALUE entries from .env without overriding OS env vars."""
    path = env_path or os.environ.get("SECUREVAULT_ENV_PATH") or os.path.join(BASE_DIR, ".env")
    env_vars: dict[str, str] = {}
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            for raw_line in f:
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                env_vars[k.strip()] = v.strip()
    return env_vars


_ENV = _load_env()


def get_config_value(name: str, default: str | None = None) -> str | None:
    return os.environ.get(name) or _ENV.get(name) or default


def _parse_hex_key(name: str, value: str | None, *, expected_bytes: int = 32, required: bool = True) -> bytes | None:
    if not value:
        if required:
            raise KeyConfigurationError(
                f"{name} is missing. Restore it from your offline backup or .env (never auto-generate replacements for live data)."
            )
        return None
    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise KeyConfigurationError(f"{name} is malformed (must be valid hex).") from exc
    if len(raw) != expected_bytes:
        raise KeyConfigurationError(
            f"{name} must be exactly {expected_bytes} bytes ({expected_bytes * 2} hex characters)."
        )
    return raw


def compute_key_fingerprint(key_bytes: bytes, domain: str) -> str:
    """Compute a safe, non-reversible 12-hex-char identifier for a key."""
    digest = hmac.new(key_bytes, f"securevault-key-id:{domain}".encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{domain}-{digest[:12]}"


def _load_ed25519_keys(priv_path: str, pub_path: str):
    if not os.path.exists(priv_path):
        raise KeyConfigurationError(f"Ed25519 private key missing: {priv_path}")
    if not os.path.exists(pub_path):
        raise KeyConfigurationError(f"Ed25519 public key missing: {pub_path}")
    try:
        with open(priv_path, "rb") as f:
            priv_key = serialization.load_pem_private_key(f.read(), password=None)
        with open(pub_path, "rb") as f:
            pub_key = serialization.load_pem_public_key(f.read())
        pub_der = pub_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        # Verify private key actually pairs with the configured public key
        derived_der = priv_key.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        if not hmac.compare_digest(pub_der, derived_der):
            raise KeyConfigurationError("Ed25519 private and public key files do not match!")
        key_id = f"ed25519-{hashlib.sha256(pub_der).hexdigest()[:12]}"
        return priv_key, pub_key, key_id
    except KeyConfigurationError:
        raise
    except Exception as exc:
        raise KeyConfigurationError(f"Failed to load Ed25519 keypair: {exc}") from exc


# Strict key loading (fail closed; never silently fall back or auto-generate!)
_flask_secret_raw = get_config_value("FLASK_SECRET_KEY")
if not _flask_secret_raw or len(_flask_secret_raw) < 32:
    raise KeyConfigurationError(
        "FLASK_SECRET_KEY is missing or too short. Configure .env before starting SecureVault."
    )
FLASK_SECRET: str = _flask_secret_raw

_AES_KEY: bytes = _parse_hex_key("AES_MASTER_KEY", get_config_value("AES_MASTER_KEY"), expected_bytes=32, required=True)
AES_KEY_ID: str = compute_key_fingerprint(_AES_KEY, "aes")

_AUDIT_HMAC_KEY: bytes | None = _parse_hex_key(
    "AUDIT_HMAC_KEY", get_config_value("AUDIT_HMAC_KEY"), expected_bytes=32, required=False
)
# Ensure strict cryptographic key separation across purposes
if _AUDIT_HMAC_KEY is not None:
    if hmac.compare_digest(_AUDIT_HMAC_KEY, _AES_KEY):
        raise KeyConfigurationError("AUDIT_HMAC_KEY must be distinct from AES_MASTER_KEY.")
    if _flask_secret_raw.lower() == _AUDIT_HMAC_KEY.hex().lower():
        raise KeyConfigurationError("AUDIT_HMAC_KEY must be distinct from FLASK_SECRET_KEY.")
AUDIT_KEY_ID: str | None = compute_key_fingerprint(_AUDIT_HMAC_KEY, "hmac") if _AUDIT_HMAC_KEY else None

_priv_key_path = get_config_value("ED25519_PRIVATE_KEY_PATH", os.path.join(BASE_DIR, "ed25519_private.pem"))
_pub_key_path = get_config_value("ED25519_PUBLIC_KEY_PATH", os.path.join(BASE_DIR, "ed25519_public.pem"))
_SIGNING_KEY, _VERIFY_KEY, ED25519_KEY_ID = _load_ed25519_keys(_priv_key_path, _pub_key_path)


def get_key_metadata() -> dict:
    """Return safe, non-secret status and identifiers for all cryptographic keys."""
    return {
        "aes": {"loaded": True, "key_id": AES_KEY_ID, "algorithm": "AES-256-GCM (v2 AAD)"},
        "audit_hmac": {
            "loaded": _AUDIT_HMAC_KEY is not None,
            "key_id": AUDIT_KEY_ID or "not-configured",
            "algorithm": "HMAC-SHA256 (v2)" if _AUDIT_HMAC_KEY else "Legacy SHA-256 (v1)",
        },
        "ed25519": {
            "loaded": True,
            "key_id": ED25519_KEY_ID,
            "algorithm": "Ed25519 (server-attested)",
            "trust_note": "Single server key — attests server verified officer identity, not per-officer HSM non-repudiation.",
        },
        "session": {"loaded": True, "algorithm": "ItsDangerous HMAC (Flask secret)"},
        "separated": _AUDIT_HMAC_KEY is not None,
    }


# 1. PASSWORDS: Argon2id (memory-hard: 64 MiB RAM, 3 iterations, 4 lanes)
_ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)

# Pre-computed dummy hash for constant-work verification on unknown usernames
DUMMY_PASSWORD_HASH = _ph.hash("SecureVault-Timing-Mitigation-Placeholder-Value!")


def hash_password(plain_password: str) -> str:
    return _ph.hash(plain_password)


def verify_password(stored_hash: str, plain_password: str) -> bool:
    if not stored_hash or not isinstance(plain_password, str):
        return False
    try:
        return _ph.verify(stored_hash, plain_password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def password_needs_rehash(stored_hash: str) -> bool:
    try:
        return _ph.check_needs_rehash(stored_hash)
    except Exception:
        return False


# 2. MFA: Time-Based One-Time Password (RFC 6238) + Replay Protection Helper
def generate_totp_secret() -> str:
    return pyotp.random_base32()


def verify_totp_with_step(
    secret: str | None,
    code: str | None,
    *,
    last_used_step: int | None = None,
    for_time: float | None = None,
    valid_window: int = 1,
) -> tuple[bool, int | None]:
    """Verify a 6-digit TOTP code and reject replayed codes from the same or older 30s step."""
    if not secret or not code:
        return False, None
    cleaned = code.strip().replace(" ", "")
    if len(cleaned) != 6 or not cleaned.isdigit():
        return False, None

    totp = pyotp.TOTP(secret)
    now_ts = time.time() if for_time is None else for_time
    current_step = int(now_ts // totp.interval)

    for offset in range(-valid_window, valid_window + 1):
        candidate_step = current_step + offset
        expected = totp.generate_otp(candidate_step)
        if hmac.compare_digest(expected, cleaned):
            if last_used_step is not None and candidate_step <= last_used_step:
                return False, None
            return True, candidate_step
    return False, None


def verify_totp(secret: str | None, code: str | None, *, valid_window: int = 1) -> bool:
    ok, _ = verify_totp_with_step(secret, code, valid_window=valid_window)
    return ok


def get_totp_uri(username: str, secret: str, issuer: str = "SecureVault Micro-Finance") -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=issuer)


def generate_totp_qr_svg_data_uri(username: str, secret: str) -> str:
    """Generate an inline SVG data URI QR code without requiring Pillow."""
    uri = get_totp_uri(username, secret)
    img = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage, box_size=8, border=2)
    buf = io.BytesIO()
    img.save(buf)
    b64 = base64.b64encode(buf.getvalue()).decode("ascii")
    return f"data:image/svg+xml;base64,{b64}"


# 3. CONFIDENTIALITY AT REST: AES-256-GCM Authenticated Encryption with AAD
def make_customer_aad(customer_id: int, field_name: str) -> bytes:
    """Stable Additional Authenticated Data binding ciphertext to row + column."""
    return f"securevault:customer:{int(customer_id)}:{field_name}".encode("utf-8")


def is_legacy_ciphertext(encoded_ciphertext: str) -> bool:
    return not (encoded_ciphertext or "").startswith(CIPHERTEXT_V2_PREFIX)


def encrypt_field(
    plaintext: str,
    aad: bytes | str | None = None,
    *,
    key: bytes | None = None,
    nonce: bytes | None = None,
) -> str:
    """Encrypt a sensitive field with AES-256-GCM and a fresh 96-bit random nonce."""
    aesgcm = AESGCM(key if key is not None else _AES_KEY)
    use_nonce = os.urandom(12) if nonce is None else nonce
    if len(use_nonce) != 12:
        raise ValueError("AES-GCM nonce must be exactly 12 bytes (96 bits).")
    aad_bytes = aad.encode("utf-8") if isinstance(aad, str) else aad
    ciphertext = aesgcm.encrypt(use_nonce, plaintext.encode("utf-8"), aad_bytes)
    encoded = base64.b64encode(use_nonce + ciphertext).decode("ascii")
    if aad_bytes is not None:
        return f"{CIPHERTEXT_V2_PREFIX}{encoded}"
    return encoded


def decrypt_field(
    encoded_ciphertext: str,
    aad: bytes | str | None = None,
    *,
    key: bytes | None = None,
) -> str:
    """Decrypt an AES-256-GCM protected field without exposing secrets on error."""
    if not encoded_ciphertext or not isinstance(encoded_ciphertext, str):
        raise DecryptionError("Protected field is empty or malformed.")

    is_v2 = encoded_ciphertext.startswith(CIPHERTEXT_V2_PREFIX)
    payload_b64 = encoded_ciphertext[len(CIPHERTEXT_V2_PREFIX):] if is_v2 else encoded_ciphertext
    aad_bytes = aad.encode("utf-8") if isinstance(aad, str) else aad

    if is_v2 and aad_bytes is None:
        raise DecryptionError("Missing authentication context for protected field.")

    try:
        raw = base64.b64decode(payload_b64, validate=True)
        if len(raw) < 12 + 16:  # 12-byte nonce + 16-byte GCM authentication tag
            raise DecryptionError("Protected field payload is truncated.")
        nonce, ciphertext = raw[:12], raw[12:]
        aesgcm = AESGCM(key if key is not None else _AES_KEY)
        plaintext = aesgcm.decrypt(nonce, ciphertext, aad_bytes if is_v2 else None)
        return plaintext.decode("utf-8")
    except DecryptionError:
        raise
    except (InvalidTag, ValueError, UnicodeDecodeError):
        raise DecryptionError("Protected field failed integrity verification.")


# Safe masking helpers for UI display
def mask_cnic(cnic: str) -> str:
    value = (cnic or "").strip()
    if len(value) >= 7:
        return f"{value[:5]}-*******-{value[-1]}"
    return "*****"


def mask_account(account: str) -> str:
    value = (account or "").strip()
    if len(value) >= 8:
        return f"{value[:4]}{'*' * (len(value) - 8)}{value[-4:]}"
    return "****"


def mask_income(income: str) -> str:
    value = (income or "").strip()
    if not value:
        return "PKR ****"
    return "PKR ••,•••"


# 4. INTEGRITY & SERVER-ATTESTED SIGNATURES: Ed25519 (v1 legacy + v2 canonical JSON)
def build_loan_payload(
    loan_id: int,
    customer_id: int,
    amount: float,
    status: str,
    officer_id: int,
    timestamp: str,
) -> bytes:
    """Legacy v1 pipe-delimited payload (preserved for backward compatibility)."""
    canonical = (
        f"LOAN:{loan_id}|CUST:{customer_id}|AMT:{amount:.2f}|"
        f"STATUS:{status}|OFFICER:{officer_id}|TIME:{timestamp}"
    )
    return canonical.encode("utf-8")


def build_loan_payload_v2(
    loan_id: int,
    customer_id: int,
    amount: float,
    status: str,
    officer_id: int,
    timestamp: str,
    decision_notes: str = "",
    key_id: str | None = None,
) -> bytes:
    """Deterministic canonical JSON payload for v2 Ed25519 loan signatures."""
    record = {
        "amount": f"{float(amount):.2f}",
        "customer_id": int(customer_id),
        "key_id": key_id or ED25519_KEY_ID,
        "loan_id": int(loan_id),
        "notes": (decision_notes or "").strip(),
        "officer_id": int(officer_id),
        "status": str(status),
        "timestamp": str(timestamp),
        "v": 2,
    }
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sign_decision(
    loan_id: int,
    customer_id: int,
    amount: float,
    status: str,
    officer_id: int,
    timestamp: str,
    *,
    decision_notes: str = "",
    version: str = SIG_VERSION_LEGACY,
    private_key=None,
) -> str:
    """Sign a loan decision. Defaults to v1 for backward-compatible callers; pass version='v2' for canonical JSON."""
    signer = private_key if private_key is not None else _SIGNING_KEY
    if version == SIG_VERSION_CANONICAL:
        payload = build_loan_payload_v2(
            loan_id, customer_id, amount, status, officer_id, timestamp, decision_notes=decision_notes
        )
    else:
        payload = build_loan_payload(loan_id, customer_id, amount, status, officer_id, timestamp)
    sig_bytes = signer.sign(payload)
    return base64.b64encode(sig_bytes).decode("ascii")


def sign_decision_v2(
    loan_id: int,
    customer_id: int,
    amount: float,
    status: str,
    officer_id: int,
    timestamp: str,
    decision_notes: str = "",
    *,
    private_key=None,
) -> dict:
    """Sign a loan decision using canonical v2 JSON and return signature + metadata."""
    sig_b64 = sign_decision(
        loan_id,
        customer_id,
        amount,
        status,
        officer_id,
        timestamp,
        decision_notes=decision_notes,
        version=SIG_VERSION_CANONICAL,
        private_key=private_key,
    )
    return {"signature": sig_b64, "sig_version": SIG_VERSION_CANONICAL, "sig_key_id": ED25519_KEY_ID}


def verify_decision_signature(
    loan_id: int,
    customer_id: int,
    amount: float,
    status: str,
    officer_id: int,
    timestamp: str,
    sig_b64: str | None,
    *,
    decision_notes: str = "",
    sig_version: str = SIG_VERSION_LEGACY,
    sig_key_id: str | None = None,
    public_key=None,
) -> bool:
    result = verify_decision_signature_detailed(
        loan_id,
        customer_id,
        amount,
        status,
        officer_id,
        timestamp,
        sig_b64,
        decision_notes=decision_notes,
        sig_version=sig_version,
        sig_key_id=sig_key_id,
        public_key=public_key,
    )
    return result["valid"]


def verify_decision_signature_detailed(
    loan_id: int,
    customer_id: int,
    amount: float,
    status: str,
    officer_id: int,
    timestamp: str,
    sig_b64: str | None,
    *,
    decision_notes: str = "",
    sig_version: str = SIG_VERSION_LEGACY,
    sig_key_id: str | None = None,
    public_key=None,
) -> dict:
    """Verify a v1 or v2 Ed25519 loan decision signature with explicit failure reason."""
    if not sig_b64 or officer_id is None or not timestamp:
        return {"valid": False, "version": sig_version, "key_id": sig_key_id, "reason": "Missing signature or decision metadata."}

    verifier = public_key if public_key is not None else _VERIFY_KEY
    version = sig_version or SIG_VERSION_LEGACY

    if version == SIG_VERSION_CANONICAL:
        if sig_key_id and public_key is None and sig_key_id != ED25519_KEY_ID:
            return {"valid": False, "version": version, "key_id": sig_key_id, "reason": f"Unknown signing key ID ({sig_key_id})."}
        payload = build_loan_payload_v2(
            loan_id,
            customer_id,
            amount,
            status,
            officer_id,
            timestamp,
            decision_notes=decision_notes,
            key_id=sig_key_id or ED25519_KEY_ID,
        )
    elif version == SIG_VERSION_LEGACY:
        payload = build_loan_payload(loan_id, customer_id, amount, status, officer_id, timestamp)
    else:
        return {"valid": False, "version": version, "key_id": sig_key_id, "reason": f"Unsupported signature version ({version})."}

    try:
        sig_bytes = base64.b64decode(sig_b64, validate=True)
        verifier.verify(sig_bytes, payload)
        return {"valid": True, "version": version, "key_id": sig_key_id or "legacy-ed25519", "reason": None}
    except (InvalidSignature, ValueError, TypeError):
        return {"valid": False, "version": version, "key_id": sig_key_id, "reason": "Signature mismatch (loan record may have been modified)."}


# 5. TAMPER-EVIDENT AUDIT TRAIL: Legacy v1 SHA-256 + Keyed v2 HMAC-SHA256
def compute_audit_hash(prev_hash: str, timestamp: str, actor: str, action: str, details: str) -> str:
    """Legacy v1 unkeyed SHA-256 audit link (preserved for backward compatibility)."""
    block = f"{prev_hash}|{timestamp}|{actor}|{action}|{details}".encode("utf-8")
    return hashlib.sha256(block).hexdigest()


def compute_audit_hmac(
    prev_hash: str,
    timestamp: str,
    actor: str,
    action: str,
    details: str,
    *,
    key: bytes | None = None,
    key_id: str | None = None,
) -> str:
    """Keyed v2 HMAC-SHA256 audit link authenticating entry contents + prev_hash + version + key_id."""
    hmac_key = key if key is not None else _AUDIT_HMAC_KEY
    if hmac_key is None:
        raise KeyConfigurationError("AUDIT_HMAC_KEY is required for v2 HMAC-SHA256 audit entries.")
    kid = key_id or (compute_key_fingerprint(hmac_key, "hmac") if key is not None else AUDIT_KEY_ID)
    block = f"v2|{kid}|{prev_hash}|{timestamp}|{actor}|{action}|{details}".encode("utf-8")
    return hmac.new(hmac_key, block, hashlib.sha256).hexdigest()


def _row_value(row, key: str, default=None):
    if isinstance(row, dict):
        return row.get(key, default)
    try:
        return row[key]
    except (IndexError, KeyError):
        return default


def _table_columns(conn: sqlite3.Connection, table_name: str) -> set[str]:
    return {r[1] for r in conn.execute(f"PRAGMA table_info({table_name})").fetchall()}


def verify_audit_chain(
    rows,
    *,
    hmac_key: bytes | None = None,
    expected_key_id: str | None = None,
) -> dict:
    """Verify full chronological integrity across legacy v1 SHA-256 and v2 HMAC-SHA256 rows.

    Enforces:
      - Genesis block prev_hash == 64 zeros
      - Exact sequential prev_hash linkage (catches delete, insert, reorder)
      - Entry digest check (v1 SHA-256 or v2 keyed HMAC-SHA256)
      - No downgrade transition (v1 entry may NEVER appear after a v2 entry)
    """
    if not rows:
        return {
            "valid": False,
            "count": 0,
            "v1_count": 0,
            "v2_count": 0,
            "broken_id": None,
            "transition_id": None,
            "reason": "Audit log is empty (genesis block missing).",
        }

    active_key = hmac_key if hmac_key is not None else _AUDIT_HMAC_KEY
    active_kid = expected_key_id or (compute_key_fingerprint(active_key, "hmac") if hmac_key is not None else AUDIT_KEY_ID)

    expected_prev = GENESIS_HASH
    seen_v2 = False
    transition_id = None
    v1_count = 0
    v2_count = 0

    for row in rows:
        row_id = _row_value(row, "id")
        prev_hash = _row_value(row, "prev_hash", "")
        entry_hash = _row_value(row, "entry_hash", "")
        timestamp = _row_value(row, "timestamp", "")
        actor = _row_value(row, "actor", "")
        action = _row_value(row, "action", "")
        details = _row_value(row, "details", "")
        version = _row_value(row, "hash_version") or AUDIT_VERSION_LEGACY
        row_kid = _row_value(row, "key_id")

        if not hmac.compare_digest(prev_hash, expected_prev):
            return {
                "valid": False,
                "count": len(rows),
                "v1_count": v1_count,
                "v2_count": v2_count,
                "broken_id": row_id,
                "transition_id": transition_id,
                "reason": "Previous-hash link mismatch (possible deletion, insertion, or reordering).",
            }

        if version == AUDIT_VERSION_LEGACY:
            if seen_v2:
                return {
                    "valid": False,
                    "count": len(rows),
                    "v1_count": v1_count,
                    "v2_count": v2_count,
                    "broken_id": row_id,
                    "transition_id": transition_id,
                    "reason": "Version downgrade detected (legacy v1 entry appeared after HMAC v2 entry).",
                }
            recomputed = compute_audit_hash(prev_hash, timestamp, actor, action, details)
            v1_count += 1
        elif version == AUDIT_VERSION_HMAC:
            if not seen_v2:
                seen_v2 = True
                transition_id = row_id
            if active_key is None:
                return {
                    "valid": False,
                    "count": len(rows),
                    "v1_count": v1_count,
                    "v2_count": v2_count,
                    "broken_id": row_id,
                    "transition_id": transition_id,
                    "reason": "AUDIT_HMAC_KEY is not configured; cannot verify v2 HMAC-SHA256 entries.",
                }
            if row_kid and active_kid and row_kid != active_kid:
                return {
                    "valid": False,
                    "count": len(rows),
                    "v1_count": v1_count,
                    "v2_count": v2_count,
                    "broken_id": row_id,
                    "transition_id": transition_id,
                    "reason": f"HMAC key ID mismatch (entry={row_kid}, active={active_kid}).",
                }
            recomputed = compute_audit_hmac(
                prev_hash, timestamp, actor, action, details, key=active_key, key_id=row_kid or active_kid
            )
            v2_count += 1
        else:
            return {
                "valid": False,
                "count": len(rows),
                "v1_count": v1_count,
                "v2_count": v2_count,
                "broken_id": row_id,
                "transition_id": transition_id,
                "reason": f"Unknown audit hash_version '{version}'.",
            }

        if not hmac.compare_digest(entry_hash, recomputed):
            return {
                "valid": False,
                "count": len(rows),
                "v1_count": v1_count,
                "v2_count": v2_count,
                "broken_id": row_id,
                "transition_id": transition_id,
                "reason": "Entry authentication failed (record content was modified or wrong HMAC key).",
            }

        expected_prev = entry_hash

    return {
        "valid": True,
        "count": len(rows),
        "v1_count": v1_count,
        "v2_count": v2_count,
        "broken_id": None,
        "transition_id": transition_id,
        "reason": None,
    }


def append_audit_event(
    db_path: str,
    actor: str,
    action: str,
    details: str,
    *,
    hmac_key: bytes | None = None,
    allow_genesis: bool = False,
) -> dict:
    """Append an entry atomically after verifying the existing audit chain is intact.

    Refuses to append to a corrupted audit chain (raises AuditChainCorruptedError).
    Uses keyed v2 HMAC-SHA256 whenever `hash_version` column & AUDIT_HMAC_KEY are available.
    """
    conn = sqlite3.connect(db_path, timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("BEGIN IMMEDIATE")
        cols = _table_columns(conn, "audit_log")
        existing_rows = conn.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()

        active_key = hmac_key if hmac_key is not None else _AUDIT_HMAC_KEY
        active_kid = compute_key_fingerprint(active_key, "hmac") if active_key is not None else None

        if existing_rows:
            check = verify_audit_chain(existing_rows, hmac_key=active_key, expected_key_id=active_kid)
            if not check["valid"]:
                conn.rollback()
                raise AuditChainCorruptedError(
                    f"Refused to append to corrupted audit chain (broken_id={check['broken_id']}): {check['reason']}"
                )
            prev_hash = existing_rows[-1]["entry_hash"]
        elif allow_genesis:
            prev_hash = GENESIS_HASH
        else:
            prev_hash = GENESIS_HASH

        now = datetime.now(timezone.utc).isoformat()
        use_v2 = ("hash_version" in cols and "key_id" in cols and active_key is not None)

        if use_v2:
            entry_hash = compute_audit_hmac(prev_hash, now, actor, action, details, key=active_key, key_id=active_kid)
            cur = conn.execute(
                """INSERT INTO audit_log
                   (timestamp, actor, action, details, prev_hash, entry_hash, hash_version, key_id)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (now, actor, action, details, prev_hash, entry_hash, AUDIT_VERSION_HMAC, active_kid),
            )
            version_used = AUDIT_VERSION_HMAC
            kid_used = active_kid
        else:
            entry_hash = compute_audit_hash(prev_hash, now, actor, action, details)
            cur = conn.execute(
                """INSERT INTO audit_log (timestamp, actor, action, details, prev_hash, entry_hash)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (now, actor, action, details, prev_hash, entry_hash),
            )
            version_used = AUDIT_VERSION_LEGACY
            kid_used = None

        conn.commit()
        return {
            "id": cur.lastrowid,
            "timestamp": now,
            "actor": actor,
            "action": action,
            "details": details,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
            "hash_version": version_used,
            "key_id": kid_used,
        }
    except AuditChainCorruptedError:
        raise
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def get_tls_cert_status(cert_path: str | None = None) -> dict:
    """Inspect local TLS certificate validity without exposing any private key material."""
    path = cert_path or os.path.join(BASE_DIR, "cert.pem")
    if not os.path.exists(path):
        return {"present": False, "valid": False, "not_after": None, "days_remaining": 0, "subject": "Missing"}
    try:
        with open(path, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read())
        now = datetime.now(timezone.utc)
        not_after = cert.not_valid_after_utc
        not_before = cert.not_valid_before_utc
        days_remaining = (not_after - now).days
        return {
            "present": True,
            "valid": not_before <= now <= not_after,
            "not_after": not_after.strftime("%Y-%m-%d"),
            "days_remaining": days_remaining,
            "subject": cert.subject.rfc4514_string(),
        }
    except Exception:
        return {"present": True, "valid": False, "not_after": None, "days_remaining": 0, "subject": "Unreadable"}


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
