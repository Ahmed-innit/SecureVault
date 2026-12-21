"""
generate_keys.py — Generate separated cryptographic keys for SecureVault.

Safety guard: Refuses to overwrite existing `.env` or Ed25519 PEM files unless
explicitly passed `--force`, preventing accidental loss of access to encrypted
customer records or historical signatures.
"""

import os
import sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def setup_keys(*, force: bool = False):
    env_path = os.path.join(BASE_DIR, ".env")
    priv_path = os.path.join(BASE_DIR, "ed25519_private.pem")
    pub_path = os.path.join(BASE_DIR, "ed25519_public.pem")

    existing = [p for p in (env_path, priv_path, pub_path) if os.path.exists(p)]
    if existing and not force:
        print("[!] Refusing to overwrite existing key files:")
        for p in existing:
            print(f"    - {p}")
        print("    Back up existing keys offline before running with --force.")
        print("    To add only a missing AUDIT_HMAC_KEY without rotating existing keys, run migrate_security_v2.py.")
        sys.exit(1)

    # Generate 3 strictly separated 256-bit (32-byte) symmetric/secret keys
    aes_key_hex = os.urandom(32).hex()
    flask_secret_hex = os.urandom(32).hex()
    audit_hmac_hex = os.urandom(32).hex()

    with open(env_path, "w", encoding="utf-8") as f:
        f.write(f"AES_MASTER_KEY={aes_key_hex}\n")
        f.write(f"FLASK_SECRET_KEY={flask_secret_hex}\n")
        f.write(f"AUDIT_HMAC_KEY={audit_hmac_hex}\n")

    # Generate Ed25519 asymmetric keypair for server-attested loan decision signatures
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    with open(priv_path, "wb") as f:
        f.write(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

    with open(pub_path, "wb") as f:
        f.write(
            public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )

    print("[+] Generated separated keys (.env: AES-256, Flask secret, Audit HMAC-SHA256) and Ed25519 keypair.")
    print("    Run harden_key_permissions.ps1 -Apply to restrict local NTFS permissions.")


if __name__ == "__main__":
    setup_keys(force="--force" in sys.argv)
