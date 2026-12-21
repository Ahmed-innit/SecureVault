"""
benchmark_crypto.py — Real hardware performance benchmark for SecureVault primitives.

Measures actual execution time on the host machine using repeated runs with
synthetic data only. Never reads or modifies production database records or keys.
"""

import os
import platform
import statistics
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from crypto_utils import (
    compute_audit_hash,
    decrypt_field,
    encrypt_field,
    hash_password,
    make_customer_aad,
    verify_password,
)


def time_operation(fn, iterations: int, warmup: int = 1) -> dict:
    for _ in range(warmup):
        fn()
    samples_ms = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        fn()
        t1 = time.perf_counter()
        samples_ms.append((t1 - t0) * 1000.0)
    mean_ms = statistics.mean(samples_ms)
    median_ms = statistics.median(samples_ms)
    ops_per_sec = 1000.0 / mean_ms if mean_ms > 0 else float("inf")
    return {
        "iterations": iterations,
        "mean_ms": mean_ms,
        "median_ms": median_ms,
        "min_ms": min(samples_ms),
        "max_ms": max(samples_ms),
        "ops_per_sec": ops_per_sec,
    }


def run_benchmark() -> list[dict]:
    # Ephemeral synthetic keys & values (never touches real .env / PEM / DB)
    aes_key = os.urandom(32)
    aad = make_customer_aad(999, "cnic")
    sample_cnic = "37405-0000000-0"
    encrypted_sample = encrypt_field(sample_cnic, aad=aad, key=aes_key)

    pw = "SyntheticBenchmark@2026!"
    pw_hash = hash_password(pw)

    ed_priv = Ed25519PrivateKey.generate()
    ed_pub = ed_priv.public_key()
    loan_payload = b"LOAN:999|CUST:999|AMT:50000.00|STATUS:APPROVED|OFFICER:2|TIME:2026-12-19T00:00:00+00:00"
    ed_sig = ed_priv.sign(loan_payload)
    prev_hash = "0" * 64

    results = [
        ("Argon2id hash (64 MiB, t=3, p=4)", time_operation(lambda: hash_password(pw), iterations=10)),
        ("Argon2id verify", time_operation(lambda: verify_password(pw_hash, pw), iterations=10)),
        ("AES-256-GCM encrypt (with AAD)", time_operation(lambda: encrypt_field(sample_cnic, aad=aad, key=aes_key), iterations=500, warmup=10)),
        ("AES-256-GCM decrypt (with AAD)", time_operation(lambda: decrypt_field(encrypted_sample, aad=aad, key=aes_key), iterations=500, warmup=10)),
        ("Ed25519 sign (loan decision)", time_operation(lambda: ed_priv.sign(loan_payload), iterations=500, warmup=10)),
        ("Ed25519 verify (loan decision)", time_operation(lambda: ed_pub.verify(ed_sig, loan_payload), iterations=500, warmup=10)),
        ("SHA-256 audit block hash", time_operation(lambda: compute_audit_hash(prev_hash, "2026-12-19T00:00:00+00:00", "officer1", "PII_VIEWED", "field=cnic customer_id=1"), iterations=2000, warmup=20)),
    ]

    print(f"\nSecureVault Cryptographic Benchmark")
    print(f"Host: {platform.system()} {platform.release()} ({platform.machine()}) | CPU count: {os.cpu_count()} | Python: {platform.python_version()}\n")
    print("| Operation | Runs | Mean (ms) | Median (ms) | Min (ms) | Max (ms) | Approx Ops/s |")
    print("| --- | ---: | ---: | ---: | ---: | ---: | ---: |")
    summary = []
    for name, s in results:
        print(
            f"| {name} | {s['iterations']} | {s['mean_ms']:.4f} | {s['median_ms']:.4f} | "
            f"{s['min_ms']:.4f} | {s['max_ms']:.4f} | {s['ops_per_sec']:,.1f} |"
        )
        summary.append({"operation": name, **s})
    print("")
    return summary


if __name__ == "__main__":
    run_benchmark()
