"""Measure the primitives this service uses, on whatever machine runs it.

Run with:  python bench/bench.py
Numbers are operations per second over a fixed number of iterations, single
threaded. The point is not to win a benchmark: it is to know the cost of the
hybrid choices, in particular the ML-DSA signature that makes a token ~4.5 KB.
"""

from __future__ import annotations

import os
import platform
import statistics
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa, mlkem  # noqa: E402

from pq_vault.hybrid_kem import (  # noqa: E402
    HybridPrivateKey,
    decapsulate,
    encapsulate,
    open_sealed,
    seal,
)
from pq_vault.hybrid_sig import HybridSigningKey, domain_message  # noqa: E402
from pq_vault.tokens import TokenService  # noqa: E402
from pq_vault.vault import Vault  # noqa: E402

MESSAGE = b"pq-vault benchmark payload, 32 B"


def rate(func, iterations: int) -> tuple[float, float]:
    """Return (operations per second, mean milliseconds)."""
    start = time.perf_counter()
    for _ in range(iterations):
        func()
    elapsed = time.perf_counter() - start
    return iterations / elapsed, (elapsed / iterations) * 1000


def bench_symmetric(rows: list[tuple[str, int, float, float]]) -> None:
    ed = ed25519.Ed25519PrivateKey.generate()
    ed_pub = ed.public_key()
    ed_sig = ed.sign(MESSAGE)

    ml = mldsa.MLDSA65PrivateKey.generate()
    ml_pub = ml.public_key()
    ml_sig = ml.sign(MESSAGE)

    hybrid = HybridSigningKey.generate()
    hybrid_sig = hybrid.sign(MESSAGE)
    hybrid_pub = hybrid.public_key()

    kem = mlkem.MLKEM768PrivateKey.generate()
    kem_pub = kem.public_key()
    ss, ct = kem_pub.encapsulate()

    hkem = HybridPrivateKey.generate()
    h_ct, _ = encapsulate(hkem.public_key())
    sealed = seal(hkem.public_key(), MESSAGE)

    rows.append(("Ed25519 sign", 5000, *rate(lambda: ed.sign(MESSAGE), 5000)))
    rows.append(("Ed25519 verify", 5000, *rate(lambda: ed_pub.verify(ed_sig, MESSAGE), 5000)))
    rows.append(("ML-DSA-65 sign", 500, *rate(lambda: ml.sign(MESSAGE), 500)))
    rows.append(("ML-DSA-65 verify", 500, *rate(lambda: ml_pub.verify(ml_sig, MESSAGE), 500)))
    rows.append(("Hybrid sign (Ed + ML-DSA)", 500, *rate(lambda: hybrid.sign(MESSAGE), 500)))
    rows.append(
        (
            "Hybrid verify (both halves)",
            500,
            *rate(lambda: hybrid_pub.verify(MESSAGE, hybrid_sig), 500),
        )
    )
    rows.append(("ML-KEM-768 encapsulate", 2000, *rate(kem_pub.encapsulate, 2000)))
    rows.append(("ML-KEM-768 decapsulate", 2000, *rate(lambda: kem.decapsulate(ct), 2000)))
    rows.append(("Hybrid encapsulate", 1000, *rate(lambda: encapsulate(hkem.public_key()), 1000)))
    rows.append(("Hybrid decapsulate", 1000, *rate(lambda: decapsulate(hkem, h_ct), 1000)))
    rows.append(("Hybrid seal (KEM + AES-GCM)", 1000, *rate(lambda: seal(hkem.public_key(), MESSAGE), 1000)))
    rows.append(("Hybrid open", 1000, *rate(lambda: open_sealed(hkem, sealed), 1000)))


def bench_service(rows: list[tuple[str, int, float, float]]) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        vault = Vault.create(os.path.join(tmp, "bench.db"), "bench-password")
        service = TokenService(vault)
        token = service.issue("bench", ["secrets:read"], ttl=600)
        rows.append(("Token issue (hybrid JWT)", 300, *rate(lambda: service.issue("bench", ["secrets:read"]), 300)))
        rows.append(("Token verify (hybrid JWT)", 300, *rate(lambda: service.verify(token), 300)))
        rows.append(("Vault put", 2000, *rate(lambda: vault.put("bench/key", b"value"), 2000)))
        rows.append(("Vault get", 2000, *rate(lambda: vault.get("bench/key"), 2000)))
        vault.close()


def main() -> int:
    rows: list[tuple[str, int, float, float]] = []
    bench_symmetric(rows)
    bench_service(rows)

    print(f"python  {platform.python_version()} on {platform.platform()}")
    print(f"machine {platform.processor() or 'unknown'} ({os.cpu_count()} cpus)")
    print()
    print(f"{'operation':34s} {'iterations':>10s} {'ops/sec':>12s} {'ms/op':>8s}")
    print("-" * 68)
    for name, iterations, ops, ms in rows:
        print(f"{name:34s} {iterations:10d} {ops:12,.0f} {ms:8.3f}")
    print()
    print(f"median ms/op: {statistics.median(row[3] for row in rows):.3f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
