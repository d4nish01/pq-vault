"""Key derivation helpers: HKDF-SHA256 and Argon2id."""

from __future__ import annotations

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# Argon2id parameters. 64 MiB / 3 passes / 4 lanes is the second recommended
# option in RFC 9106 section 4 and costs roughly 50 ms on a laptop core.
ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST = 65536  # KiB == 64 MiB
ARGON2_PARALLELISM = 4
ARGON2_SALT_LEN = 16
KEY_LEN = 32


def hkdf_sha256(ikm: bytes, *, salt: bytes, info: bytes, length: int = KEY_LEN) -> bytes:
    """HKDF-SHA256 (RFC 5869) with an explicit salt and context string."""
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def argon2id(
    password: bytes,
    salt: bytes,
    *,
    time_cost: int = ARGON2_TIME_COST,
    memory_cost: int = ARGON2_MEMORY_COST,
    parallelism: int = ARGON2_PARALLELISM,
    length: int = KEY_LEN,
) -> bytes:
    """Argon2id (RFC 9106) over a password and salt, returning raw key bytes."""
    if len(salt) < 8:
        raise ValueError("salt must be at least 8 bytes")
    return hash_secret_raw(
        secret=password,
        salt=salt,
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
        hash_len=length,
        type=Type.ID,
    )
