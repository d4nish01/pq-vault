"""JWK encoding for the keys this service publishes.

Ed25519 keys use the OKP type from RFC 8037. ML-DSA keys use the AKP type from
RFC 9964 section 3: `kty` is "AKP", `alg` is the ML-DSA parameter set name, and
`pub` holds the base64url-encoded raw public key.
"""

from __future__ import annotations

import base64
import hashlib
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def key_id(public_key_bytes: bytes, label: str) -> str:
    """A short, content-addressed key id (first 128 bits of SHA-256)."""
    digest = hashlib.sha256(label.encode("ascii") + b"\x00" + public_key_bytes).digest()
    return b64u_encode(digest[:16])


def ed25519_jwk(public_key: ed25519.Ed25519PublicKey, kid: str) -> dict[str, Any]:
    return {
        "kty": "OKP",
        "crv": "Ed25519",
        "alg": "EdDSA",
        "use": "sig",
        "kid": kid,
        "x": b64u_encode(public_key.public_bytes_raw()),
    }


def mldsa65_jwk(public_key: mldsa.MLDSA65PublicKey, kid: str) -> dict[str, Any]:
    return {
        "kty": "AKP",
        "alg": "ML-DSA-65",
        "use": "sig",
        "kid": kid,
        "pub": b64u_encode(public_key.public_bytes_raw()),
    }
