"""Hybrid Ed25519 + ML-DSA-65 signatures.

A hybrid signature here is the conjunction of two signatures over the same
domain-separated message: a token is only accepted when the Ed25519 signature
AND the ML-DSA-65 signature both verify. Neither half is nested inside the
other, so a verifier that only understands one algorithm can still check its
half (the JOSE encoding in :mod:`pq_vault.tokens` exposes both key ids).

Domain separation matters: both signatures are computed over
``b"pq-vault/v1 sig" + length + message`` so that a signature made here cannot
be replayed as a signature over a bare JWT signing input in another system.
"""

from __future__ import annotations

import hmac
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

from .errors import SignatureError
from .jwk import ed25519_jwk, key_id, mldsa65_jwk

DOMAIN = b"pq-vault/v1 sig\x00"
ED25519_SIGNATURE_LEN = 64
MLDSA65_SIGNATURE_LEN = 3309
SIGNATURE_LEN = ED25519_SIGNATURE_LEN + MLDSA65_SIGNATURE_LEN


def domain_message(message: bytes) -> bytes:
    return DOMAIN + len(message).to_bytes(8, "big") + message


def _split(signature: bytes) -> tuple[bytes, bytes]:
    if len(signature) != SIGNATURE_LEN:
        raise SignatureError(
            f"hybrid signature must be {SIGNATURE_LEN} bytes, got {len(signature)}"
        )
    return signature[:ED25519_SIGNATURE_LEN], signature[ED25519_SIGNATURE_LEN:]


@dataclass(frozen=True)
class HybridVerifyKey:
    ed25519: ed25519.Ed25519PublicKey
    mldsa: mldsa.MLDSA65PublicKey

    @property
    def kid_ed25519(self) -> str:
        return key_id(self.ed25519.public_bytes_raw(), "ed25519")

    @property
    def kid_mldsa(self) -> str:
        return key_id(self.mldsa.public_bytes_raw(), "ml-dsa-65")

    def verify(self, message: bytes, signature: bytes) -> bool:
        """True only when both signatures over the domain-separated message hold."""
        try:
            ed_sig, ml_sig = _split(signature)
        except SignatureError:
            return False
        signed = domain_message(message)
        ed_ok = True
        try:
            self.ed25519.verify(ed_sig, signed)
        except InvalidSignature:
            ed_ok = False
        ml_ok = True
        try:
            self.mldsa.verify(ml_sig, signed)
        except InvalidSignature:
            ml_ok = False
        # Both halves are always evaluated, and the result is a single boolean
        # so a caller cannot accidentally trust a partially valid signature.
        return ed_ok and ml_ok

    def jwks_entries(self) -> list[dict]:
        return [
            mldsa65_jwk(self.mldsa, self.kid_mldsa),
            ed25519_jwk(self.ed25519, self.kid_ed25519),
        ]


@dataclass(frozen=True)
class HybridSigningKey:
    ed25519: ed25519.Ed25519PrivateKey
    mldsa: mldsa.MLDSA65PrivateKey

    @classmethod
    def generate(cls) -> "HybridSigningKey":
        return cls(
            ed25519=ed25519.Ed25519PrivateKey.generate(),
            mldsa=mldsa.MLDSA65PrivateKey.generate(),
        )

    def public_key(self) -> HybridVerifyKey:
        return HybridVerifyKey(
            ed25519=self.ed25519.public_key(), mldsa=self.mldsa.public_key()
        )

    @property
    def kid_ed25519(self) -> str:
        return self.public_key().kid_ed25519

    @property
    def kid_mldsa(self) -> str:
        return self.public_key().kid_mldsa

    def sign(self, message: bytes) -> bytes:
        signed = domain_message(message)
        return self.ed25519.sign(signed) + self.mldsa.sign(signed)

    def sign_mldsa_only(self, message: bytes) -> bytes:
        """A pure ML-DSA-65 signature, as registered by RFC 9964."""
        return self.mldsa.sign(domain_message(message))

    def verify(self, message: bytes, signature: bytes) -> bool:
        return self.public_key().verify(message, signature)

    def private_bytes(self) -> tuple[bytes, bytes]:
        """(Ed25519 PKCS8 PEM, ML-DSA-65 PKCS8 PEM) for storage behind a KDF."""
        return (
            self.ed25519.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
            self.mldsa.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
        )

    @classmethod
    def from_private_bytes(cls, ed_pem: bytes, ml_pem: bytes) -> "HybridSigningKey":
        ed_key = serialization.load_pem_private_key(ed_pem, password=None)
        ml_key = serialization.load_pem_private_key(ml_pem, password=None)
        if not isinstance(ed_key, ed25519.Ed25519PrivateKey):
            raise SignatureError("stored key is not an Ed25519 private key")
        if not isinstance(ml_key, mldsa.MLDSA65PrivateKey):
            raise SignatureError("stored key is not an ML-DSA-65 private key")
        return cls(ed25519=ed_key, mldsa=ml_key)


def constant_time_equal(left: bytes, right: bytes) -> bool:
    return hmac.compare_digest(left, right)
