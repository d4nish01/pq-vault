"""Hybrid X25519 + ML-KEM-768 key encapsulation.

Why hybrid: ML-KEM-768 is believed to resist quantum attack but is young, and
X25519 is battle-tested but broken by a quantum adversary. Combining them means
an attacker has to break both.

How the two shared secrets are combined
---------------------------------------
This is a CK-style combiner (the construction specified in StarHunters,
ePrint 2026/427, and used by the TLS 1.3 X25519MLKEM768 group in RFC 10024):

    ss = HKDF-SHA256(ikm = ss_x25519 || ss_mlkem,
                     salt = SHA256(transcript),
                     info = "pq-vault/v1 hybrid-kem shared-secret" || caller context)

The transcript covers the protocol label, both public keys, both ciphertexts
and the caller's context string, so a ciphertext cannot be replayed into a
different session, a different key, or a different purpose. Concatenating or
XORing the two secrets without a transcript is exactly the class of mistake
catalogued in "Combining Securely Is Hard" (ePrint 2026/3182), together with
forgetting to fail closed when one half fails. Both halves are required here:
any failure raises KemError instead of returning a partially derived key.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .errors import KemError, SealError
from .kdf import hkdf_sha256

PROTOCOL = b"pq-vault/v1 hybrid-kem X25519+ML-KEM-768"
_KDF_INFO = b"pq-vault/v1 hybrid-kem shared-secret"

X25519_PUBLIC_LEN = 32
MLKEM768_PUBLIC_LEN = 1184
X25519_CIPHERTEXT_LEN = 32
MLKEM768_CIPHERTEXT_LEN = 1088
CIPHERTEXT_LEN = X25519_CIPHERTEXT_LEN + MLKEM768_CIPHERTEXT_LEN
SHARED_SECRET_LEN = 32
PUBLIC_KEY_LEN = X25519_PUBLIC_LEN + MLKEM768_PUBLIC_LEN

_PUBLIC_KEY_VERSION = b"\x01"
_SEAL_VERSION = b"\x01"
_NONCE_LEN = 12
_TAG_LEN = 16


def _transcript(*parts: bytes) -> bytes:
    """Length-prefixed hash over every value that binds a ciphertext to a key."""
    digest = hashlib.sha256()
    for part in (PROTOCOL, *parts):
        digest.update(len(part).to_bytes(4, "big"))
        digest.update(part)
    return digest.digest()


@dataclass(frozen=True)
class HybridPublicKey:
    """An X25519 public key next to an ML-KEM-768 public key."""

    x25519: bytes
    mlkem: bytes

    def __post_init__(self) -> None:
        if len(self.x25519) != X25519_PUBLIC_LEN:
            raise KemError(f"X25519 public key must be {X25519_PUBLIC_LEN} bytes")
        if len(self.mlkem) != MLKEM768_PUBLIC_LEN:
            raise KemError(f"ML-KEM-768 public key must be {MLKEM768_PUBLIC_LEN} bytes")

    def encode(self) -> bytes:
        return _PUBLIC_KEY_VERSION + self.x25519 + self.mlkem

    @classmethod
    def decode(cls, raw: bytes) -> "HybridPublicKey":
        if len(raw) != 1 + PUBLIC_KEY_LEN or raw[:1] != _PUBLIC_KEY_VERSION:
            raise KemError("malformed hybrid public key")
        body = raw[1:]
        return cls(x25519=body[:X25519_PUBLIC_LEN], mlkem=body[X25519_PUBLIC_LEN:])

    def _x25519_object(self) -> x25519.X25519PublicKey:
        return x25519.X25519PublicKey.from_public_bytes(self.x25519)

    def _mlkem_object(self) -> mlkem.MLKEM768PublicKey:
        return mlkem.MLKEM768PublicKey.from_public_bytes(self.mlkem)


@dataclass(frozen=True)
class HybridPrivateKey:
    """The private half of a hybrid KEM key pair."""

    x25519: x25519.X25519PrivateKey
    mlkem: mlkem.MLKEM768PrivateKey

    @classmethod
    def generate(cls) -> "HybridPrivateKey":
        return cls(
            x25519=x25519.X25519PrivateKey.generate(),
            mlkem=mlkem.MLKEM768PrivateKey.generate(),
        )

    def public_key(self) -> HybridPublicKey:
        return HybridPublicKey(
            x25519=self.x25519.public_key().public_bytes_raw(),
            mlkem=self.mlkem.public_key().public_bytes_raw(),
        )

    def encode(self) -> bytes:
        """PKCS8 PEM for both halves, length-prefixed, for storage behind a KDF."""
        x_pem = self.x25519.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        ml_pem = self.mlkem.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        return (
            len(x_pem).to_bytes(4, "big")
            + x_pem
            + len(ml_pem).to_bytes(4, "big")
            + ml_pem
        )

    @classmethod
    def decode(cls, raw: bytes) -> "HybridPrivateKey":
        try:
            x_len = int.from_bytes(raw[:4], "big")
            x_pem = raw[4 : 4 + x_len]
            ml_len = int.from_bytes(raw[4 + x_len : 8 + x_len], "big")
            ml_pem = raw[8 + x_len : 8 + x_len + ml_len]
            x_key = serialization.load_pem_private_key(x_pem, password=None)
            ml_key = serialization.load_pem_private_key(ml_pem, password=None)
        except (ValueError, IndexError) as exc:
            raise KemError("malformed hybrid private key") from exc
        if not isinstance(x_key, x25519.X25519PrivateKey) or not isinstance(
            ml_key, mlkem.MLKEM768PrivateKey
        ):
            raise KemError("malformed hybrid private key")
        return cls(x25519=x_key, mlkem=ml_key)


def _combine(
    ss_x25519: bytes, ss_mlkem: bytes, transcript: bytes, context: bytes
) -> bytes:
    if len(ss_x25519) != SHARED_SECRET_LEN or len(ss_mlkem) != SHARED_SECRET_LEN:
        raise KemError("unexpected shared secret length")
    return hkdf_sha256(
        ss_x25519 + ss_mlkem,
        salt=transcript,
        info=_KDF_INFO + b"|" + context,
        length=SHARED_SECRET_LEN,
    )


def encapsulate(
    public_key: HybridPublicKey, context: bytes = b""
) -> tuple[bytes, bytes]:
    """Encapsulate to a hybrid public key. Returns (ciphertext, shared secret)."""
    if not isinstance(context, bytes):
        raise TypeError("context must be bytes")
    ephemeral = x25519.X25519PrivateKey.generate()
    try:
        ss_x25519 = ephemeral.exchange(public_key._x25519_object())
    except ValueError as exc:
        raise KemError("X25519 key agreement failed (low-order public key)") from exc

    ss_mlkem, ct_mlkem = public_key._mlkem_object().encapsulate()
    ct_x25519 = ephemeral.public_key().public_bytes_raw()
    ciphertext = ct_x25519 + ct_mlkem
    transcript = _transcript(public_key.encode(), ciphertext, context)
    return ciphertext, _combine(ss_x25519, ss_mlkem, transcript, context)


def decapsulate(
    private_key: HybridPrivateKey, ciphertext: bytes, context: bytes = b""
) -> bytes:
    """Recover the shared secret. Raises KemError if either half fails."""
    if len(ciphertext) != CIPHERTEXT_LEN:
        raise KemError(
            f"hybrid ciphertext must be {CIPHERTEXT_LEN} bytes, got {len(ciphertext)}"
        )
    ct_x25519 = ciphertext[:X25519_CIPHERTEXT_LEN]
    ct_mlkem = ciphertext[X25519_CIPHERTEXT_LEN:]
    try:
        ss_x25519 = private_key.x25519.exchange(
            x25519.X25519PublicKey.from_public_bytes(ct_x25519)
        )
    except ValueError as exc:
        raise KemError("X25519 decapsulation failed") from exc
    try:
        ss_mlkem = private_key.mlkem.decapsulate(ct_mlkem)
    except ValueError as exc:
        raise KemError("ML-KEM decapsulation failed") from exc

    transcript = _transcript(private_key.public_key().encode(), ciphertext, context)
    return _combine(ss_x25519, ss_mlkem, transcript, context)


def seal(public_key: HybridPublicKey, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Seal a message to a hybrid public key (encrypt-then-MAC via AES-256-GCM)."""
    ciphertext, shared_secret = encapsulate(public_key, context=aad)
    nonce = os.urandom(_NONCE_LEN)
    body = AESGCM(shared_secret).encrypt(nonce, plaintext, aad)
    return _SEAL_VERSION + ciphertext + nonce + body


def open_sealed(
    private_key: HybridPrivateKey, blob: bytes, aad: bytes = b""
) -> bytes:
    """Open a blob produced by :func:`seal`."""
    header_len = 1 + CIPHERTEXT_LEN + _NONCE_LEN + _TAG_LEN
    if len(blob) < header_len or blob[:1] != _SEAL_VERSION:
        raise SealError("malformed sealed blob")
    body = blob[1:]
    ciphertext = body[:CIPHERTEXT_LEN]
    nonce = body[CIPHERTEXT_LEN : CIPHERTEXT_LEN + _NONCE_LEN]
    encrypted = body[CIPHERTEXT_LEN + _NONCE_LEN :]
    shared_secret = decapsulate(private_key, ciphertext, context=aad)
    try:
        return AESGCM(shared_secret).decrypt(nonce, encrypted, aad)
    except InvalidTag as exc:
        raise SealError("sealed blob failed authentication") from exc
