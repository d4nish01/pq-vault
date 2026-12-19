"""Signing keys, key ids and rotation for the token service.

A signing key is a hybrid Ed25519 + ML-DSA-65 pair. Each half gets its own key
id, both derived from the public key bytes, so a verifier can fetch exactly the
key it understands: an RFC 9964 verifier uses the ML-DSA id, a classic JOSE
verifier uses the Ed25519 id.

Rotation keeps the previous key published for a configurable overlap window so
tokens issued a moment before the rotation still verify until they expire. Once
the overlap passes, the old key is dropped from the JWKS and from the store.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Protocol

from .hybrid_sig import HybridSigningKey
from .jwk import b64u_decode, b64u_encode

DEFAULT_OVERLAP_SECONDS = 3600


class KeyStore(Protocol):
    """Persistence the ring needs. :class:`pq_vault.vault.Vault` implements it."""

    def save_signing_key(self, kid: str, payload: dict[str, Any]) -> None: ...

    def load_signing_keys(self) -> list[dict[str, Any]]: ...

    def delete_signing_key(self, kid: str) -> None: ...


@dataclass
class SigningKey:
    signing: HybridSigningKey
    created_at: float
    not_after: float | None = None

    @property
    def kid(self) -> str:
        return self.signing.kid_mldsa

    @property
    def kid_ed25519(self) -> str:
        return self.signing.kid_ed25519

    def jwks_entries(self) -> list[dict[str, Any]]:
        entries = self.signing.public_key().jwks_entries()
        for entry in entries:
            if self.not_after is not None:
                # Retired-but-still-valid keys stay published; say until when.
                entry["exp"] = int(self.not_after)
        return entries

    def to_payload(self) -> dict[str, Any]:
        ed_pem, ml_pem = self.signing.private_bytes()
        return {
            "kid": self.kid,
            "kid_ed25519": self.kid_ed25519,
            "created_at": self.created_at,
            "not_after": self.not_after,
            "ed25519_pem": b64u_encode(ed_pem),
            "mldsa65_pem": b64u_encode(ml_pem),
        }

    @classmethod
    def from_payload(cls, payload: dict[str, Any]) -> "SigningKey":
        signing = HybridSigningKey.from_private_bytes(
            b64u_decode(payload["ed25519_pem"]), b64u_decode(payload["mldsa65_pem"])
        )
        return cls(
            signing=signing,
            created_at=float(payload["created_at"]),
            not_after=payload.get("not_after"),
        )


@dataclass
class KeyRing:
    """The set of signing keys the service currently holds."""

    store: KeyStore
    overlap_seconds: float = DEFAULT_OVERLAP_SECONDS
    keys: dict[str, SigningKey] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.keys = {key.kid: key for key in map(SigningKey.from_payload, self.store.load_signing_keys())}
        if not self.keys:
            self.rotate(now=time.time(), overlap=0.0, first=True)

    # -- reads ---------------------------------------------------------------
    @property
    def active(self) -> SigningKey:
        for key in self.keys.values():
            if key.not_after is None:
                return key
        raise RuntimeError("key ring has no active signing key")

    def by_kid(self, kid: str) -> SigningKey | None:
        return self.keys.get(kid)

    def usable(self, now: float | None = None) -> list[SigningKey]:
        now = time.time() if now is None else now
        return [k for k in self.keys.values() if k.not_after is None or k.not_after > now]

    def jwks(self, now: float | None = None) -> dict[str, Any]:
        entries: list[dict[str, Any]] = []
        for key in self.usable(now):
            entries.extend(key.jwks_entries())
        return {"keys": entries}

    # -- writes --------------------------------------------------------------
    def rotate(
        self, *, now: float | None = None, overlap: float | None = None, first: bool = False
    ) -> SigningKey:
        now = time.time() if now is None else now
        overlap = self.overlap_seconds if overlap is None else overlap
        for key in self.keys.values():
            if key.not_after is None:
                key.not_after = now + overlap
                self.store.save_signing_key(key.kid, key.to_payload())
        new_key = SigningKey(signing=HybridSigningKey.generate(), created_at=now)
        self.keys[new_key.kid] = new_key
        self.store.save_signing_key(new_key.kid, new_key.to_payload())
        if first:
            return new_key
        self.prune(now=now)
        return new_key

    def prune(self, *, now: float | None = None) -> list[str]:
        now = time.time() if now is None else now
        expired = [kid for kid, key in self.keys.items() if key.not_after is not None and key.not_after <= now]
        for kid in expired:
            self.keys.pop(kid, None)
            self.store.delete_signing_key(kid)
        return expired
