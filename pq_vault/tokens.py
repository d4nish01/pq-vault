"""Hybrid post-quantum JWTs: issue, verify, delegate and revoke.

Encoding
--------
Tokens are compact JWS. A hybrid token carries one signature that is the
concatenation of an Ed25519 signature and an ML-DSA-65 signature over the same
signing input, and both must verify. The header names both key ids:

    {"alg": "Ed25519+ML-DSA-65", "typ": "JWT", "kid": "<ml-dsa kid>",
     "ed_kid": "<ed25519 kid>"}

`kid` is the ML-DSA-65 key id, so a verifier that only implements RFC 9964 can
fetch that key from the JWKS and check the PQ half on its own. The Ed25519 half
uses the OKP encoding from RFC 8037.

A pure post-quantum token uses ``alg: "ML-DSA-65"`` exactly as RFC 9964
registers it, for peers that do not want a classical half at all.

Cost of the hybrid: an ML-DSA-65 signature is 3309 bytes and an Ed25519
signature is 64, so a token with a short payload is roughly 4.5 KB before
base64url. That is too large for a 4 KB cookie, which is why the service keeps
tokens in the Authorization header and recommends short lifetimes.
"""

from __future__ import annotations

import json
import secrets
import time
from typing import Any, Iterable

from cryptography.exceptions import InvalidSignature

from .errors import ScopeError, TokenError
from .hybrid_sig import HybridSigningKey, domain_message
from .jwk import b64u_decode, b64u_encode
from .keys import KeyRing
from .vault import Vault

HYBRID_ALG = "Ed25519+ML-DSA-65"
PQ_ALG = "ML-DSA-65"
DEFAULT_TTL = 600
DEFAULT_CLOCK_SKEW = 30


def _json_segment(payload: dict[str, Any]) -> str:
    return b64u_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))


def _scope_list(scope: str | Iterable[str] | None) -> list[str]:
    if scope is None:
        return []
    if isinstance(scope, str):
        return [s for s in scope.split(" ") if s]
    return [s for s in scope if s]


class TokenService:
    def __init__(
        self,
        vault: Vault,
        *,
        issuer: str = "pq-vault",
        audience: str = "pq-vault-api",
        default_ttl: int = DEFAULT_TTL,
        key_overlap: float = 3600,
        clock_skew: int = DEFAULT_CLOCK_SKEW,
    ) -> None:
        self.vault = vault
        self.issuer = issuer
        self.audience = audience
        self.default_ttl = default_ttl
        self.clock_skew = clock_skew
        self.ring = KeyRing(store=vault, overlap_seconds=key_overlap)

    # -- issuing -------------------------------------------------------------
    def issue(
        self,
        subject: str,
        scope: str | Iterable[str] | None = None,
        *,
        ttl: int | None = None,
        audience: str | None = None,
        act: dict[str, Any] | None = None,
        extra: dict[str, Any] | None = None,
        alg: str = HYBRID_ALG,
        now: float | None = None,
    ) -> str:
        now = time.time() if now is None else now
        ttl = self.default_ttl if ttl is None else int(ttl)
        if ttl <= 0:
            raise TokenError("ttl must be positive")
        key = self.ring.active
        claims: dict[str, Any] = {
            "iss": self.issuer,
            "sub": subject,
            "aud": audience or self.audience,
            "iat": int(now),
            "nbf": int(now),
            "exp": int(now) + ttl,
            "jti": secrets.token_urlsafe(18),
        }
        scopes = _scope_list(scope)
        if scopes:
            claims["scope"] = " ".join(scopes)
        if act is not None:
            claims["act"] = act
        if extra:
            reserved = set(claims) & set(extra)
            if reserved:
                raise TokenError(f"extra claims may not override {sorted(reserved)}")
            claims.update(extra)
        return self._sign(claims, key, alg)

    def _sign(self, claims: dict[str, Any], key, alg: str) -> str:
        if alg == HYBRID_ALG:
            header = {
                "alg": HYBRID_ALG,
                "typ": "JWT",
                "kid": key.kid,
                "ed_kid": key.kid_ed25519,
            }
        elif alg == PQ_ALG:
            header = {"alg": PQ_ALG, "typ": "JWT", "kid": key.kid}
        else:
            raise TokenError(f"unsupported algorithm {alg}")
        signing_input = _json_segment(header) + "." + _json_segment(claims)
        message = signing_input.encode("ascii")
        if alg == HYBRID_ALG:
            signature = key.signing.sign(message)
        else:
            signature = key.signing.sign_mldsa_only(message)
        return signing_input + "." + b64u_encode(signature)

    # -- verifying -----------------------------------------------------------
    def verify(
        self,
        token: str,
        *,
        audience: str | None = None,
        required_scope: str | Iterable[str] | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        now = time.time() if now is None else now
        header, claims, message, signature = self._parse(token)
        alg = header.get("alg")
        kid = header.get("kid")
        if not isinstance(kid, str):
            raise TokenError("token header has no kid")
        key = self.ring.by_kid(kid)
        if key is None:
            raise TokenError("token was signed by an unknown or retired key")

        verify_key = key.signing.public_key()
        if alg == HYBRID_ALG:
            if header.get("ed_kid") != key.kid_ed25519:
                raise TokenError("token header names a different Ed25519 key")
            if not verify_key.verify(message, signature):
                raise TokenError("hybrid signature did not verify")
        elif alg == PQ_ALG:
            try:
                verify_key.mldsa.verify(signature, domain_message(message))
            except InvalidSignature as exc:
                raise TokenError("ML-DSA signature did not verify") from exc
        else:
            raise TokenError(f"unsupported algorithm {alg!r}")

        self._check_claims(claims, now=now, audience=audience, required_scope=required_scope)
        if self.vault.is_revoked(claims["jti"]):
            raise TokenError("token has been revoked")
        return claims

    def _parse(self, token: str) -> tuple[dict, dict, bytes, bytes]:
        if not isinstance(token, str):
            raise TokenError("token must be a string")
        parts = token.split(".")
        if len(parts) != 3:
            raise TokenError("token is not a compact JWS")
        header_b64, payload_b64, signature_b64 = parts
        try:
            header = json.loads(b64u_decode(header_b64))
            claims = json.loads(b64u_decode(payload_b64))
            signature = b64u_decode(signature_b64)
        except (ValueError, json.JSONDecodeError) as exc:
            raise TokenError("token is not valid base64url JSON") from exc
        if not isinstance(header, dict) or not isinstance(claims, dict):
            raise TokenError("token segments must be JSON objects")
        message = f"{header_b64}.{payload_b64}".encode("ascii")
        return header, claims, message, signature

    def _check_claims(
        self,
        claims: dict[str, Any],
        *,
        now: float,
        audience: str | None,
        required_scope: str | Iterable[str] | None,
    ) -> None:
        if claims.get("iss") != self.issuer:
            raise TokenError("unexpected issuer")
        expected_aud = audience or self.audience
        aud = claims.get("aud")
        aud_list = aud if isinstance(aud, list) else [aud]
        if expected_aud not in aud_list:
            raise TokenError("unexpected audience")
        exp = claims.get("exp")
        if not isinstance(exp, int):
            raise TokenError("token has no expiry")
        if exp + self.clock_skew < now:
            raise TokenError("token has expired")
        nbf = claims.get("nbf")
        if isinstance(nbf, int) and nbf - self.clock_skew > now:
            raise TokenError("token is not valid yet")
        if not isinstance(claims.get("jti"), str) or not isinstance(claims.get("sub"), str):
            raise TokenError("token is missing sub or jti")
        required = _scope_list(required_scope)
        if required:
            granted = set(_scope_list(claims.get("scope", "")))
            missing = [s for s in required if s not in granted]
            if missing:
                raise ScopeError(f"missing scope: {' '.join(missing)}")

    # -- delegation ----------------------------------------------------------
    def delegate(
        self,
        parent_token: str,
        subject: str,
        scope: str | Iterable[str] | None,
        *,
        ttl: int | None = None,
        now: float | None = None,
    ) -> str:
        """Issue a narrower token on behalf of the parent token's subject.

        The child's scope must be a subset of the parent's, its lifetime cannot
        outlive the parent, and the chain of who acted for whom is recorded in
        the standard ``act`` claim.
        """
        now = time.time() if now is None else now
        parent = self.verify(parent_token, now=now)
        parent_scopes = set(_scope_list(parent.get("scope", "")))
        child_scopes = _scope_list(scope)
        extra_scopes = [s for s in child_scopes if s not in parent_scopes]
        if extra_scopes:
            raise TokenError(f"delegation widens scope: {' '.join(extra_scopes)}")
        remaining = int(parent["exp"]) - int(now)
        if remaining <= 0:
            raise TokenError("parent token has expired")
        if ttl is None or int(ttl) > remaining:
            ttl = remaining
        chain = {"sub": parent["sub"]}
        if "act" in parent:
            chain["act"] = parent["act"]
        return self.issue(subject, child_scopes, ttl=ttl, act=chain, now=now)

    # -- revocation and keys -------------------------------------------------
    def revoke(self, token: str, *, reason: str = "", now: float | None = None) -> str:
        now = time.time() if now is None else now
        claims = self.verify(token, now=now)
        self.vault.revoke(
            claims["jti"],
            subject=claims.get("sub"),
            expires_at=float(claims["exp"]),
            reason=reason,
        )
        return claims["jti"]

    def revoke_jti(self, jti: str, *, expires_at: float | None = None, reason: str = "") -> None:
        self.vault.revoke(jti, subject=None, expires_at=expires_at, reason=reason)

    def jwks(self) -> dict[str, Any]:
        return self.ring.jwks()

    def rotate(self, *, now: float | None = None) -> str:
        key = self.ring.rotate(now=now)
        return key.kid

    def prune(self, *, now: float | None = None) -> list[str]:
        return self.ring.prune(now=now)
