"""Client credentials for the token endpoint.

Client secrets are high-entropy machine credentials, so they are verified with
a keyed hash (HMAC-SHA256 under a server-side pepper) rather than Argon2id.
Argon2id exists to slow down guessing of low-entropy human passwords; running
it on every API call would add ~50 ms per request for no security gain, because
a 32-byte random secret is not guessable in the first place.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import Iterable

from .vault import Vault


def _verifier(pepper: bytes, client_id: str, secret: str) -> bytes:
    return hmac.new(
        pepper, client_id.encode("utf-8") + b"\x00" + secret.encode("utf-8"), hashlib.sha256
    ).digest()


def register_client(
    vault: Vault, client_id: str, secret: str | None = None, *, scopes: Iterable[str]
) -> str:
    """Register (or re-key) a client. Returns the secret, generating one if needed."""
    secret = secret or secrets.token_urlsafe(32)
    vault.put_client(client_id, _verifier(vault.client_pepper, client_id, secret), scopes)
    return secret


def verify_client(vault: Vault, client_id: str, secret: str) -> dict | None:
    """Return the client record when the secret matches, else None."""
    record = vault.get_client(client_id)
    if record is None:
        return None
    expected = record["verifier"]
    candidate = _verifier(vault.client_pepper, client_id, secret)
    if not hmac.compare_digest(expected, candidate):
        return None
    return record
