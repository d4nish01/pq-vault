"""HTTP surface: token issuance, JWKS, revocation, and the secret vault.

Everything except the health check, the JWKS and the vault's public key needs a
bearer token. Scopes are checked per route:

    admin            rotate signing keys, read the audit log, list revocations
    secrets:read     read a secret, export one sealed to a recipient
    secrets:write    create, replace, delete, import a sealed secret
    secrets:list     list secret names and versions

Tokens are hybrid by default (Ed25519 + ML-DSA-65). The vault's own hybrid KEM
public key is published so a client can seal a secret to the service and send
ciphertext instead of plaintext.
"""

from __future__ import annotations

import time
from contextlib import asynccontextmanager
from typing import Any, Callable

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from pydantic import BaseModel

from . import __version__
from .auth import register_client, verify_client
from .errors import ScopeError, SealError, SecretNotFound, TokenError, VaultAuthError
from .hybrid_kem import HybridPublicKey
from .jwk import b64u_decode, b64u_encode
from .tokens import HYBRID_ALG, PQ_ALG, TokenService
from .vault import Vault

BEARER = {"WWW-Authenticate": "Bearer"}


class TokenRequest(BaseModel):
    client_id: str
    client_secret: str
    scope: str | None = None
    ttl: int | None = None
    alg: str | None = None


class DelegateRequest(BaseModel):
    subject: str
    scope: str | None = None
    ttl: int | None = None


class RevokeRequest(BaseModel):
    token: str | None = None
    jti: str | None = None
    reason: str = ""


class SecretWrite(BaseModel):
    value: str | None = None
    sealed: str | None = None
    note: str = ""


class SecretExport(BaseModel):
    name: str
    x25519: str
    mlkem: str


def _token_from_header(authorization: str | None) -> str:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "missing bearer token", headers=BEARER)
    return authorization.split(" ", 1)[1].strip()


def require(scope: str) -> Callable[..., dict[str, Any]]:
    def dependency(
        request: Request, authorization: str | None = Header(default=None)
    ) -> dict[str, Any]:
        service: TokenService = request.app.state.tokens
        token = _token_from_header(authorization)
        try:
            return service.verify(token, required_scope=scope)
        except ScopeError as exc:
            raise HTTPException(403, str(exc)) from exc
        except TokenError as exc:
            raise HTTPException(401, str(exc), headers=BEARER) from exc

    return dependency


def create_app(
    *,
    db_path: str,
    password: str | bytes,
    issuer: str = "pq-vault",
    audience: str = "pq-vault-api",
    token_ttl: int = 600,
    key_overlap: float = 3600,
    clients: dict[str, tuple[str, list[str]]] | None = None,
) -> FastAPI:
    """Build the application around an existing vault file."""
    try:
        vault = Vault.open(db_path, password)
    except VaultAuthError as exc:
        raise SystemExit(f"cannot open vault: {exc}") from exc
    service = TokenService(
        vault,
        issuer=issuer,
        audience=audience,
        default_ttl=token_ttl,
        key_overlap=key_overlap,
    )
    for client_id, (secret, scopes) in (clients or {}).items():
        if vault.get_client(client_id) is None:
            register_client(vault, client_id, secret, scopes=scopes)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        yield
        vault.close()

    app = FastAPI(title="pq-vault", version=__version__, lifespan=lifespan)
    app.state.vault = vault
    app.state.tokens = service

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/.well-known/jwks.json")
    def jwks() -> dict[str, Any]:
        return service.jwks()

    @app.get("/v1/vault/public-key")
    def vault_public_key(request: Request) -> dict[str, str]:
        key: HybridPublicKey = request.app.state.vault.kem_public_key()
        return {
            "algorithm": "X25519+ML-KEM-768",
            "x25519": b64u_encode(key.x25519),
            "mlkem": b64u_encode(key.mlkem),
        }

    # -- tokens --------------------------------------------------------------
    @app.post("/v1/token")
    def issue_token(body: TokenRequest, request: Request) -> dict[str, Any]:
        current: Vault = request.app.state.vault
        record = verify_client(current, body.client_id, body.client_secret)
        if record is None:
            raise HTTPException(401, "invalid client credentials", headers=BEARER)
        allowed = set(record["scopes"])
        requested = [s for s in (body.scope or "").split(" ") if s] or sorted(allowed)
        if not set(requested) <= allowed:
            raise HTTPException(403, "client is not allowed to request that scope")
        alg = body.alg or HYBRID_ALG
        if alg not in (HYBRID_ALG, PQ_ALG):
            raise HTTPException(400, f"unsupported alg {alg!r}")
        try:
            token = service.issue(body.client_id, requested, ttl=body.ttl, alg=alg)
        except TokenError as exc:
            raise HTTPException(400, str(exc)) from exc
        return {
            "access_token": token,
            "token_type": "Bearer",
            "expires_in": body.ttl or token_ttl,
            "scope": " ".join(requested),
            "alg": alg,
        }

    @app.post("/v1/token/delegate")
    def delegate_token(
        body: DelegateRequest,
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        parent = _token_from_header(authorization)
        try:
            token = service.delegate(parent, body.subject, body.scope, ttl=body.ttl)
        except TokenError as exc:
            raise HTTPException(400, str(exc)) from exc
        claims = service.verify(token)
        return {
            "access_token": token,
            "token_type": "Bearer",
            "expires_in": int(claims["exp"]) - int(time.time()),
            "scope": claims.get("scope", ""),
            "act": claims.get("act"),
        }

    @app.post("/v1/token/revoke")
    def revoke_token(body: RevokeRequest, claims: dict = Depends(require("admin"))) -> dict[str, Any]:
        if bool(body.token) == bool(body.jti):
            raise HTTPException(400, "provide exactly one of token or jti")
        if body.token:
            try:
                jti = service.revoke(body.token, reason=body.reason)
            except TokenError as exc:
                raise HTTPException(400, str(exc)) from exc
            return {"revoked": jti}
        service.revoke_jti(body.jti, reason=body.reason)
        return {"revoked": body.jti}

    @app.get("/v1/token/revocations")
    def revocations(request: Request, claims: dict = Depends(require("admin"))) -> dict[str, Any]:
        return {"revocations": request.app.state.vault.revocations()}

    # -- admin ---------------------------------------------------------------
    @app.post("/v1/admin/rotate")
    def rotate(claims: dict = Depends(require("admin"))) -> dict[str, Any]:
        kid = service.rotate()
        return {"kid": kid, "published_keys": len(service.jwks()["keys"])}

    @app.get("/v1/audit")
    def audit(request: Request, claims: dict = Depends(require("admin"))) -> dict[str, Any]:
        current: Vault = request.app.state.vault
        entries = current.audit_log()
        return {"intact": current.verify_audit(), "count": len(entries), "entries": entries}

    # -- secrets -------------------------------------------------------------
    @app.get("/v1/secrets")
    def list_secrets(request: Request, claims: dict = Depends(require("secrets:list"))) -> dict[str, Any]:
        return {
            "secrets": [
                {
                    "name": info.name,
                    "version": info.version,
                    "note": info.note,
                    "updated_at": info.updated_at,
                }
                for info in request.app.state.vault.list()
            ]
        }

    @app.put("/v1/secrets/{name:path}")
    def put_secret(
        name: str,
        body: SecretWrite,
        request: Request,
        claims: dict = Depends(require("secrets:write")),
    ) -> dict[str, Any]:
        current: Vault = request.app.state.vault
        if (body.value is None) == (body.sealed is None):
            raise HTTPException(400, "provide exactly one of value or sealed")
        try:
            if body.sealed is not None:
                version = current.import_sealed(
                    name, b64u_decode(body.sealed), note=body.note, actor=claims["sub"]
                )
            else:
                version = current.put(name, body.value or "", note=body.note, actor=claims["sub"])
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        except SealError as exc:
            raise HTTPException(400, str(exc)) from exc
        return {"name": name, "version": version}

    @app.get("/v1/secrets/{name:path}")
    def get_secret(
        name: str, request: Request, claims: dict = Depends(require("secrets:read"))
    ) -> dict[str, Any]:
        current: Vault = request.app.state.vault
        try:
            value = current.get(name, actor=claims["sub"])
        except SecretNotFound as exc:
            raise HTTPException(404, f"no secret named {name}") from exc
        info = current.info(name)
        try:
            text: str | None = value.decode("utf-8")
            encoded: str | None = None
        except UnicodeDecodeError:
            text, encoded = None, b64u_encode(value)
        return {
            "name": name,
            "value": text,
            "value_b64": encoded,
            "version": info.version if info else 0,
            "note": info.note if info else "",
        }

    @app.delete("/v1/secrets/{name:path}")
    def delete_secret(
        name: str, request: Request, claims: dict = Depends(require("secrets:write"))
    ) -> dict[str, Any]:
        try:
            deleted = request.app.state.vault.delete(name, actor=claims["sub"])
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        if not deleted:
            raise HTTPException(404, f"no secret named {name}")
        return {"deleted": name}

    @app.post("/v1/secrets/export")
    def export_secret(
        body: SecretExport,
        request: Request,
        claims: dict = Depends(require("secrets:read")),
    ) -> dict[str, Any]:
        current: Vault = request.app.state.vault
        recipient = HybridPublicKey(
            x25519=b64u_decode(body.x25519), mlkem=b64u_decode(body.mlkem)
        )
        try:
            blob = current.export_sealed(body.name, recipient, actor=claims["sub"])
        except SecretNotFound as exc:
            raise HTTPException(404, f"no secret named {body.name}") from exc
        return {"name": body.name, "sealed": b64u_encode(blob), "algorithm": "X25519+ML-KEM-768"}

    return app
