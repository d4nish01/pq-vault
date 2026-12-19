"""The secret vault: an encrypted, audited key/value store on SQLite.

Layers, from the outside in:

* A human password unlocks the master key. The password is stretched with
  Argon2id and the resulting key encrypts (AES-256-GCM) the 32-byte master key
  that lives in the database header.
* Each secret gets its own AES-256-GCM key, derived from the master key with
  HKDF-SHA256 over the secret's name and version. The name and version are also
  passed as associated data, so a ciphertext moved to another name, or rolled
  back to an older version, fails authentication instead of decrypting.
* The database never sees plaintext. It stores ciphertext, the wrapped master
  key, the audit chain, signing keys, client verifiers and revocations.

The hybrid KEM is not used to protect secrets at rest: AES-256 is already
believed to resist a quantum adversary (Grover halves the effective key length,
leaving 128 bits). The KEM is used where key establishment actually happens,
which is exporting a secret to another vault or accepting a sealed secret over
the API. See docs/DESIGN.md for the threat model.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import threading
import time
from dataclasses import dataclass
from typing import Any, Iterable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .errors import SealError, SecretNotFound, VaultAuthError
from .hybrid_kem import HybridPrivateKey, HybridPublicKey, open_sealed, seal
from .jwk import b64u_decode, b64u_encode
from .kdf import (
    ARGON2_MEMORY_COST,
    ARGON2_PARALLELISM,
    ARGON2_SALT_LEN,
    ARGON2_TIME_COST,
    argon2id,
    hkdf_sha256,
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS secrets (
    name       TEXT PRIMARY KEY,
    version    INTEGER NOT NULL,
    nonce      BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    note       TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         REAL NOT NULL,
    action     TEXT NOT NULL,
    name       TEXT,
    actor      TEXT NOT NULL,
    prev_hash  TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS signing_keys (
    kid        TEXT PRIMARY KEY,
    created_at REAL NOT NULL,
    payload    BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS clients (
    client_id  TEXT PRIMARY KEY,
    verifier   BLOB NOT NULL,
    scopes     TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS revocations (
    jti        TEXT PRIMARY KEY,
    subject    TEXT,
    expires_at REAL,
    revoked_at REAL NOT NULL,
    reason     TEXT
);
"""

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
_NONCE_LEN = 12
_GENESIS_HASH = "0" * 64
_MASTER_INFO = b"pq-vault/v1 master-key-wrap"
_SECRET_INFO = b"pq-vault/v1 secret"
_KEM_INFO = b"pq-vault/v1 kem-key"
_SEAL_AAD = b"pq-vault/v1 sealed-secret"
_KDF_META = "kdf_params"
_WRAPPED_META = "wrapped_master_key"
_KEM_META = "kem_private_key"
_PEPPER_META = "client_pepper"


def _check_name(name: str) -> str:
    if not isinstance(name, str) or not _NAME_RE.match(name):
        raise ValueError(
            "secret names are 1-128 characters of letters, digits, '.', '_', '/' or '-'"
        )
    return name


def _as_bytes(value: str | bytes) -> bytes:
    return value.encode("utf-8") if isinstance(value, str) else value


@dataclass(frozen=True)
class SecretInfo:
    name: str
    version: int
    note: str
    created_at: float
    updated_at: float


class Vault:
    """An unlocked secret vault backed by one SQLite file."""

    def __init__(self, path: str, *, master_key: bytes, connection: sqlite3.Connection):
        self.path = path
        self._master = master_key
        self._db = connection
        self._lock = threading.RLock()

    # -- construction --------------------------------------------------------
    @classmethod
    def create(cls, path: str, password: str | bytes) -> "Vault":
        """Create a new vault file. Refuses to overwrite an existing one."""
        if os.path.exists(path):
            raise FileExistsError(f"{path} already exists")
        salt = os.urandom(ARGON2_SALT_LEN)
        kdf_params = {
            "alg": "argon2id",
            "time_cost": ARGON2_TIME_COST,
            "memory_cost": ARGON2_MEMORY_COST,
            "parallelism": ARGON2_PARALLELISM,
            "salt": b64u_encode(salt),
        }
        master_key = os.urandom(32)
        kek = argon2id(
            _as_bytes(password),
            salt,
            time_cost=kdf_params["time_cost"],
            memory_cost=kdf_params["memory_cost"],
            parallelism=kdf_params["parallelism"],
        )
        nonce = os.urandom(_NONCE_LEN)
        wrapped = nonce + AESGCM(kek).encrypt(nonce, master_key, _MASTER_INFO)
        connection = sqlite3.connect(path, check_same_thread=False)
        connection.executescript(SCHEMA)
        vault = cls(path, master_key=master_key, connection=connection)
        with vault._lock:
            vault._set_meta(_KDF_META, json.dumps(kdf_params).encode("utf-8"))
            vault._set_meta(_WRAPPED_META, wrapped)
            vault._set_meta(_PEPPER_META, os.urandom(32))
            kem = HybridPrivateKey.generate()
            vault._set_meta(
                _KEM_META,
                vault._encrypt(_KEM_INFO, kem.encode(), b"kem"),
            )
            vault._append_audit("vault.create", None, "system")
            connection.commit()
        return vault

    @classmethod
    def open(cls, path: str, password: str | bytes) -> "Vault":
        """Open an existing vault with its password."""
        if not os.path.exists(path):
            raise FileNotFoundError(path)
        connection = sqlite3.connect(path, check_same_thread=False)
        connection.executescript(SCHEMA)
        vault = cls(path, master_key=b"", connection=connection)
        params = json.loads(vault._get_meta(_KDF_META).decode("utf-8"))
        kek = argon2id(
            _as_bytes(password),
            b64u_decode(params["salt"]),
            time_cost=params["time_cost"],
            memory_cost=params["memory_cost"],
            parallelism=params["parallelism"],
        )
        wrapped = vault._get_meta(_WRAPPED_META)
        nonce, body = wrapped[:_NONCE_LEN], wrapped[_NONCE_LEN:]
        try:
            master_key = AESGCM(kek).decrypt(nonce, body, _MASTER_INFO)
        except InvalidTag as exc:
            raise VaultAuthError("wrong password or damaged vault header") from exc
        vault._master = master_key
        return vault

    def close(self) -> None:
        with self._lock:
            self._db.close()

    # -- low level -----------------------------------------------------------
    def _get_meta(self, key: str) -> bytes:
        row = self._db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        if row is None:
            raise KeyError(key)
        return row[0]

    def _set_meta(self, key: str, value: bytes) -> None:
        self._db.execute(
            "INSERT INTO meta(key, value) VALUES(?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )

    def _subkey(self, info: bytes) -> bytes:
        return hkdf_sha256(self._master, salt=b"pq-vault\x00v1", info=info)

    def _encrypt(self, info: bytes, plaintext: bytes, aad: bytes) -> bytes:
        nonce = os.urandom(_NONCE_LEN)
        return nonce + AESGCM(self._subkey(info)).encrypt(nonce, plaintext, aad)

    def _decrypt(self, info: bytes, blob: bytes, aad: bytes) -> bytes:
        nonce, body = blob[:_NONCE_LEN], blob[_NONCE_LEN:]
        return AESGCM(self._subkey(info)).decrypt(nonce, body, aad)

    # -- audit ---------------------------------------------------------------
    def _append_audit(self, action: str, name: str | None, actor: str) -> None:
        row = self._db.execute(
            "SELECT entry_hash FROM audit ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        prev = row[0] if row else _GENESIS_HASH
        ts = time.time()
        import hashlib

        digest = hashlib.sha256()
        digest.update(prev.encode("ascii"))
        digest.update(f"{ts:.6f}".encode("ascii"))
        digest.update(action.encode("utf-8"))
        digest.update((name or "").encode("utf-8"))
        digest.update(actor.encode("utf-8"))
        self._db.execute(
            "INSERT INTO audit(ts, action, name, actor, prev_hash, entry_hash) "
            "VALUES(?, ?, ?, ?, ?, ?)",
            (ts, action, name, actor, prev, digest.hexdigest()),
        )

    def audit_log(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT seq, ts, action, name, actor, prev_hash, entry_hash "
                "FROM audit ORDER BY seq"
            ).fetchall()
        return [
            {
                "seq": row[0],
                "ts": row[1],
                "action": row[2],
                "name": row[3],
                "actor": row[4],
                "prev_hash": row[5],
                "entry_hash": row[6],
            }
            for row in rows
        ]

    def verify_audit(self) -> bool:
        """Recompute the hash chain. False means an entry was edited or removed."""
        import hashlib

        prev = _GENESIS_HASH
        for entry in self.audit_log():
            digest = hashlib.sha256()
            digest.update(prev.encode("ascii"))
            digest.update(f"{entry['ts']:.6f}".encode("ascii"))
            digest.update(entry["action"].encode("utf-8"))
            digest.update((entry["name"] or "").encode("utf-8"))
            digest.update(entry["actor"].encode("utf-8"))
            if entry["prev_hash"] != prev or entry["entry_hash"] != digest.hexdigest():
                return False
            prev = entry["entry_hash"]
        return True

    # -- secrets -------------------------------------------------------------
    def _secret_info(self, info: bytes, name: str, version: int, aad: bytes) -> bytes:
        return info + b"|" + name.encode("utf-8") + b"|" + str(version).encode("ascii")

    def put(
        self, name: str, value: str | bytes, *, note: str = "", actor: str = "local"
    ) -> int:
        """Store or replace a secret. Returns the new version number."""
        _check_name(name)
        plaintext = _as_bytes(value)
        with self._lock:
            row = self._db.execute(
                "SELECT version, created_at FROM secrets WHERE name = ?", (name,)
            ).fetchone()
            version = (row[0] + 1) if row else 1
            created_at = row[1] if row else time.time()
            aad = f"{name}|{version}".encode("utf-8")
            blob = self._encrypt(
                _SECRET_INFO + b"|" + name.encode("utf-8") + b"|" + str(version).encode("ascii"),
                plaintext,
                aad,
            )
            self._db.execute(
                "INSERT INTO secrets(name, version, nonce, ciphertext, note, created_at, updated_at) "
                "VALUES(?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(name) DO UPDATE SET version = excluded.version, "
                "nonce = excluded.nonce, ciphertext = excluded.ciphertext, "
                "note = excluded.note, updated_at = excluded.updated_at",
                (name, version, blob[:_NONCE_LEN], blob[_NONCE_LEN:], note, created_at, time.time()),
            )
            self._append_audit("secret.put", name, actor)
            self._db.commit()
        return version

    def get(self, name: str, *, actor: str = "local") -> bytes:
        _check_name(name)
        with self._lock:
            row = self._db.execute(
                "SELECT version, nonce, ciphertext FROM secrets WHERE name = ?", (name,)
            ).fetchone()
            if row is None:
                raise SecretNotFound(name)
            version, nonce, ciphertext = row
            aad = f"{name}|{version}".encode("utf-8")
            plaintext = AESGCM(
                self._subkey(
                    _SECRET_INFO + b"|" + name.encode("utf-8") + b"|" + str(version).encode("ascii")
                )
            ).decrypt(nonce, ciphertext, aad)
            self._append_audit("secret.get", name, actor)
            self._db.commit()
        return plaintext

    def delete(self, name: str, *, actor: str = "local") -> bool:
        _check_name(name)
        with self._lock:
            cursor = self._db.execute("DELETE FROM secrets WHERE name = ?", (name,))
            deleted = cursor.rowcount > 0
            if deleted:
                self._append_audit("secret.delete", name, actor)
                self._db.commit()
        return deleted

    def list(self) -> list[SecretInfo]:
        with self._lock:
            rows = self._db.execute(
                "SELECT name, version, note, created_at, updated_at FROM secrets ORDER BY name"
            ).fetchall()
        return [SecretInfo(*row) for row in rows]

    def info(self, name: str) -> SecretInfo | None:
        _check_name(name)
        with self._lock:
            row = self._db.execute(
                "SELECT name, version, note, created_at, updated_at FROM secrets WHERE name = ?",
                (name,),
            ).fetchone()
        return SecretInfo(*row) if row else None

    # -- hybrid KEM: sealing secrets to another vault ------------------------
    def kem_public_key(self) -> HybridPublicKey:
        with self._lock:
            raw = self._decrypt(_KEM_INFO, self._get_meta(_KEM_META), b"kem")
        return HybridPrivateKey.decode(raw).public_key()

    def _kem_private_key(self) -> HybridPrivateKey:
        with self._lock:
            return HybridPrivateKey.decode(
                self._decrypt(_KEM_INFO, self._get_meta(_KEM_META), b"kem")
            )

    def export_sealed(
        self, name: str, recipient: HybridPublicKey, *, actor: str = "local"
    ) -> bytes:
        """Seal one stored secret to a recipient's hybrid public key.

        The plaintext handed to the KEM is a small envelope that names the
        secret, so the recipient can refuse a blob that was relabelled, and the
        AEAD tag covers that envelope.
        """
        plaintext = self.get(name, actor=actor)
        envelope = json.dumps(
            {"name": name, "value": b64u_encode(plaintext)}, separators=(",", ":")
        ).encode("utf-8")
        return seal(recipient, envelope, aad=_SEAL_AAD)

    def import_sealed(
        self, name: str, blob: bytes, *, note: str = "", actor: str = "local"
    ) -> int:
        """Open a blob sealed to this vault's hybrid public key and store it."""
        plaintext = open_sealed(self._kem_private_key(), blob, aad=_SEAL_AAD)
        try:
            envelope = json.loads(plaintext)
            sealed_name = envelope["name"]
            value = b64u_decode(envelope["value"])
        except (ValueError, KeyError, TypeError) as exc:
            raise SealError("sealed envelope is malformed") from exc
        if sealed_name != name:
            raise SealError(f"sealed blob is for {sealed_name!r}, not {name!r}")
        return self.put(name, value, note=note, actor=actor)

    # -- signing key persistence (KeyStore) ----------------------------------
    def save_signing_key(self, kid: str, payload: dict[str, Any]) -> None:
        with self._lock:
            blob = self._encrypt(
                b"pq-vault/v1 signing-key|" + kid.encode("utf-8"),
                json.dumps(payload).encode("utf-8"),
                kid.encode("utf-8"),
            )
            self._db.execute(
                "INSERT INTO signing_keys(kid, created_at, payload) VALUES(?, ?, ?) "
                "ON CONFLICT(kid) DO UPDATE SET payload = excluded.payload",
                (kid, float(payload["created_at"]), blob),
            )
            self._db.commit()

    def load_signing_keys(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT kid, payload FROM signing_keys ORDER BY created_at"
            ).fetchall()
            payloads = [
                json.loads(
                    self._decrypt(
                        b"pq-vault/v1 signing-key|" + kid.encode("utf-8"),
                        blob,
                        kid.encode("utf-8"),
                    ).decode("utf-8")
                )
                for kid, blob in rows
            ]
        return payloads

    def delete_signing_key(self, kid: str) -> None:
        with self._lock:
            self._db.execute("DELETE FROM signing_keys WHERE kid = ?", (kid,))
            self._db.commit()

    # -- clients and revocations --------------------------------------------
    @property
    def client_pepper(self) -> bytes:
        return self._get_meta(_PEPPER_META)

    def put_client(self, client_id: str, verifier: bytes, scopes: Iterable[str]) -> None:
        with self._lock:
            self._db.execute(
                "INSERT INTO clients(client_id, verifier, scopes, created_at) VALUES(?, ?, ?, ?) "
                "ON CONFLICT(client_id) DO UPDATE SET verifier = excluded.verifier, "
                "scopes = excluded.scopes",
                (client_id, verifier, " ".join(sorted(scopes)), time.time()),
            )
            self._append_audit("client.put", client_id, "system")
            self._db.commit()

    def get_client(self, client_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._db.execute(
                "SELECT verifier, scopes FROM clients WHERE client_id = ?", (client_id,)
            ).fetchone()
        if row is None:
            return None
        return {"client_id": client_id, "verifier": row[0], "scopes": row[1].split()}

    def revoke(self, jti: str, *, subject: str | None, expires_at: float | None, reason: str = "") -> None:
        with self._lock:
            self._db.execute(
                "INSERT INTO revocations(jti, subject, expires_at, revoked_at, reason) "
                "VALUES(?, ?, ?, ?, ?) ON CONFLICT(jti) DO NOTHING",
                (jti, subject, expires_at, time.time(), reason),
            )
            self._append_audit("token.revoke", jti, "system")
            self._db.commit()

    def is_revoked(self, jti: str) -> bool:
        with self._lock:
            row = self._db.execute(
                "SELECT 1 FROM revocations WHERE jti = ?", (jti,)
            ).fetchone()
        return row is not None

    def revocations(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT jti, subject, expires_at, revoked_at, reason FROM revocations "
                "ORDER BY revoked_at DESC"
            ).fetchall()
        return [
            {
                "jti": row[0],
                "subject": row[1],
                "expires_at": row[2],
                "revoked_at": row[3],
                "reason": row[4],
            }
            for row in rows
        ]

    def prune_revocations(self, *, now: float | None = None) -> int:
        now = time.time() if now is None else now
        with self._lock:
            cursor = self._db.execute(
                "DELETE FROM revocations WHERE expires_at IS NOT NULL AND expires_at < ?",
                (now,),
            )
            self._db.commit()
        return cursor.rowcount
