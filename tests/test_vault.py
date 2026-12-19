import sqlite3

import pytest
from cryptography.exceptions import InvalidTag

from pq_vault.errors import SecretNotFound, VaultAuthError
from pq_vault.vault import Vault

PASSWORD = "correct horse battery staple"


def test_put_and_get(vault):
    assert vault.put("db/password", "hunter2") == 1
    assert vault.get("db/password") == b"hunter2"


def test_overwrite_bumps_the_version(vault):
    vault.put("db/password", "one")
    assert vault.put("db/password", "two") == 2
    assert vault.get("db/password") == b"two"


def test_missing_secret_raises(vault):
    with pytest.raises(SecretNotFound):
        vault.get("nope")


def test_delete(vault):
    vault.put("a", "1")
    assert vault.delete("a") is True
    assert vault.delete("a") is False


def test_list_reports_versions(vault):
    vault.put("a", "1")
    vault.put("b", "2")
    vault.put("a", "3")
    listing = {info.name: info.version for info in vault.list()}
    assert listing == {"a": 2, "b": 1}


def test_names_are_validated(vault):
    with pytest.raises(ValueError):
        vault.put("bad name!", "x")
    with pytest.raises(ValueError):
        vault.put("", "x")


def test_wrong_password_does_not_open(tmp_path):
    path = str(tmp_path / "v.db")
    Vault.create(path, PASSWORD).close()
    with pytest.raises(VaultAuthError):
        Vault.open(path, "wrong")


def test_reopening_with_the_right_password_works(tmp_path):
    path = str(tmp_path / "v.db")
    vault = Vault.create(path, PASSWORD)
    vault.put("a", "1")
    vault.close()
    reopened = Vault.open(path, PASSWORD)
    assert reopened.get("a") == b"1"
    reopened.close()


def test_plaintext_never_reaches_the_database(tmp_path):
    path = str(tmp_path / "v.db")
    vault = Vault.create(path, PASSWORD)
    vault.put("api/token", "super-secret-value")
    vault.close()
    raw = open(path, "rb").read()
    assert b"super-secret-value" not in raw


def test_ciphertext_cannot_be_moved_to_another_name(vault):
    vault.put("a", "value-a")
    vault.put("b", "value-b")
    with vault._lock:
        vault._db.execute(
            "UPDATE secrets SET nonce = (SELECT nonce FROM secrets WHERE name='a'), "
            "ciphertext = (SELECT ciphertext FROM secrets WHERE name='a') WHERE name='b'"
        )
        vault._db.commit()
    with pytest.raises(InvalidTag):
        vault.get("b")


def test_audit_chain_is_intact(vault):
    vault.put("a", "1")
    vault.get("a")
    assert vault.verify_audit() is True
    assert [entry["action"] for entry in vault.audit_log()][-2:] == ["secret.put", "secret.get"]


def test_audit_chain_detects_edits(vault):
    vault.put("a", "1")
    with vault._lock:
        vault._db.execute("UPDATE audit SET action = 'secret.get' WHERE action = 'secret.put'")
        vault._db.commit()
    assert vault.verify_audit() is False


def test_export_and_import_between_vaults(vault, other_vault):
    vault.put("db/password", "hunter2")
    blob = vault.export_sealed("db/password", other_vault.kem_public_key())
    assert other_vault.import_sealed("db/password", blob) == 1
    assert other_vault.get("db/password") == b"hunter2"


def test_sealed_blob_cannot_be_relabelled(vault, other_vault):
    vault.put("db/password", "hunter2")
    blob = vault.export_sealed("db/password", other_vault.kem_public_key())
    with pytest.raises(Exception):
        other_vault.import_sealed("other/name", blob)


def test_sealed_blob_needs_the_matching_key(vault, other_vault):
    from pq_vault.hybrid_kem import HybridPrivateKey

    vault.put("db/password", "hunter2")
    stranger = HybridPrivateKey.generate()
    blob = vault.export_sealed("db/password", stranger.public_key())
    with pytest.raises(Exception):
        other_vault.import_sealed("db/password", blob)


def test_client_credentials_are_stored_hashed(vault):
    from pq_vault.auth import register_client, verify_client

    secret = register_client(vault, "svc", "s3cret", scopes=["secrets:read"])
    record = vault.get_client("svc")
    assert record["scopes"] == ["secrets:read"]
    assert b"s3cret" not in record["verifier"]
    assert verify_client(vault, "svc", "s3cret") is not None
    assert verify_client(vault, "svc", "wrong") is None
    assert secret == "s3cret"


def test_revocation_pruning(vault):
    import time

    vault.revoke("jti-1", subject="alice", expires_at=time.time() - 10)
    vault.revoke("jti-2", subject="bob", expires_at=time.time() + 10_000)
    assert vault.prune_revocations() == 1
    assert vault.is_revoked("jti-2") and not vault.is_revoked("jti-1")
