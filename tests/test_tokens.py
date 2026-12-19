import time

import pytest

from pq_vault.errors import TokenError
from pq_vault.tokens import HYBRID_ALG, PQ_ALG


def test_issue_and_verify(service):
    token = service.issue("alice", ["secrets:read"], ttl=60)
    claims = service.verify(token, required_scope="secrets:read")
    assert claims["sub"] == "alice"
    assert claims["iss"] == service.issuer
    assert claims["scope"] == "secrets:read"
    assert claims["exp"] - claims["iat"] == 60


def test_hybrid_token_is_large_because_of_the_pq_signature(service):
    token = service.issue("alice", ["secrets:read"], ttl=60)
    assert len(token) > 4000


def test_header_names_both_keys(service):
    token = service.issue("alice")
    header, _, _, _ = service._parse(token)
    assert header["alg"] == HYBRID_ALG
    assert header["kid"] == service.ring.active.kid
    assert header["ed_kid"] == service.ring.active.kid_ed25519


def test_expired_token_is_rejected(service):
    token = service.issue("alice", ttl=10, now=1000.0)
    with pytest.raises(TokenError, match="expired"):
        service.verify(token, now=2000.0)


def test_token_is_not_valid_before_nbf(service):
    token = service.issue("alice", ttl=600, now=1000.0)
    with pytest.raises(TokenError, match="not valid yet"):
        service.verify(token, now=900.0)


def test_audience_must_match(service):
    token = service.issue("alice", audience="billing")
    assert service.verify(token, audience="billing")["aud"] == "billing"
    with pytest.raises(TokenError, match="audience"):
        service.verify(token)


def test_required_scope_is_enforced(service):
    token = service.issue("alice", ["secrets:read"])
    with pytest.raises(TokenError, match="missing scope"):
        service.verify(token, required_scope="admin")


def test_tampered_payload_is_rejected(service):
    token = service.issue("alice", ["secrets:read"])
    header, payload, signature = token.split(".")
    forged = header + "." + payload[:-2] + ("AA" if payload[-2:] != "AA" else "BB") + "." + signature
    with pytest.raises(TokenError):
        service.verify(forged)


def test_unknown_key_id_is_rejected(service):
    token = service.issue("alice")
    header, payload, signature = token.split(".")
    import json

    from pq_vault.jwk import b64u_decode, b64u_encode

    header_obj = json.loads(b64u_decode(header))
    header_obj["kid"] = "not-a-key"
    forged = b64u_encode(json.dumps(header_obj).encode()) + "." + payload + "." + signature
    with pytest.raises(TokenError, match="unknown or retired key"):
        service.verify(forged)


def test_pure_post_quantum_token(service):
    token = service.issue("alice", ["secrets:read"], alg=PQ_ALG)
    header, _, _, _ = service._parse(token)
    assert header["alg"] == PQ_ALG
    assert "ed_kid" not in header
    assert service.verify(token, required_scope="secrets:read")["sub"] == "alice"


def test_unknown_algorithm_is_refused(service):
    with pytest.raises(TokenError, match="unsupported algorithm"):
        service.issue("alice", alg="HS256")


def test_revoked_token_is_rejected(service):
    token = service.issue("alice", ["secrets:read"])
    jti = service.revoke(token, reason="leaked")
    assert jti
    with pytest.raises(TokenError, match="revoked"):
        service.verify(token)


def test_revocation_list_records_the_reason(service):
    token = service.issue("alice")
    service.revoke(token, reason="leaked")
    entries = service.vault.revocations()
    assert entries[0]["reason"] == "leaked"
    assert entries[0]["subject"] == "alice"


def test_rotation_keeps_old_tokens_verifiable(service):
    token = service.issue("alice", ["secrets:read"])
    old_kid = service.ring.active.kid
    new_kid = service.rotate()
    assert new_kid != old_kid
    assert service.verify(token)["sub"] == "alice"
    assert len(service.jwks()["keys"]) == 4  # two keys, two halves each


def test_pruning_drops_retired_keys(service):
    token = service.issue("alice")
    service.rotate(now=time.time())
    removed = service.prune(now=time.time() + 10_000)
    assert removed
    with pytest.raises(TokenError, match="unknown or retired key"):
        service.verify(token)


def test_delegation_narrows_scope(service):
    parent = service.issue("alice", ["secrets:read", "secrets:write"], ttl=600)
    child = service.delegate(parent, "agent-7", ["secrets:read"])
    claims = service.verify(child)
    assert claims["sub"] == "agent-7"
    assert claims["scope"] == "secrets:read"
    assert claims["act"] == {"sub": "alice"}


def test_delegation_cannot_widen_scope(service):
    parent = service.issue("alice", ["secrets:read"])
    with pytest.raises(TokenError, match="widens scope"):
        service.delegate(parent, "agent-7", ["secrets:write"])


def test_delegation_cannot_outlive_the_parent(service):
    parent = service.issue("alice", ["secrets:read"], ttl=60)
    child = service.delegate(parent, "agent-7", ["secrets:read"], ttl=3600)
    parent_claims = service.verify(parent)
    child_claims = service.verify(child)
    assert child_claims["exp"] <= parent_claims["exp"]


def test_delegation_chains(service):
    parent = service.issue("alice", ["secrets:read"], ttl=600)
    child = service.delegate(parent, "agent-7", ["secrets:read"])
    grandchild = service.delegate(child, "agent-8", ["secrets:read"])
    claims = service.verify(grandchild)
    assert claims["act"] == {"sub": "agent-7", "act": {"sub": "alice"}}


def test_revoked_parent_does_not_block_the_child(service):
    # Revocation is per token id: the child has its own jti.
    parent = service.issue("alice", ["secrets:read"], ttl=600)
    child = service.delegate(parent, "agent-7", ["secrets:read"])
    service.revoke(parent)
    assert service.verify(child)["sub"] == "agent-7"
