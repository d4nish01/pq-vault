from pq_vault.hybrid_sig import (
    ED25519_SIGNATURE_LEN,
    MLDSA65_SIGNATURE_LEN,
    SIGNATURE_LEN,
    HybridSigningKey,
    domain_message,
)


def test_hybrid_signature_roundtrip():
    key = HybridSigningKey.generate()
    signature = key.sign(b"payload")
    assert len(signature) == SIGNATURE_LEN
    assert key.verify(b"payload", signature)


def test_signature_covers_the_message():
    key = HybridSigningKey.generate()
    signature = key.sign(b"payload")
    assert not key.verify(b"payload ", signature)


def test_ed25519_half_alone_is_not_enough():
    key = HybridSigningKey.generate()
    signature = bytearray(key.sign(b"payload"))
    signature[ED25519_SIGNATURE_LEN:] = bytes(MLDSA65_SIGNATURE_LEN)
    assert not key.verify(b"payload", bytes(signature))


def test_mldsa_half_alone_is_not_enough():
    key = HybridSigningKey.generate()
    signature = bytearray(key.sign(b"payload"))
    signature[:ED25519_SIGNATURE_LEN] = bytes(ED25519_SIGNATURE_LEN)
    assert not key.verify(b"payload", bytes(signature))


def test_short_signature_is_rejected():
    key = HybridSigningKey.generate()
    assert not key.verify(b"payload", b"too short")


def test_another_key_does_not_verify():
    alice = HybridSigningKey.generate()
    bob = HybridSigningKey.generate()
    assert not bob.verify(b"payload", alice.sign(b"payload"))


def test_domain_separation_prefixes_the_message():
    assert domain_message(b"x").endswith(b"x")
    assert domain_message(b"x") != b"x"


def test_pure_mldsa_signature_verifies_with_the_pq_half():
    key = HybridSigningKey.generate()
    signature = key.sign_mldsa_only(b"payload")
    assert len(signature) == MLDSA65_SIGNATURE_LEN
    key.public_key().mldsa.verify(signature, domain_message(b"payload"))


def test_private_material_round_trips():
    key = HybridSigningKey.generate()
    ed_pem, ml_pem = key.private_bytes()
    restored = HybridSigningKey.from_private_bytes(ed_pem, ml_pem)
    assert restored.kid_mldsa == key.kid_mldsa
    assert restored.kid_ed25519 == key.kid_ed25519


def test_jwks_entries_use_rfc9964_and_rfc8037_types():
    key = HybridSigningKey.generate()
    entries = {entry["kty"]: entry for entry in key.public_key().jwks_entries()}
    assert entries["AKP"]["alg"] == "ML-DSA-65"
    assert entries["OKP"]["crv"] == "Ed25519"
    assert entries["AKP"]["kid"] != entries["OKP"]["kid"]
