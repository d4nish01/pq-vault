import pytest

from pq_vault.errors import KemError, SealError
from pq_vault.hybrid_kem import (
    CIPHERTEXT_LEN,
    HybridPrivateKey,
    HybridPublicKey,
    decapsulate,
    encapsulate,
    open_sealed,
    seal,
)


def test_encapsulate_decapsulate_roundtrip():
    private = HybridPrivateKey.generate()
    ciphertext, secret = encapsulate(private.public_key(), b"context")
    assert len(ciphertext) == CIPHERTEXT_LEN
    assert len(secret) == 32
    assert decapsulate(private, ciphertext, b"context") == secret


def test_each_encapsulation_is_fresh():
    private = HybridPrivateKey.generate()
    first_ct, first_secret = encapsulate(private.public_key())
    second_ct, second_secret = encapsulate(private.public_key())
    assert first_ct != second_ct
    assert first_secret != second_secret


def test_context_is_bound_into_the_key():
    private = HybridPrivateKey.generate()
    ciphertext, secret = encapsulate(private.public_key(), b"tls-handshake")
    assert decapsulate(private, ciphertext, b"tls-handshake") == secret
    assert decapsulate(private, ciphertext, b"other-purpose") != secret


def test_wrong_private_key_gives_a_different_secret():
    alice = HybridPrivateKey.generate()
    bob = HybridPrivateKey.generate()
    ciphertext, secret = encapsulate(alice.public_key())
    assert decapsulate(bob, ciphertext) != secret


def test_malformed_ciphertext_is_rejected():
    private = HybridPrivateKey.generate()
    with pytest.raises(KemError):
        decapsulate(private, b"\x00" * 10)


def test_low_order_x25519_public_key_is_rejected():
    private = HybridPrivateKey.generate()
    bad = HybridPublicKey(x25519=b"\x00" * 32, mlkem=private.public_key().mlkem)
    with pytest.raises(KemError):
        encapsulate(bad)


def test_public_and_private_keys_round_trip():
    private = HybridPrivateKey.generate()
    assert HybridPrivateKey.decode(private.encode()).public_key() == private.public_key()
    public = private.public_key()
    assert HybridPublicKey.decode(public.encode()) == public


def test_public_key_lengths_are_enforced():
    private = HybridPrivateKey.generate()
    with pytest.raises(KemError):
        HybridPublicKey(x25519=b"\x01", mlkem=private.public_key().mlkem)


def test_seal_and_open():
    private = HybridPrivateKey.generate()
    blob = seal(private.public_key(), b"top secret", aad=b"name")
    assert open_sealed(private, blob, aad=b"name") == b"top secret"


def test_sealed_blob_is_bound_to_its_aad():
    private = HybridPrivateKey.generate()
    blob = seal(private.public_key(), b"top secret", aad=b"name")
    with pytest.raises(SealError):
        open_sealed(private, blob, aad=b"other")


def test_sealed_blob_detects_tampering():
    private = HybridPrivateKey.generate()
    blob = bytearray(seal(private.public_key(), b"top secret"))
    blob[-1] ^= 0x01
    with pytest.raises(SealError):
        open_sealed(private, bytes(blob))


def test_sealed_blob_needs_the_right_key():
    alice = HybridPrivateKey.generate()
    bob = HybridPrivateKey.generate()
    blob = seal(alice.public_key(), b"top secret")
    with pytest.raises(SealError):
        open_sealed(bob, blob)


def test_truncated_sealed_blob_is_rejected():
    private = HybridPrivateKey.generate()
    blob = seal(private.public_key(), b"top secret")
    with pytest.raises(SealError):
        open_sealed(private, blob[:20])
