"""pq-vault: a hybrid post-quantum secret vault and token service.

Crypto core:  X25519 + ML-KEM-768 hybrid KEM (RFC 10024 group, CK-style combiner)
Signatures:   Ed25519 + ML-DSA-65 hybrid, ML-DSA-65 JWKs per RFC 9964 (AKP)
At rest:      AES-256-GCM with per-secret keys derived from a master key
Master key:   Argon2id (RFC 9106) wrapped with AES-256-GCM
"""

__version__ = "0.1.0"
