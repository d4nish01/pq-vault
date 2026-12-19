# Design notes

What this service protects, what it does not, and why the pieces are shaped the way they are.

## Assets

1. **Stored secrets** (database passwords, API keys, tokens) and their availability.
2. **The vault password** and the master key it unlocks.
3. **Token signing keys**: whoever holds them can mint a token for any subject.
4. **Token integrity**: a token says "this caller is this subject with these scopes".
5. **The audit trail**: a record of what was read, written and revoked.

## Adversary

- **Offline attacker with the database file.** Reads the SQLite file, no password. Should get
  no plaintext, no master key, and should not be able to tell whether a secret changed by one
  byte.
- **Attacker with a stolen token.** Should be limited to the token's scope and lifetime, and
  the owner should be able to revoke it.
- **Attacker who can tamper with the database.** Should not be able to swap ciphertexts
  between secrets, roll a secret back to an older version, or edit the audit log silently.
- **Harvest-now-decrypt-later.** Traffic and key material captured today should stay secret
  once a cryptographically relevant quantum computer exists. This is the reason for the
  post-quantum halves.
- **A compromised client credential.** Should get only the scopes registered for that client.

Out of scope: a local attacker with root while the vault is unlocked, a compromised build, and
a compromised machine at the token issuer.

## What is protected, and by what

| Threat | Mechanism |
| --- | --- |
| Database theft | Argon2id (64 MiB, 3 passes) over the password, AES-256-GCM over the master key, per-secret HKDF keys |
| Ciphertext swapping between secrets | Secret name and version are the AEAD associated data and part of the HKDF info |
| Rollback to an older version | Version is part of both the key derivation and the AAD |
| Silent audit edits | Hash chain over `prev_hash`, timestamp, action, name and actor |
| Token forgery | Ed25519 **and** ML-DSA-65 signatures over the same signing input |
| Signature confusion across protocols | Domain-separated message prefix in both halves |
| Stolen token replay after revocation | `jti` revocation list consulted on every verify |
| Old tokens breaking on rotation | Retired keys stay in the JWKS until their overlap expires |
| Delegation escalation | Child scope must be a subset; child expiry capped at the parent's |
| Secret moved between vaults in the clear | Hybrid KEM sealing, with the name inside an authenticated envelope |
| Harvest-now-decrypt-later on key establishment | X25519 + ML-KEM-768 combiner |

## Decisions

**Hybrid, not post-quantum only.** A new lattice scheme could fail for reasons nobody has
found yet; X25519 could fall to a quantum adversary. Requiring both signatures means a forger
has to break both. The cost is a 3.4 KB signature and roughly 1.3x the signing time.

**The KEM is not used at rest.** AES-256 with a random key is already believed to resist a
quantum adversary: Grover gives at most a square-root speedup, leaving 128 bits of margin. A
KEM around the data key would add a code path without adding security. The KEM is used where
key establishment genuinely happens: exporting a secret to another party, and accepting a
sealed secret over the network.

**Client secrets are HMACed, passwords are Argon2id.** Argon2id exists to make guessing
low-entropy human passwords expensive. A client secret is 32 random bytes; running a 64 MiB
KDF on every API call would cost ~50 ms and buy nothing. The password that unlocks the vault
is human, so it gets Argon2id.

**One key id per half.** An ML-DSA key id and an Ed25519 key id are separate, content-addressed
values, and the token header names both. A verifier that only implements RFC 9964 finds the
key it understands; the binding between the two halves is checked by comparing `ed_kid`.

**Revocation is per token, not per delegation chain.** Revoking a parent does not invalidate a
child that was already issued. That is a deliberate trade: it keeps verification a single
lookup, at the price of a stolen child staying valid until it expires. If a whole chain has to
die at once, the delegation should carry a shorter lifetime, or the parent's subject should be
blocked at the authorization layer.

**Rotation overlap, then deletion.** A retired key stays published for `key_overlap` seconds
(an hour by default) and is then deleted from both the JWKS and the store. Deleting a key is
what makes a stolen-key window finite; keeping it forever would mean an old compromise stays
useful.

## Where the hybrid can still fail

Combining two algorithms does not give the sum of their security if both halves share a cause
of failure. The assumption-cut-set view (ePrint 2026/3352) is the useful lens, and for this
service the shared causes are:

- **The random number generator.** Both halves draw from the same source. A predictable RNG
  breaks ML-KEM key generation and X25519 ephemerals together, and also the AEAD nonces. This
  is the single highest-value thing to get right, and it is why the code takes randomness from
  the OS through `cryptography` rather than from anything local.
- **The implementation.** One library, one memory-safety bug surface, one build. A bug in the
  shared code path is not mitigated by having two algorithms.
- **The message being signed.** If the verifier accepts a token whose claims it does not
  check, the strength of the signature is irrelevant. Claim validation is part of the security
  boundary, not an afterthought.
- **Key management.** Two signatures over a key an attacker can replace is one compromised
  key. The JWKS is the trust root, and it is served by the same process that mints tokens.

None of these are solved by more algorithms. They are why the tests concentrate on binding,
tampering and claim checks rather than on primitive correctness.

## Known gaps

- No HSM, TPM or OS keystore. The master key and the signing keys are in process memory.
- No constant-time discipline beyond the library's own. Comparisons that matter use
  `hmac.compare_digest`.
- No rate limiting, account lockout, or request size limits; a deployment needs both, plus TLS.
- Revocation is local. A signed status list that a third party can fetch and cache is the
  natural next step.
- Delegation implements scope and lifetime attenuation and an `act` chain, not the full
  mandate model with caveats and obligations from AuTHENA (ePrint 2026/3349).
- No formal analysis of the combiner: it follows the CK construction and the transcript
  binding rules, but this codebase is not a proof.
