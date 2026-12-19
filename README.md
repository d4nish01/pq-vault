# pq-vault

A secret vault and a token service, both built around post-quantum cryptography.

Tokens are signed with **Ed25519 and ML-DSA-65** together, so a token is only accepted when
both signatures verify. Secrets are encrypted at rest in SQLite under a master key that a
password unlocks through **Argon2id**, and they can be exported to another vault by sealing
them with a **hybrid X25519 + ML-KEM-768** key encapsulation.

The point of the project is the join between the two halves: what the standards actually say
today (FIPS 203/204, RFC 9964 for ML-DSA in JOSE, RFC 10024 for the hybrid TLS group), where
the research says hybrid constructions break in practice, and what a small service looks like
when it takes that seriously.

## What works

- **Hybrid tokens.** Compact JWS carrying one Ed25519 signature and one ML-DSA-65 signature
  over the same signing input. Both must verify. A pure `ML-DSA-65` token is also issued, in
  the shape RFC 9964 registers.
- **JWKS with the right key types.** ML-DSA keys are published as `AKP` keys per RFC 9964
  (`pub` holds the raw public key); Ed25519 keys as `OKP` per RFC 8037. One key id per half,
  both named in the token header.
- **Key rotation.** A rotated-out key stays published for a configurable overlap so tokens
  issued just before the rotation keep verifying until they expire. After that it is pruned
  from the JWKS and deleted.
- **Revocation.** Per-token-id revocation with an expiry, so the list can be pruned.
- **Delegation.** A token can be exchanged for a narrower one: scope must be a subset, the
  child cannot outlive the parent, and the chain of who acted for whom is recorded in the
  standard `act` claim.
- **Vault.** Argon2id-unlocked, per-secret HKDF keys, AES-256-GCM with the name and version as
  associated data, a hash-chained audit log, and hybrid-KEM sealing for moving a secret
  between vaults or accepting one over the API as ciphertext.
- **Service.** FastAPI app with client credentials, scoped bearer auth, JWKS, rotation,
  revocation, audit and secret endpoints.

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt

export PQ_VAULT_PASSWORD='a long passphrase'
python -m pq_vault.cli init --db vault.db --client admin
# prints a client secret once; export it for the commands below
export CLIENT_SECRET='...'

python -m pq_vault.cli serve --db vault.db --port 8000
```

```bash
# a token
TOKEN=$(curl -s -X POST localhost:8000/v1/token \
  -H 'content-type: application/json' \
  -d "{\"client_id\":\"admin\",\"client_secret\":\"$CLIENT_SECRET\",\"scope\":\"secrets:read secrets:write secrets:list admin\"}" \
  | python -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')

# store and read a secret
curl -s -X PUT localhost:8000/v1/secrets/db/password \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"value":"hunter2","note":"demo"}'

curl -s localhost:8000/v1/secrets/db/password -H "authorization: Bearer $TOKEN"

# the published keys
curl -s localhost:8000/.well-known/jwks.json | python -m json.tool
```

The vault file is the only state. `python -m pq_vault.cli list --db vault.db` prints the
secret names and checks the audit chain.

## Design

### Tokens

A hybrid token is a compact JWS whose header names both halves:

```json
{"alg":"Ed25519+ML-DSA-65","typ":"JWT",
 "kid":"<ML-DSA-65 key id>","ed_kid":"<Ed25519 key id>"}
```

`kid` is the ML-DSA-65 key, so a verifier that only implements RFC 9964 can fetch that key
from the JWKS and check the post-quantum half on its own. The signature is the Ed25519
signature followed by the ML-DSA-65 signature; both cover the same `header.payload` string,
and verification requires both. There is no nesting, so neither half can be substituted for
the other and neither algorithm's verifier has to understand the other.

Both signatures are computed over a domain-separated message,
`b"pq-vault/v1 sig" || len(message) || message`, so a signature made here cannot be replayed
as a signature over a bare JWT signing input somewhere else.

Sizes are the real cost. An ML-DSA-65 signature is 3309 bytes and an Ed25519 signature is 64,
so a one-scope token is **4.9 KB** (4.7 KB for the pure ML-DSA variant). That does not fit a
4 KB cookie, which is why the service expects the `Authorization` header and short lifetimes.

### The hybrid KEM

`X25519` and `ML-KEM-768` are run side by side and their shared secrets are combined with
HKDF-SHA256 under a transcript hash:

```
ss = HKDF-SHA256(ikm  = ss_x25519 || ss_mlkem,
                 salt = SHA256(protocol || pk_x || pk_mlkem || ct_x || ct_mlkem || context),
                 info = "pq-vault/v1 hybrid-kem shared-secret" || context)
```

This is the CK construction that StarHunters (ePrint 2026/427) specifies and that the TLS 1.3
`X25519MLKEM768` group in RFC 10024 uses. Binding the full transcript means a ciphertext
cannot be moved to another key, another session, or another purpose. Failing closed matters as
much as the combiner: if either half fails, `KemError` is raised and no key is derived, which
is the class of bug catalogued in "Combining Securely Is Hard" (ePrint 2026/3182) along with
raw concatenation and missing transcript binding.

### The vault

```
password --Argon2id--> KEK --AES-256-GCM--> master key (32 random bytes, wrapped in the DB header)
master key --HKDF(info = secret name + version)--> per-secret key --AES-256-GCM--> secret
```

The name and version are passed as associated data, so a ciphertext copied onto another
secret, or rolled back to an earlier version, fails authentication instead of decrypting.
Every write and read appends to a hash-chained audit log; `verify_audit()` recomputes the
chain and reports tampering.

The hybrid KEM is deliberately **not** used to protect secrets at rest. AES-256 is already
considered safe against a quantum adversary (Grover halves the effective key length, leaving
128 bits), so a KEM there would add complexity and nothing else. It is used where key
establishment actually happens: `export_sealed` seals a secret to another vault's hybrid
public key, and the API accepts a sealed blob so a secret can reach the service as ciphertext.
Sealed blobs carry the secret's name inside an authenticated envelope, so a blob cannot be
relabelled on import.

### Rotation, revocation, delegation

Rotation marks the current key retired with a `not_after` timestamp and generates a new one.
Both stay in the JWKS until the overlap passes, which is what keeps in-flight tokens valid
across a rotation. Revocation is keyed on the token's `jti` and stores the expiry so entries
can be pruned; revoking a parent token does not revoke a child that was already issued, which
is intentional and documented in `docs/DESIGN.md`. Delegation enforces the two properties that
make attenuation meaningful: the child's scope is a subset of the parent's, and its lifetime
cannot exceed what is left of the parent's.

## Standards and papers

| Source | What this project takes from it |
| --- | --- |
| [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) | ML-KEM-768 as the post-quantum half of the KEM |
| [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | ML-DSA-65 as the post-quantum half of the signature |
| [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html) | ML-DSA in JOSE: the `AKP` key type, `alg: ML-DSA-65`, `pub` as the raw key |
| [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.pdf) | The X25519MLKEM768 hybrid group, whose construction this combiner follows |
| [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html) | Argon2id parameters for the password KDF |
| [ePrint 2026/427](https://eprint.iacr.org/2026/427) | StarHunters: the CK hybrid KEM construction and its analysis |
| [ePrint 2026/3182](https://eprint.iacr.org/2026/3182) | "Combining Securely Is Hard": the implementation pitfalls the combiner and its tests are written against |
| [ePrint 2026/3352](https://eprint.iacr.org/2026/3352) | Assumption cut sets: why the hybrid halves can share a failure cause, which is what `docs/DESIGN.md` analyses |
| [ePrint 2026/3349](https://eprint.iacr.org/2026/3349) | AuTHENA: verifiable identity and delegation for agents, the model behind the `act` claim |

## What is standard, and what is not

Being explicit about this matters more than the feature list:

- `alg: "ML-DSA-65"` tokens and the `AKP` JWKs follow RFC 9964 directly.
- `alg: "Ed25519+ML-DSA-65"` is **not** a registered JOSE algorithm. There is no standard
  hybrid JWS algorithm yet, so this is a local definition: both signatures concatenated, both
  required, and the `ed_kid` header parameter names the classical key. A peer that does not
  know the name will reject the token, which is the correct failure.
- The combiner follows the CK construction, but the protocol label, the transcript layout and
  the context binding are this project's choices, not a wire standard.
- Nothing here is FIPS validated. The library implements the algorithms; the module boundary
  is not a validated cryptographic module.

## Performance

Measured on this machine, single threaded, `python bench/bench.py`:

```
python 3.10.12 on Linux x86_64, 1 vCPU
operation                          ops/sec    ms/op
Ed25519 sign                        29,615    0.034
Ed25519 verify                       9,159    0.109
ML-DSA-65 sign                       4,703    0.213
ML-DSA-65 verify                    21,667    0.046
Hybrid sign (Ed + ML-DSA)            3,958    0.253
Hybrid verify (both halves)          6,349    0.158
ML-KEM-768 encapsulate              42,292    0.024
ML-KEM-768 decapsulate              27,719    0.036
Hybrid encapsulate                   6,322    0.158
Hybrid decapsulate                   8,979    0.111
Hybrid seal (KEM + AES-GCM)          5,916    0.169
Hybrid open                          8,431    0.119
Token issue (hybrid JWT)             3,184    0.314
Token verify (hybrid JWT)            4,380    0.228
Vault put                            2,996    0.334
Vault get                            3,183    0.314
```

Two things worth reading off it. ML-DSA-65 verification is cheap (21k/s) while signing is the
expensive half (4.7k/s), so issuing tokens costs more than checking them, which suits a
service that issues a few and verifies many. And the hybrid KEM is about six times slower than
plain ML-KEM-768, because it also does an X25519 exchange and an HKDF; still ~0.16 ms, which is
nothing next to a network round trip.

One vCPU here, so treat these as relative numbers. The ARM/x86 split matters in practice: the
multi-layer bottleneck analysis in the literature finds ML-DSA and ML-KEM are several times
slower on ARM cores, and for this service the token size, not the CPU, is the number that
changes a design.

## Tests

```bash
python -m pytest
```

77 tests. The crypto tests cover round trips, ciphertext and signature tampering, a low-order
X25519 public key, AAD and name binding, and stripping either signature half. The token tests
cover expiry, audience, scope, unknown key ids, revocation, rotation overlap, pruning, and
delegation that tries to widen scope or outlive its parent. The vault tests cover the wrong
password, plaintext never reaching the file, a ciphertext moved between secret names, audit
chain tampering, and sealing between two vaults. The API tests drive the real app with
`TestClient`: client credentials, scope enforcement, sealed ingest, revocation, rotation and
the audit endpoint.

## API

| Method | Path | Scope | Purpose |
| --- | --- | --- | --- |
| POST | `/v1/token` | client credentials | issue a hybrid token |
| POST | `/v1/token/delegate` | bearer | issue a narrower token for a subject |
| POST | `/v1/token/revoke` | admin | revoke a token or a jti |
| GET | `/v1/token/revocations` | admin | list revocations |
| GET | `/.well-known/jwks.json` | none | published verification keys |
| GET | `/v1/vault/public-key` | none | the vault's hybrid KEM public key |
| GET | `/v1/secrets` | `secrets:list` | names, versions, notes |
| PUT | `/v1/secrets/{name}` | `secrets:write` | store plaintext or a sealed blob |
| GET | `/v1/secrets/{name}` | `secrets:read` | read a secret |
| DELETE | `/v1/secrets/{name}` | `secrets:write` | delete a secret |
| POST | `/v1/secrets/export` | `secrets:read` | seal a secret to a recipient key |
| POST | `/v1/admin/rotate` | `admin` | rotate signing keys |
| GET | `/v1/audit` | `admin` | audit entries and chain status |

## Layout

```
pq_vault/
  hybrid_kem.py   X25519 + ML-KEM-768: combiner, seal, open
  hybrid_sig.py   Ed25519 + ML-DSA-65: sign, verify, domain separation
  keys.py         signing keys, key ids, rotation and pruning
  tokens.py       JWT issue, verify, delegate, revoke
  vault.py        SQLite vault, master key, audit chain, sealing
  auth.py         client credentials
  api.py          FastAPI app
  cli.py          init, put, get, list, serve
  jwk.py          OKP and AKP encodings
  kdf.py          HKDF-SHA256, Argon2id
tests/            77 tests
bench/bench.py    the numbers above
docs/DESIGN.md    threat model, decisions, known gaps
```

## Limitations

- Single node, single writer, SQLite. The vault is a library plus a small service, not a
  replicated cluster.
- No HSM or OS keystore: the master key lives in process memory once unlocked.
- No rate limiting, no lockout, no TLS termination. Run it behind a proxy.
- Side channels are left to the `cryptography` library's implementations; nothing here is
  constant-time by construction.
- Revocation is a local list, not a signed status list a third party can fetch.
- Delegation covers scope and lifetime, not a full mandate model with caveats and obligations
  as AuTHENA describes; that is the next step, together with a linter for the KEM-combining
  rules from ePrint 2026/3182.
