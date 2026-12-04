# Post-quantum primitives

Normative notes for the post-quantum primitives in `RecursiveAI.OneCrypto.Primitives`. They are the library's own managed
implementations, used on every platform; they never call the platform's ML-KEM, ML-DSA or SLH-DSA, so results are identical
everywhere and run in the browser. SHAKE comes from the library's own Keccak.

## ML-DSA (FIPS 204)

### What is implemented

| Part | Spec | Notes |
|---|---|---|
| ML-DSA-44, -65, -87 | FIPS 204 Table 1 | public key 1312 / 1952 / 2592 bytes, expanded signing key 2560 / 4032 / 4896, signature 2420 / 3309 / 4627 |
| KeyGen from the 32-byte seed | Algorithm 1 and 6 | the seed is the canonical private key |
| Sign, hedged (default) and deterministic | Algorithm 2 and 7 | deterministic is the all-zero 32 bytes of randomness (`MlDsaScheme.DeterministicRandomness`) |
| Verify | Algorithm 3 and 8 | |
| Context string | section 5.2 | 0 to 255 bytes, empty by default |
| HashML-DSA | Algorithm 4 and 5 | SHA-256/384/512, SHA3-224/256/384/512, SHAKE128 (32-byte output), SHAKE256 (64-byte output) computed by the library; SHA-224, SHA-512/224 and SHA-512/256 through the digest overloads (nothing in the platform offers those hashes) |
| External mu | section 6 | `ComputeMu`, `TrySignMu`, `VerifyMu`; for two-phase signing and HSM flows |
| Internal interface | Algorithm 6, 7, 8 | internal to the assembly; used by the ACVP runner |

API: `MlDsaScheme` (size constants and span one-shots over the expanded key), `MlDsaPrivateKey` (pinned buffer, zeroed on
`Dispose`), `MlDsaPublicKey` (immutable). The names are chosen not to collide with the platform's `MLDsa` and `MLDsaAlgorithm`.
`TrySign*` returns false for a short destination, throws `ArgumentException` for a wrong length or a context over 255 bytes and
`CryptographicException` if no attempt succeeds within 1000 attempts (probability far below 2^-100). `Verify*` returns false
for every malformed input.

### Key forms

A key made from a seed (`FromSeed`, `Generate`) exports both the seed and the expanded key. `FromExpanded` imports the expanded
form and checks it: every stored secret coefficient is in [-eta, eta], t = A s1 + s2 splits into the stored t0, and the stored
tr is the hash of the public key those values give. A key imported this way has no seed (`HasSeed` is false). The static
`MlDsaScheme.TrySign` uses an expanded key as given, without the check.

### Verification

Verification refuses: a wrong key or signature length, a context over 255 bytes, a z with infinity norm not below gamma1 - beta,
and a hint encoding that is not canonical (a row end below the previous one or above omega, positions not strictly increasing
within a row, a non-zero unused slot), then compares the commitment hash. It uses only public data and makes no timing claim.

### Timing

No secret-dependent branch or table index in key generation or in one signing attempt: secrets meet integer arithmetic, masks and
fixed-length loops (Montgomery multiplication, NTT, Decompose and MakeHint by multiplication and masks, norm checks accumulated
into one flag). Two things depend on data by design and are not claimed:

- the number of signing attempts (Fiat-Shamir with aborts; FIPS 204 accepts that it reveals only discarded candidates), and
- the number of half-bytes read when sampling s1 and s2 from the seed (rejection sampling, Algorithm 31).

Every attempt computes all of its checks whatever the outcome, so its work does not depend on whether it will be accepted. The
timing targets (`ML-DSA-xx/keygen-seed`, `ML-DSA-xx/sign-attempt-key`, each with an A/A control) hold both counts equal between the
two classes: the random class draws seeds that read as many half-bytes as the fixed seed, and the signing target runs exactly one
attempt. Results: [timing.md](timing.md).

### Tests

NIST ACVP (key generation, signature generation in both revisions, signature verification: every group of pure, pre-hash,
internal and external-mu, deterministic and hedged), Wycheproof (`mldsa_{44,65,87}_{verify,sign_seed,sign_noseed}_test`),
the C2SP accumulated tests (100 and 10,000 iterations) and the exhaustive field-operation digest, a check of Decompose and
UseHint against the standard's formulas for every residue, and two-way runs with OpenSSL 3.5 and the platform's own ML-DSA.
Counts: [conformance.md](conformance.md).
