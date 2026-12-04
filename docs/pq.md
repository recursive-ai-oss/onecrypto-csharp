# Post-quantum primitives

OneCrypto implements the post-quantum algorithms itself, so a signature or key means the same thing on every platform and the
tests run everywhere. This page describes each one; the measured evidence is in [conformance.md](conformance.md).

## SLH-DSA (FIPS 205)

`RecursiveAI.OneCrypto.Primitives`: `SlhDsaScheme` (static span one-shots), `SlhDsaPrivateKey`, `SlhDsaPublicKey`,
`SlhDsaVariant` (the twelve parameter sets) and `SlhDsaPreHash` (the HashSLH-DSA functions). The names avoid the platform's
`SlhDsa` and `SlhDsaAlgorithm`, and the parameter-set types of other libraries, so imports can sit side by side.

### What is implemented

- **All twelve parameter sets** of FIPS 205 Table 2: SLH-DSA-SHA2 and SLH-DSA-SHAKE at 128, 192 and 256 bits, each in the small
  ("s") and fast ("f") form. Sizes follow the table: public key 2n bytes (32, 48, 64), private key 4n (64, 96, 128),
  signatures from 7,856 bytes (128s) to 49,856 (256f).
- **The building blocks of sections 4 to 8**: the address structure (ADRS, and the 22-byte compressed form the SHA-2 sets
  use), WOTS+, the XMSS tree, the hypertree and FORS, written as the standard describes them; the internal algorithms of section
  9 (key generation from three seeds, sign, verify) and the external interface of section 10: pure signing and verification
  with a context string, and HashSLH-DSA.
- **SHA-2 sets** (section 11.2): the platform's SHA-256, SHA-512 and HMAC. The category 1 sets (n = 16) use SHA-256 everywhere;
  the category 3 and 5 sets use SHA-256 for F and PRF and SHA-512 for H, T_l, PRF_msg (HMAC) and H_msg (MGF1). The platform has
  no way to resume a hash from a stored state, so each tweakable hash hashes the 64 or 128-byte padded seed block again.
- **SHAKE sets** (section 10): SHAKE256 from OneCrypto's own Keccak.
- **Signing is hedged by default**: each signature takes n fresh bytes from `RandomNumberGenerator`. `deterministic: true` uses
  PK.seed instead, which section 10.2.1 allows; `SlhDsaScheme.TrySignWithRandomizer` takes the n bytes from the caller for
  reproducible tests. Verification does not care which was used.
- **Context** of 0 to 255 bytes, bound into the signed message. A longer context raises `ArgumentException` when signing and
  fails verification.
- **HashSLH-DSA** with SHA-256, SHA-384, SHA-512, SHA3-224/256/384/512, SHAKE128 (256-bit output) and SHAKE256 (512-bit output),
  each bound to its OID so that the pure form and each pre-hash form are separate signature domains. SHA-224, SHA-512/224 and
  SHA-512/256 are also accepted, through `TrySignHash` and `VerifyHash` with a digest the caller computed: the platform has none of
  the three and OneCrypto does not ship a second SHA-2. The message forms for those three raise `AlgorithmNotSupportedException`.

### Key forms

| Form | Content | API |
|---|---|---|
| seeds | SK.seed ‖ SK.prf ‖ PK.seed (3n bytes) | `SlhDsaPrivateKey.FromSeed`, `ExportSeed` |
| private key | SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root (4n bytes) | `FromPrivateKey`, `ExportPrivateKey` |
| public key | PK.seed ‖ PK.root (2n bytes) | `SlhDsaPublicKey.FromBytes`, `Export`, `ToArray` |

`FromSeed` computes PK.root, which is one top-layer tree (about 1 to 7 ms for the "f" sets, 100 to 170 ms for the "s" sets on a desktop x64 core). `FromPrivateKey` recomputes it and refuses a key whose stored PK.root does not match its seeds
(`CryptographicException`). Secret bytes live in a pinned buffer zeroed on `Dispose`; a garbage-collected runtime cannot promise
that no other copy exists.

### Limits and failure behaviour

- Wrong key, seed or digest lengths raise `ArgumentException` on the signing side; verification returns false for a wrong public
  key length, signature length or digest length.
- Signing returns false, writing nothing, when the destination is shorter than the signature.
- The span path allocates nothing, except that a message over 1 KiB is concatenated into a pooled array for the two SHA-2
  message hashes (once per signature or verification).
- Verification is a bool at this layer; reports belong to the layers above.

### Timing claim

See [conformance.md](conformance.md#post-quantum-signatures-slh-dsa) for the numbers. By design there is no secret-dependent branch,
loop bound or array index: SK.seed and SK.prf only ever enter hash inputs, and which hashes run depends on the public message
digest. The tree a signature uses is chosen by H_msg over R = PRF_msg(SK.prf, …), so it depends on SK.prf through a hash output
that the signature publishes; the targets measure SK.seed and SK.prf separately for that reason. The platform's SHA-2 and
HMAC are inside the measured calls.

### Tests

ACVP key generation, signature generation (both interfaces, hedged and deterministic, pure and pre-hash) and signature verification
for every set; signatures exchanged both ways with OpenSSL 3.5 and with the platform's SLH-DSA where the machine has it. The
vectors are fetched by `tools/fetch-acvp-slhdsa.sh`.
