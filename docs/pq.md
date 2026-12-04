# Post-quantum signatures: stateful hash-based (LMS, HSS, XMSS, XMSS^MT)

OneCrypto implements the two stateful hash-based signature families approved for firmware and software signing by NIST SP 800-208 and
named in CNSA 2.0, in managed code on every platform (SHA-256 and SHA-512 from the platform, SHAKE from the library's own Keccak). The
code is in `RecursiveAI.OneCrypto.Primitives`; X.509 and CMS wiring sits above it.

## What is implemented

| Scheme | Specification | Parameter sets |
|---|---|---|
| LM-OTS, LMS | RFC 8554 sections 4 and 5 | RFC 8554: SHA-256 with n = 32, w = 1, 2, 4, 8, h = 5, 10, 15, 20, 25. NIST SP 800-208 section 4: SHA-256/192 (n = 24), SHAKE256/256 (n = 32), SHAKE256/192 (n = 24), same w and h. Type codes 1 to 16 (LM-OTS) and 5 to 24 (LMS). |
| HSS | RFC 8554 section 6 | one to eight LMS levels; verification takes any mix of registered sets, signing requires one hash and node size across the levels and heights adding up to at most 63 |
| WOTS+, XMSS | RFC 8391 sections 3 and 4.1 | SP 800-208 sets: SHA2-256 (`Sha2H{10,16,20}N256`), SHA2-192, SHAKE256/256, SHAKE256/192. The RFC 8391 sets with SHA-512, SHAKE128 and SHAKE256 with 512-bit output are also implemented (SP 800-208 does not approve them). Codes 1 to 21. |
| XMSS^MT | RFC 8391 section 4.2 | the 8 (h, d) shapes of each hash family, codes 1 to 56 |

Verification works everywhere, for every set, on public data (variable time). Key generation and signing work for every set; the
time they take grows with 2^h (XMSS) or 2^(h/d) (XMSS^MT) leaf computations, so a key with a 20-level tree takes minutes to hours to create.

Public types: `Lms`, `Hss`, `Xmss`, `XmssMt` (sizes and `Verify`), `LmsPrivateKey`, `HssPrivateKey`, `XmssPrivateKey`,
`XmssMtPrivateKey` (generate, from seed, sign, remaining count, export and import), and the state types below. The names do not
collide with the platform's `MLDsa`/`SlhDsa` types.

## Key forms

- **LMS/HSS public key** is the RFC 8554 encoding: for HSS the level count followed by the root tree's `lms type || LM-OTS type || I || T[1]`;
  `LmsPrivateKey.PublicKey` is the same without the level count. Signatures are RFC 8554 sections 5.4 and 6.2 byte for byte.
- **XMSS and XMSS^MT public key** is `OID || root || SEED` (RFC 8391 sections 4.1.7 and 4.2.2), the signature `idx || r || ...` with a
  4-byte index for XMSS and `ceil(h / 8)` bytes for XMSS^MT.
- **Private keys** hold a seed (LMS: SEED and I, XMSS: S_XMSS, SK_PRF and SEED) in a pinned buffer that is zeroed on dispose. Every WOTS+
  and LM-OTS secret element derives from the seed and its position (RFC 8554 appendix A and SP 800-208 algorithm 10', which gives
  `PRFkeygen(S_XMSS, SEED || ADRS)`), and the seeds and identifiers of the lower trees of an HSS key derive from the master seed and the
  tree's position. The only changing state is therefore the leaf counter.
- `Export` writes version, parameter sets, seeds, the counter, the public key and an 8-byte check value; `Import` verifies the check
  value, and the first signature rebuilds the root tree and fails if its root is not the stored public key. The bytes are secret.
  Importing moves the store's counter forward to the exported value and never back.

## State: a leaf is never used twice

NIST SP 800-208 section 8.1 requires the incremented leaf index to be stored in nonvolatile storage before a signature is exported, and
section 9.1 explains why a plain buffered file write is not enough. `ISignatureStateStore` is that contract:

- `Reserve(capacity, requested, out first)` durably reserves up to `requested` leaves and returns how many it reserved (0 = exhausted).
  A key calls it before it computes anything with a leaf. A crash after the reservation loses leaves and never repeats one.
- `InMemorySignatureStateStore` is for tests and process-lifetime keys. `FileSignatureStateStore` keeps two checksummed 32-byte records
  (sequence, counter, capacity); a reservation overwrites the older record and flushes to the device before returning, so a write torn by
  a crash can damage only the record being written. The file is opened exclusively for every operation, so threads, key objects and
  processes sharing it never receive the same leaf. If neither record is valid the store reports `SignatureStateException`; it never
  restarts at zero. A store records the key's capacity and refuses another.
- `reservationSize` greater than 1 reserves a batch (fewer writes, up to batch - 1 leaves lost per crash).
- `RemainingSignatures` is capacity minus the durable counter plus unused reserved leaves. At zero, signing throws
  `SignatureStateExhaustedException` and signs nothing.
- The signature on the root of each lower HSS or XMSS^MT tree is deterministic (the RFC 8554 appendix A randomiser; XMSS has no
  randomiser there), so it is made once and kept; after a restart it is made again with the same bytes (SP 800-208 section 8.1, footnote 9, asks that
  it be made once, which a key held in one process does).

Limits of the guarantee: it is as strong as the file system's honouring of a flush; the directory entry of a new state file is not flushed
separately (create it before the key is used); copying a state file or restoring a backup, or a store on a file system without exclusive-open
semantics, voids it. Exporting a private key is what SP 800-208 forbids for a validated module; `Export` exists for applications that own that risk.

## Verification semantics

Lengths, type codes and the leaf index are checked before any hashing, and every failure is a `false`, never an exception. An LM-OTS set
must match its tree's hash and node size (SP 800-208 section 4). HSS requires the signature's level count to equal the public key's and
checks each tree's signature on the next tree's public key. XMSS rejects an index at or above 2^h.

## Constant time

The secrets are the seeds. They only feed hash inputs; no branch, loop bound or index depends on them. Chain lengths come from the message
digest (public), and verification handles public data only. Timing evidence: see [timing.md](timing.md), "Stateful hash-based signatures".
The claim is limited to the targets listed there (LM-OTS signing and key generation, WOTS+ signing and key generation, LMS key generation
from a seed); it does not cover the platform's SHA-2 or the library's Keccak beyond what those targets exercise.

## Interoperability

LMS/HSS and XMSS agree with Botan 3.10.0 in both directions for every set Botan offers (see [conformance.md](conformance.md)); the
SHA-256/192 LMS sets and all XMSS^MT sets have no second implementation available and stand on the ACVP vectors and on code shared with
the verified paths.

XMSS^MT has no external oracle: Botan 3.10.0 offers XMSS and HSS/LMS only, so the XMSS^MT parameter sets are tested against
themselves (sign, verify, tamper and mutation runs) and share the WOTS+, L-tree and single-tree code that Botan does verify. OpenSSL 3.5.9
and 3.6.2 offer no LMS (and no XMSS), so they are not oracles for any set in this section; the OpenSSL two-way runs elsewhere in
this document cover the lattice and hash-based algorithms OpenSSL has.

## Speed

The per-call cost of the platform's SHA-256 is the floor for the SHA-256 sets: every chain step is one call on a 55-byte input. On a
Ryzen 9 7950X3D (Linux, .NET 10.0.15) one `SHA256.HashData` call takes about 385 ns whatever the input size up to two blocks; on an Apple M2
(.NET 10.0.14) 110 to 140 ns on a 32 to 119 byte input. LMS key generation with SHA-256, n=32, h=5, w=8 makes about 278,600 such calls, so
the 108.7 ms it takes on x64 is within about 1.5% of the calls alone, and the code around them is not where the time goes.
