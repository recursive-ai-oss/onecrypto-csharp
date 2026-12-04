# Post-quantum primitives

OneCrypto carries its own implementations of the NIST post-quantum algorithms, in managed code on top of its own Keccak, so that every platform (Windows, Linux with any OpenSSL, macOS, mobile, the browser) gives the same results and the same tests run everywhere. They never call the platform's ML-KEM, ML-DSA or SLH-DSA; the platform types are used only as comparison oracles in the tests.

## ML-KEM (FIPS 203)

`RecursiveAI.OneCrypto.Primitives.MlKemFips203` (span one-shots), `MlKemEncapsulationKey` and `MlKemDecapsulationKey` (key objects), `MlKemSet` (the parameter set). The names differ from the platform's `MLKem` and `MLKemAlgorithm` so both can be imported together.

### What is implemented

All of FIPS 203's algorithms for ML-KEM-512, ML-KEM-768 and ML-KEM-1024:

| Section | Algorithm | Where |
|---|---|---|
| 4.2.1 | Compress, Decompress, ByteEncode, ByteDecode | `MlKemCore` |
| 4.3 | NTT, inverse NTT, base-case multiplication | `MlKemCore` |
| 4.2.2 | SampleNTT (rejection sampling from SHAKE128), SamplePolyCBD | `MlKemCore` |
| 5 | K-PKE key generation, encryption, decryption | `MlKemCore` |
| 6.1 to 6.3 | KeyGen_internal (from the seed d and z), Encaps_internal (with a supplied message m), Decaps_internal | `MlKemFips203.TryDeriveKeyPair`, `TryEncapsulateDerandomized`, `TryDecapsulate` |
| 7.1 to 7.3 | KeyGen with random d and z, Encaps with random m, Decaps | `TryGenerateKeyPair`, `TryEncapsulate`, and the key objects |

| Set | Encapsulation key | Expanded decapsulation key | Ciphertext | Shared secret |
|---|---|---|---|---|
| ML-KEM-512 | 800 | 1632 | 768 | 32 |
| ML-KEM-768 | 1184 | 2400 | 1088 | 32 |
| ML-KEM-1024 | 1568 | 3168 | 1568 | 32 |

### Key forms and input checks

- The canonical private key is the 64-byte seed d || z (`MlKemDecapsulationKey.FromSeed`, `Generate`, `ExportSeed`). The expanded key (dkPKE || ek || H(ek) || z) is accepted as well (`FromExpanded`, `ExportExpanded`); a key imported that way has no seed (`HasSeed` is false).
- Section 7.2: an encapsulation key is checked for length and for the modulus check (every 12-bit coefficient below q = 3329) before it is used. `TryEncapsulate` returns false and `MlKemEncapsulationKey.FromBytes` throws when it fails.
- Section 7.3: an expanded decapsulation key is checked for length and for H(ek) equal to the stored hash. The embedded key is not modulus-checked by the span API, because the section does not ask for it (the reference vectors include keys whose embedded key was altered and expect a result); `MlKemDecapsulationKey.FromExpanded` does refuse an embedded key that fails the modulus check, since that key could not encapsulate. The ciphertext is checked for length only; any ciphertext of the right length decapsulates.
- Decapsulation never reports a forged ciphertext: it returns the implicit-rejection secret J(z || c), as section 6.3 says.
- Wrong lengths return false from `Try...` methods and raise `ArgumentException` from the key factories; an undefined `MlKemSet` raises `ArgumentOutOfRangeException`. Nothing is written to a destination when a check fails.

### Secret handling

- Seeds and expanded keys held by `MlKemDecapsulationKey` sit in pinned memory and are zeroed on `Dispose`. Working buffers on the stack that held secrets are zeroed before return.
- The private-key paths have no secret-dependent branch or index. Reductions modulo q are a multiply and a shift followed by a mask, never `%` or `/` on a value that depends on a secret, so the divider-latency leaks of the "KyberSlash" kind cannot arise. In particular Compress does not divide: with the numerator `n = (x << d) + 1664`, `floor(n / q)` is computed as `(n * 20642679) >> 36`, which equals integer division for every `n` up to 22,157,056; a test checks all of that range, and every Compress and Decompress input for every d the standard uses, against real division. Selection between the accepted secret and the implicit-rejection secret is a byte mask over a full comparison of the ciphertext with its re-encryption.
- The one data-dependent loop is the rejection sampling of the public matrix from the public seed rho (Algorithm 7). Its duration depends on rho, which is part of the encapsulation key, so the run time of key generation and of decapsulation depends on the key's public part, as it does in every implementation of the algorithm.
- The compiled form of `Decaps`, `KPkeDecrypt` and the sampling and arithmetic helpers was read for conditional jumps on data: the only ones are length checks and loop counters.

### Keccak

All hashing inside ML-KEM (SHA3-256, SHA3-512, SHAKE128, SHAKE256) uses the library's own Keccak (`Primitives/Fallback`) on every platform. `KeccakXof` is an incremental sponge (absorb in pieces, squeeze repeatedly). `Keccak4` runs four independent permutations at once: with AVX2 on 256-bit vectors, otherwise one after the other on the scalar permutation, with identical results; ML-KEM uses it to sample the matrix four entries at a time.

### Vectors and checks

- NIST ACVP: `ML-KEM-keyGen-FIPS203`, `ML-KEM-encapDecap-FIPS203` and its `-tr1` revision (decapsulation from seed and from expanded keys, encapsulation, encapsulation-key and decapsulation-key checks).
- Wycheproof: `mlkem_{512,768,1024}_{test,encaps_test,keygen_seed_test,semi_expanded_decaps_test}.json`.
- C2SP CCTV `ML-KEM/`: intermediate values, the modulus vectors (every invalid encapsulation key is rejected), the strcmp and unlucky-sampling vectors, and the accumulated runs (10,000 tests per set in the normal suite; one million per set with `ONECRYPTO_LONG=1`). The intermediate, unlucky-sampling and accumulated files of the pinned CCTV commit were generated with the draft standard's key generation, which hashes d without the parameter byte k; the tests reproduce that single difference through an internal switch and everything else is the final standard. The ACVP vectors and Wycheproof's key generation file use the final standard and pass with k appended.
- Differential: openssl 3.5 (`pkey`, `pkeyutl -encap/-decap`; keys derived from the same seed are identical, and each side decapsulates what the other encapsulates) and the platform's `MLKem` where the machine has it.
- `tools/fetch-pq-vectors.sh` fetches the ACVP and CCTV files at pinned commits into `$ONECRYPTO_VECTORS` (default `~/onecrypto/vectors`); nothing from them is committed.
- Timing: [timing.md](timing.md#ml-kem) and the claim in [conformance.md](conformance.md#constant-time).
