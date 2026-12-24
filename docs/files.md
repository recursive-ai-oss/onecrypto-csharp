# File formats: age, minisign and signify, SSHSIG, Sigstore

Behaviour of the `RecursiveAI.OneCrypto.Files` package. It needs only the core package and has no network code: Sigstore verification takes a trusted root the caller supplies.

The one-call entry points are the static classes `Age`, `Ssh`, `Minisign` (minisign and signify) and `Sigstore`; every layer under them is public (`AgeFile`, `AgeHeader`, `AgeRecipient`/`AgeIdentity`, `MinisignVerifier`, `SshSigner`/`SshSigVerifier`/`SshAllowedSigners`, `SigstoreBundle`/`SigstoreTrustedRoot`/`SigstoreVerifier`).

## age v1

Format: the C2SP `age` specification (header, stanzas, header MAC, STREAM payload in 64 KiB chunks, armor).

| Recipient | Written | Read | Notes |
|---|---|---|---|
| `X25519` (`age1…`) | yes | yes | |
| `scrypt` passphrase | yes | yes | Must be the only recipient. Writing uses work factor 18; reading refuses a work factor above the identity's `maxWorkFactor` (default 22) with `AgeError.LimitExceeded` |
| `mlkem768x25519` (`age1pq1…`, X-Wing, HPKE suite 0x647a) | yes | yes | The hybrid recipient of the specification on the library's own ML-KEM-768 and X25519. Hybrid and classical recipients are not mixed in one file (the specification says they should not be): `AgeFile` refuses to write such a file |
| `ssh-ed25519` | yes | yes | Tweaked key exchange per the specification |
| `ssh-rsa` | yes | **no** | Encryption works (RSA-OAEP, SHA-256, the specification's label). Decrypting raises `AlgorithmNotSupportedException`: the platform's RSA has no OAEP label and the library never does an RSA private-key operation in managed code |

- **New identities are post-quantum hybrid by default.** `Age.GenerateIdentity()` makes an `AGE-SECRET-KEY-PQ-1…` identity; age 1.3 and later and rage 0.13 read the file. `Age.GenerateClassicalIdentity()` makes an X25519 identity for older readers.
- **Fails closed.** The header MAC is checked before any payload byte is processed. The payload stream releases a chunk only after its tag verified, and reports an error if the final chunk is missing, short, empty when it is not the only chunk, or followed by more data. A decrypt stream never returns unauthenticated plaintext.
- **Streaming.** Encryption and decryption run in constant memory (one chunk), through `Stream` (`AgeFile.CreateEncryptStream`, `OpenDecryptStream`) and sync, async and span one-shots. The header is read synchronously even in the async twins (it is at most 1 MiB).
- **Limits (on by default).** Header 1 MiB, 1,024 stanzas, a line 1 MiB; the scrypt work factor as above; typed `AgeException` with `AgeError` for every refusal, and `TryDecrypt` for callers who want no exception.
- **Strictness.** Base64 must be canonical and unpadded, Bech32 is accepted in one case only, armor lines are exactly 64 columns, and the header is parsed over the received bytes, so the MAC covers what was sent.
- **Unknown stanzas and grease.** Stanzas of a type no supplied identity handles are skipped; the file fails only if no identity opens a stanza.

## minisign and signify

- **minisign.** Public keys (`RW…`), key files and signature files; signatures are pre-hashed (`ED`, BLAKE2b-512) by default. Legacy (non-prehashed `Ed`) signatures are refused (`MinisignStatus.LegacyNotAllowed`) unless `MinisignVerifier.Verify` is given `allowLegacy: true`, which reads the whole message into memory. The trusted comment is signed with the signature (a "global signature") and returned in the report. Secret key files can be protected with scrypt (`Minisign.GenerateKeyPair(passphrase)`; an empty passphrase writes the unprotected form, whose checksum field is zero). `MinisignVerifier` returns a `MinisignVerification` (status, prehashed flag, trusted comment, reason); a wrong signature is reported, not thrown. Streams verify in constant memory.
- **signify.** The OpenBSD file format: public key, secret key (bcrypt-pbkdf, protected or not), detached signature and the embedded-message form. `SignifyVerifier` reports like the minisign one.
- **Limits.** The scrypt or bcrypt-pbkdf cost an untrusted secret-key file may demand is bounded by `KdfLimits` (default) and refused with `LimitExceeded` before allocation.

## SSHSIG

Format: OpenSSH `PROTOCOL.sshsig`; allowed-signers files as `ssh-keygen(1)` describes.

- **Signing:** any `ISigningKey` of the Ed25519, ECDSA (P-256/384/521) or RSA kind; RSA signs `rsa-sha2-512`. The default hash is SHA-512; SHA-256 is available. The result is the armored `-----BEGIN SSH SIGNATURE-----` block (76 columns) that `ssh-keygen -Y verify` reads. `Ssh.Sign` takes an OpenSSH private key file (with its passphrase).
- **Reading:** a signature with an empty namespace is a parse error (`PROTOCOL.sshsig`). In an allowed-signers option value `\"` is a quote and does not end the value; the principals field has no escape.
- **Verifying:** `SshSigVerifier.VerifyCryptography` checks the signature and the namespace; `SshAllowedSigners.Verify` also finds the principal: the identity must match one of the entry's principal patterns (`*` and `?` wildcards, `!` negation), the namespace must be in the entry's `namespaces=`, and the time must lie in `valid-after`/`valid-before`. `FindPrincipals` lists every principal that matches the signer key.
- **Not supported:** `cert-authority` entries are read and never match; certificates as signers (`*-cert-v01@openssh.com`) are not accepted. `ssh-rsa` (SHA-1) signatures are refused.

## Sigstore bundle verification

Formats: the Sigstore bundle (media types `…bundle+json;version=0.1`, `0.2` and `0.3`, both spellings) and trusted root (`trusted_root.json`) of `sigstore/protobuf-specs`; verification per the Sigstore client specification.

`Sigstore.Verify(bundleJson, artifact, identity, issuer, trustedRootJson)` runs every rule and returns a `SigstoreVerification` whose `Checks` list each rule with its result, reason and specification section. `SigstoreVerifier.Verify` takes `SigstorePolicy.ForIdentity` (a certificate identity and OIDC issuer) or `SigstorePolicy.ForKey` (a public key), and an optional `requireTransparencyLog` (default true). The rules:

1. **Signature** over the artifact (a message signature, or a DSSE envelope whose payload is checked through its pre-authentication encoding). A DSSE envelope must also be about the artifact: an in-toto statement (`application/vnd.in-toto+json`) has to list the artifact's digest among its subjects (`sha256` always; `sha384` and `sha512` when the artifact bytes are given), and any other payload type has to be the artifact itself. Without this, a valid envelope by the right signer would verify against any file. The rule reports as `artifact-digest`.
2. **Certificate** (identity bundles): the leaf chains to a Fulcio CA of the trusted root that was valid at the signing time; the extended key usage is code signing; the certificate carries the requested identity (subject alternative name) and issuer (Fulcio issuer extensions); the embedded SCT is checked against the trusted CT logs (RFC 6962 precertificate form).
3. **Signing time** from the evidence in the bundle, never from the clock: RFC 3161 time-stamp tokens verified against the trusted time-stamp authorities (the library's `TimeStampVerifier`), and the integrated time of a transparency-log entry that passed the checks below. With no verified time the check fails.
4. **Transparency log entries:** the signed entry timestamp (v1 logs), the Merkle inclusion proof against the checkpoint (signed note, key hint is the first four bytes of the log key id), the checkpoint signature against the trusted log key, and the entry's body against the bundle (hashedrekord 0.0.1 and `hashedRekordV002`, dsse 0.0.1 and `dsseV002`, intoto 0.0.2).
5. **Trusted root validity:** a key or authority without a start time is refused (a parse error); each one is used only inside its validity window.

Nothing is fetched. Obtaining a trusted root (TUF) is the caller's job; the package does not include a TUF client, and the conformance run below used the public root files as downloaded, without TUF verification. The OIDC sign flow is not implemented.

## Checks

| Check | Result |
|---|---|
| C2SP CCTV `age/testdata` at `50a8ecf2` (X25519, scrypt, hybrid, armor, STREAM, grease, malformed headers) | 147 run, 147 passed, 0 failed, 0 skipped |
| sigstore-conformance `bundle-verify` fixtures at `acb38c9e`, our own runner `tools/run-sigstore-conformance.sh` (the fixtures only; its harness is not used) | 70 cases, 70 passed. Production roots from the public TUF repository's CDN, unverified by TUF |
| age 1.4.0 and rage 0.13.0, both directions (`tools/oracles/age-interop.sh`): X25519, hybrid, armor, ssh-ed25519, scrypt (age only), ssh-rsa encrypt | 24 checks, all agree. Not exercised: rage's scrypt (it needs a pinentry the headless host lacks) and ssh-rsa decrypt (above) |
| minisign 0.12, signify (OpenBSD, Debian 32-1.1build1), OpenSSH 10.2 `ssh-keygen -Y sign`, `verify`, `find-principals`, `check-novalidate` (`tools/oracles/files-interop.sh`), both directions, protected keys included | 31 checks, all agree |
| 1 GiB of random data through `tools/files-1gib.sh` (x64, AMD Ryzen 9 7950X3D, 4 cores, shared host; indicative) | X25519: encrypt 1.15 s, peak RSS 43 MiB; decrypt 0.95 s, 42 MiB. Hybrid: encrypt 1.06 s, 44 MiB; decrypt 1.02 s, 41 MiB. Round trips byte-identical; the memory does not grow with the size (one 64 KiB chunk plus the runtime) |
| Behaviour tests (`tests/OneCrypto.Files.Tests`) | the CCTV and conformance rows above and 12 behaviour tests |
| Core TSTInfo serial number | the conformance fixture `intoto-with-custom-trust-root` carries a time-stamp whose serial number is a two's-complement negative INTEGER. RFC 3161 §2.4.2 asks only for a unique INTEGER, so the core parser accepts any non-empty INTEGER when reading (the authority handler still issues positive serial numbers) |

## Deviations and gaps

- age `ssh-rsa` identities cannot decrypt (above).
- The Rekor v1 DSSE entry's `envelopeHash` is not compared; the entry's signature and payload hash are, and the artifact signature is verified directly.
- The Ed25519 message-signature bundles need the artifact bytes (a digest is not enough, as Ed25519 signs the message).
- No TUF client and no Rekor or Fulcio network access in this package; `RecursiveAI.OneCrypto.Online` has the guarded transport that a future client would use.
- minisign's secret-key scrypt parameters (operations and memory limits to N, r, p) follow libsodium's published parameter selection and were checked against the one value minisign 0.12 writes (2^20, r 8, p 1); other limits are interoperable only as far as that selection rule matches.

## How secrets are handled

The secret-handling paths are the age X25519 and hybrid unwrap, the X-Wing decapsulation (library ML-KEM and X25519, covered by their own tests), the Ed25519 signing used by SSHSIG and minisign, and the HKDF and ChaCha20-Poly1305 glue. Timing targets `age X25519 identity` (a fixed identity secret against fresh ones) and `X-Wing (age mlkem768x25519)` (a valid against a near-miss encapsulated key under one key) are in `tests/Timing/AgeTargets.cs`; results in [timing.md](timing.md#age-recipients-indicative): max |t| 1.85 and 1.75 at 100,000 measurements per class. The hybrid recipient makes no fixed-against-random claim for the identity secret (the reason is in timing.md). The scrypt of a passphrase recipient is data-dependent by design (see `kdf.md`).

## Fuzzing and platforms

`fuzz/` has the targets `agefile`, `minisign`, `sshsig` and `sigstore` (see `fuzz/README.md`). One smoke run each of 140 seconds under libFuzzer with SharpFuzz instrumentation (x64, one process): `agefile` 2.93 million executions, `minisign` 3.41 million, `sshsig` 3.08 million, all without a crash. `sigstore` found two bugs in its first runs, both received-data failures in the verifier (a malformed subject alternative name in the leaf, and a key on a curve the platform cannot import, each throwing instead of failing a rule); both are fixed, their repros are in `testdata/fuzz/` with tests, and a rerun of 120 seconds (885,000 executions) was clean.

The NativeAOT smoke app (linux-x64, zero warnings) and the browser smoke app (headless Node host, browser-wasm) both run minisign sign and verify, an SSHSIG with an Ed25519 key through an allowed-signers file, an age round trip to the hybrid recipient (the browser uses the library's ChaCha20-Poly1305 fallback) with a tampered file refused, and a malformed Sigstore bundle refused. The browser has no RSA or ECDSA private-key operations, so signing with those keys and anything that needs the platform's AES reports `AlgorithmNotSupported` there.
