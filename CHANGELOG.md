# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `ChaCha20` (8-byte and 12-byte nonces), `Poly1305`, `AesCtr` and `Umac` (RFC 4418) in `RecursiveAI.OneCrypto.Primitives`. The ciphers do not authenticate, and Poly1305 keys and UMAC nonces must not repeat. See `docs/stream-primitives.md`.
- Finite-field Diffie-Hellman (`FiniteFieldDiffieHellman`, `FiniteFieldDhGroup` in `RecursiveAI.OneCrypto.Primitives`): the MODP groups of RFC 2409 and RFC 3526 (768 and 1024 bits only through members named `Legacy`) and caller-supplied safe-prime groups of 2048 to 8192 bits, with a constant-time private-exponent path. See `docs/finite-field-dh.md`.
- The sntrup761 key-encapsulation mechanism (Streamlined NTRU Prime) in `RecursiveAI.OneCrypto.Primitives`: `Sntrup761`, `Sntrup761EncapsulationKey` and `Sntrup761DecapsulationKey`, with implicit rejection, running on every platform. See `docs/pq.md`.
- OpenSSH user and host certificate issuance (`SshCertificateBuilder`) with Ed25519, ECDSA and RSA CA keys held anywhere an `ISigningKey` can be.
- OpenSSH key revocation lists: read, build, update and check (`SshKrl`, `SshKrlBuilder`).
- `SshPublicKey.VerifySignature`: verifies SSH signature blobs under the algorithm names the caller allows, security keys and WebAuthn included.
- `ssh-dss` keys and signatures (legacy; refused unless `CryptoPolicy.AllowSshDss`). See `docs/openssh.md`.

### Changed

- `SshCertificate.Parse` refuses oversized certificates, more than 256 principals, names that are not UTF-8 or hold a NUL, and repeated or unordered options.

### Fixed

- Certificates for FIDO (`sk-`) keys are read.

## [1.0.1] - 2026-12-09

A patch release: no API changes. Every package is checked for compatibility against 1.0.0.

### Fixed

- `onecrypto scan` and the Markdown inventory report (`InventoryReportWriter.WriteMarkdown`) now say "1 item", "1 finding" and "1 cryptographic asset" instead of "1 items", "1 findings" and "1 assets".
- The CMP client (`CmpClient`) sends each message with `Connection: close`. A CMP request is never repeated by the fetcher, so a message that went out on a pooled connection the server had just closed (OpenSSL's CMP mock server closes after every answer) failed with a connection reset. `HttpTransport` honours a `Connection: close` request header by closing the connection after that exchange.
- `samples/08-sigstore-verify.cs` reports a bundle or trusted root it cannot read as a failed verification instead of crashing; the samples table lists every sample as shipped.

### Changed

- Documentation: the path-validation row of `docs/conformance.md` states the 1.0 status (stable, internal review only, no independent audit), the package-validation bullet of the 0.4 gate is marked as that gate's history, the install line in `docs/sop.md` no longer asks for `--prerelease`, and the README notes that the default policy's composite ML-DSA certificates are not yet read by OpenSSL 3.5 (pass `CryptoPolicy.Permissive` for classical keys). `GpgAgentClient.ListKeys` documents that the agent's key order is unspecified.
- Package validation now compares all nine packages with their 1.0.0 release.

## [1.0.0] - 2026-12-06

First stable release. The public API of every package follows semantic versioning from here; the packages published as previews keep the 0.5.0-preview.1 API as their compatibility baseline (additions only). New packages: `RecursiveAI.OneCrypto.AdES`, `RecursiveAI.OneCrypto.Files` and `RecursiveAI.OneCrypto.AzureKeyVault`. OneCrypto has not been independently audited.

### Added

- `.AdES` completed: ASiC archive manifests (`AsicArchive.AddAsync` writes and renews the `ASiCArchiveManifest` chain of EN 319 162-1 §A.7; verification checks every manifest, digest, link and token and judges the covered signatures with the archive tokens as evidence), an ASiC-XAdES writer and augmenter (`AsicXadesSigner`), detached CAdES over a `Stream` in constant memory (`CadesSigner.SignDetachedAsync`, `CadesVerifier.VerifyDetachedAsync`, `CadesAugmenter.AugmentDetachedAsync`; 1 GiB peaks at about 45 MiB), and the PAdES mapping owned by `.AdES` over a PDF-neutral `PadesSignatureView` (`PadesMapper`, `PadesValidator`). `.Pdf` now references `.AdES`: `PdfDocument.ValidateEtsi` returns the EN 319 102-1 verdict, the qualification against Trusted Lists and the TS 119 102-2 report in one call. Differential against EU DSS 6.5.1: 46 recorded comparisons on ASiC and XAdES/CAdES cases, 0 different.
- An Android and an iOS smoke app (`tests/AndroidSmoke` with `tools/fetch-android-sdk.sh`, `tests/IosSmoke`, each with a `run.sh`) that run the shared phone smoke on an emulator and a simulator, and `android-x64` and `ios-arm64` sections in the availability table.
- `RecursiveAI.OneCrypto.AdES` (new package): advanced electronic signatures, every format validated by one EN 319 102-1 process. XML-DSig with a hardened parser (limits, no DTDs or entities, references by `Id` only) and Canonical XML 1.0/1.1 and Exclusive C14N, which reports which nodes were signed; XAdES, CAdES and ASiC-S/ASiC-E (on OneArchive) baseline signatures from B-B to B-LTA, each with its signer, augmenter (including other producers' signatures and archive time-stamp renewal), reader and verifier; ASiC with CAdES or XAdES signatures, where the XAdES references resolve against the container's own entries and ASiC-E needs `META-INF/manifest.xml`. The validation process (basic, with time, long-term with proof-of-existence sliding) gives structured TS 119 102-2 reports; EU Trusted Lists and the list of lists are used only when their XML signature verifies (`TrustedListXmlSignatureVerifier`), and TS 119 615 qualification (QES, AdES-QC, AdES and the seal variants) is determined from them. Revocation of the signing certificate before the time-stamp stays `REVOKED_NO_POE`, and fails only when a content time-stamp is later than the revocation. Checked against EU DSS 6.5.1 both ways with our test roots anchored (`tools/oracles/eu-dss.sh`, `tools/oracles/dss-diff`). Core gains `CmsSignerSpec.With` and `SignedData.WithValidationData`. See `docs/ades.md`.
- Enrollment clients in `RecursiveAI.OneCrypto.Online.Enrollment`: ACME (RFC 8555 with account keys, key rollover, external account binding, `http-01`, `dns-01` and `tls-alpn-01` material, alternate chains, revocation, renewal information), EST (RFC 7030 including server-side key generation), SCEP (RFC 8894) and CMP (RFC 4210, 9480, 9483 with PBM, PBMAC1 and signature protection). `Acme.GetCertificateAsync`, `RenewAsync` and `RevokeAsync` do the common case in one call; with a `CryptoPolicy` the post-quantum certificate key is asked for first and the call falls back to ECDSA P-256, with the reason, when the CA refuses it. `HttpTransportOptions` gains `ServerCertificateValidation` and `ClientCertificates`, `ReplayOptions.Sequential` and `RecordingTransport(keepRepeats)` replay polling sessions. `onecrypto fix reissue --acme` orders the replacement certificate from an ACME CA.
- `RecursiveAI.OneCrypto.AzureKeyVault`: RSA and EC keys held in Azure Key Vault or Managed HSM behind the signing and decryption interfaces (`AzureKeyVaultKeys.OpenAsync`, `AzureKeyVaultRsaKey`, `AzureKeyVaultEcKey`). RSA PKCS #1 v1.5 and PSS, ECDSA on P-256, P-384, P-521 and secp256k1 (a digest of another hash is fitted to the curve as ECDSA does), RSAES-OAEP (SHA-1, SHA-256) and PKCS #1 v1.5 decryption, every signature checked against the key's public key before it is returned, service failures as `AzureKeyVaultException` with an outcome, and the second phase of a two-phase signature. It references the core package and `Azure.Security.KeyVault.Keys`; the caller supplies the `TokenCredential`. Key Vault has no key agreement and no post-quantum key types. See `docs/keys-azure.md`.
- `PgpExternalKeys.CreateCertificate`: an OpenPGP certificate (version 4, RSA or NIST-curve ECDSA) around a key whose private half is held elsewhere (a vault, a token, an agent), self-signed through its signing interface.
- `RecursiveAI.OneCrypto.Files`, new package: age v1 (X25519, scrypt, `ssh-ed25519`, `ssh-rsa` encrypt-only, and the post-quantum hybrid recipient `mlkem768x25519` on the library's ML-KEM-768; armor; constant-memory streaming; header and payload authentication fail closed), minisign and signify (keys, signing with protected keys, prehashed signatures, trusted comments), SSH signatures (`SshSigner`, `SshSigVerifier`, `SshAllowedSigners`; Ed25519, ECDSA, RSA) and offline Sigstore bundle verification (bundle v0.1 to v0.3, Fulcio identity, SCT, Rekor v1 and v2 inclusion proofs and checkpoints, RFC 3161 time-stamps, DSSE) with a rule-by-rule report. One-call entry points `Age`, `Minisign`, `Ssh` and `Sigstore`; `Age.GenerateIdentity()` is post-quantum hybrid by default. See `docs/files.md`.

### Changed

- The `onecrypto` tool runs on any newer .NET major version (`RollForward` `Major`); `RecordingTransport` gains a `keepRepeats` constructor and keeps its two-argument form.
- A CAdES signature in an ASiC-E container whose data file changed is `TOTAL-FAILED` in the validation process (it was `TOTAL-PASSED` for the signature with the container already `Invalid`); duplicate signed attributes that must occur once and an unreadable signer issuer name are fatal findings in CAdES reading instead of a pass or an exception. `PadesAugmenter` needs a time-stamp function only when a time-stamp has to be made.
- Sigstore verification of a DSSE bundle now requires the envelope to cover the artifact (an in-toto subject digest, or the payload itself for other payload types); before, any artifact verified against a valid envelope by the right signer. A signify or minisign secret key file with a key-derivation cost no implementation can run is a typed limit error instead of an arithmetic exception. `AgeScryptIdentity` takes a maximum work factor of 1 to 30 only. ACME refuses an authorization for an identifier that was not requested, before anything is presented to the caller's responder, and a malformed `Location` header is a typed error. `EstClient` requires an `https` base URL unless `EstOptions.AllowInsecureHttp` is set. A CMP response signer certificate issued by a pinned CA has to be inside its validity period. SCEP refuses a success answer with no certificate for the requested key.
- Offline verification is never reported as valid. `VerificationOutcome` (`Valid`, `RevocationUnknown`, `Indeterminate`, `Invalid`) is added to `SignedDataReport`, `SignerReport`, `TimeStampReport`, `ValidationReport`, `PadesSignatureReport` and `PadesReport`; `CmsCheckStatus.RevocationUnknown` is the status of a `chain` or `trust` check whose revocation no data settled. `IsValid` on the CMS, time-stamp and PAdES reports is now true only for `Valid`, so a chain with no revocation data is no longer valid there (it used to pass or warn). `ValidationReport.Verdict` keeps its path-only meaning. `Pki.Validate` gains an overload that takes CRLs.
- `Pgp.GenerateKey(userId, PgpKeyProfile, ...)` is hidden from IntelliSense (still callable); the one-call path chooses by `CryptoPolicy`, and `PgpKeyGenerator` chooses algorithms.
- `onecrypto fix` and `CertificateFix.Reissue` refuse a certificate with an unreadable extension with a `FixException` instead of an exception from the parser.
- Reading a time-stamp token accepts any non-empty INTEGER as the TSTInfo serial number (RFC 3161 section 2.4.2 asks for a unique INTEGER, not a positive one); real authorities issue zero and negative values. The authority handler still issues positive numbers.

### Fixed

- `onecrypto fix` re-signing an OpenPGP detached signature no longer leaves the content file open, which on Windows made rewriting it fail with "file in use".
- Composite ML-KEM decapsulation of a ciphertext whose elliptic-curve part is not on the curve raises `CryptographicException` on Windows too (it raised `PlatformNotSupportedException` there).

### Known limitations

- ASN.1 parsing on arm64 is at parity with `System.Formats.Asn1`'s `AsnReader` rather than ahead of it: area geomean 1.01 (certificate 1.05, 50k-element sequence 0.98), while x64 is 0.90. It allocates a quarter of the memory per certificate. The other rows above the speed bar are unchanged: Camellia encryption (constant-time S-box), AES key wrap on x64 and ECDSA P-256 verification on x64 (platform calls), and the SLH-DSA SHA2 and LMS SHA-256 sets (platform SHA-2).
- age cannot decrypt to an `ssh-rsa` identity: the platform's RSA has no OAEP label and the library does no RSA private-key operation in managed code. There is no TUF client in the Sigstore verifier; the caller supplies the trusted root.

## [0.5.0-preview.1] - 2026-12-04

### Added

- The happy path: `Cms` (sign, verify, encrypt and decrypt, with a PFX, a `PkiIdentity` or any key backend), `Pki` (a development CA, TLS server and client, signer, encryption and time-stamping certificates, requests, CRLs and chain validation), `Tsa` (time-stamp a file through an authority and verify a token; only `StampAsync` fetches), `Pgp.Encrypt`, `Decrypt`, `SignDetached`, `VerifyDetached`, `Sign`, `Verify` and the password forms, `Pgp.GenerateKey(userId, policy)`, and `PdfDocument.SignLta` and `Validate` in the PDF package. None takes an algorithm: keys, recipients and `CryptoPolicy` decide, so `CryptoPolicy.Cnsa2` gives ML-DSA-87 and ML-KEM-1024 with no other change. `PkiIdentity` holds a certificate, its key and its chain and reads and writes PFX files.
- Samples for the tasks that exist today (`samples/`) and migration pages for BouncyCastle, PgpCore and `System.Security.Cryptography.Pkcs` (`docs/migrate/`).
- ML-DSA in X.509, CMS, PKCS#8 (seed, expanded and both forms), `Crypto.Load` and the key interfaces on the library's own implementation, with two-phase signing through an external mu (`PreparedSignature.PrepareMu`, `IMuSigningKey`); composite ML-DSA (all 18 algorithms of draft-ietf-lamps-pq-composite-sigs-19) in certificates, requests, PKCS#8, CMS and the key interfaces; `CryptoPolicy.GenerateSigningKey` and `GenerateDecryptionKey`.
- ML-KEM private keys in all three PKCS#8 forms, SLH-DSA signing and keys, HSS/LMS and XMSS/XMSS^MT verification and signing in certificates and CMS, and composite ML-KEM (X25519, X448, ECDH) for CMS KEMRecipientInfo, all on the library's own implementations. New API: `PrivateKeyInfo.ToMlKemDecapsulationKey`/`FromMlKemDecapsulationKey`, `ToSlhDsaPrivateKey`/`FromSlhDsaPrivateKey`, `ToCompositeMlKemPrivateKey`/`FromCompositeMlKemPrivateKey`, `PqKeyForm`, `PrivateKey.FromSlhDsa`/`FromHss`/`FromXmss`/`FromXmssMt`/`FromCompositeMlKem`/`FromMlKemDecapsulationKey`, `CmsDecryptionKey.FromMlKemDecapsulationKey`/`FromCompositeMlKem`, `CmsRecipient.Kem(certificate, identifier, policy)`, `SignatureSpec.SlhDsa`/`HashBased`, `KeyAlgorithm.HssLms`/`Xmss`/`XmssMt`/`CompositeMlKem`, `CompositeMlKem*` types.
- `onecrypto scan`: inventories the cryptography in files, directories, archives, mail stores, signed PDFs, OpenPGP and OpenSSH material, classifies each asset for post-quantum readiness, writes a CycloneDX 1.6 CBOM and a fix list with the fix verb and command for each finding, and with `--tls` probes endpoints for hybrid post-quantum key exchange. Library entry points: `CryptoInventory.Scan`, `InventoryScanner`, `CbomWriter`, `TlsEndpointProbe`. `Pkcs12File.Outline` reads a PKCS #12 file's outer algorithms without a password. See `docs/scan.md`.

### Changed

- OpenPGP encryption under `Strict` and `Cnsa2` no longer refuses messages in the AEAD containers (SEIPD v2 and OCB Encrypted Data): the unauthenticated-content rule is asked only of containers without their own authentication.
- The PDF bridge reserves more room for the signature and the document time-stamp when the signer's key is post-quantum or the policy asks for post-quantum algorithms, so B-LTA signatures with ML-DSA, SLH-DSA or composite keys fit.
- Post-quantum algorithms run on the library's own implementations on every platform, in X.509, CMS, PKCS#8, `Crypto.Load` and the key interfaces; the platform's ML-KEM, ML-DSA and SLH-DSA are used only in FIPS mode (`CryptoPolicy.FipsMode`) and for keys the operating system, a TPM or an HSM holds. Nothing post-quantum is marked preview.
- `CryptoPolicy` gains `PostQuantum`, `FlagQuantumVulnerable`, `FipsMode`, `NewSignatureSuite`, `NewKemSuite`, the `Cnsa2` preset, `Classify` and `AsClassifier`. Quantum-vulnerable keys carry an advisory (`PolicyDecision.Advisory`, `PolicyReport.Advisories`) and verdicts do not change, except under `Cnsa2`. The scan classifies through `CryptoPolicy.Standard` by default.
- OpenPGP keys with an added ML-KEM-768 + X25519 encryption subkey: `PgpKeyProfile.Rfc4880Curve25519PqSubkey` (sop profile `pq-subkey`) and `PgpSubkeyKind.PostQuantumEncryption`. Messages to a certificate that has such a subkey use it; `PgpWriteOptions.ClassicalOnlyRecipients` opts a recipient out. New keys stay classical by default because RNP 0.17.0 refuses certificates with the subkey; see `docs/openpgp.md`.
- `PgpKeyGenerator.ProfileFor(CryptoPolicy)`, `PgpSubkeyKind.PostQuantumEncryption`, and a valid signature from a classical key carries a `key.quantum-vulnerable` note under the hybrid policies.
- OpenPGP post-quantum on the library's own ML-KEM: the RFC 9980 ML-KEM+X25519 / ML-KEM+X448 encryption and LibrePGP Kyber read and write-for-recipient no longer depend on the platform. Standalone SLH-DSA-SHAKE-128s/128f/256s signatures and keys (RFC 9980 section 6) with the `Rfc9980SlhDsa128s`, `Rfc9980SlhDsa128f` and `Rfc9980SlhDsa256s` key profiles and the `pqc-slh-*` `sop` profiles; RFC 9980 appendix A.5 to A.7 vectors.
- ML-KEM-512, ML-KEM-768 and ML-KEM-1024 (FIPS 203) in `RecursiveAI.OneCrypto.Primitives`: key generation from a seed or at random, encapsulation, decapsulation with implicit rejection, seed and expanded private keys. Runs on every platform, the browser included, without the platform's ML-KEM.
- SLH-DSA (FIPS 205), all twelve parameter sets: pure and pre-hash signing and verification, context strings, hedged and deterministic signing.
- LMS/HSS (RFC 8554) and XMSS/XMSS^MT (RFC 8391) with the NIST SP 800-208 parameter sets: verification, key generation and signing through a signature state store that reserves each one-time key before a signature is released, so a crash can lose leaves but never reuse one.
- Faster Keccak (SHA-3 and SHAKE): an incremental sponge and a four-way permutation on x64.
- `onecrypto scan`: inventories the cryptography in files, directories, archives, mail stores, signed PDFs, OpenPGP and OpenSSH material, classifies each asset for post-quantum readiness, writes a CycloneDX 1.6 CBOM and a fix list with the fix verb and command for each finding, and with `--tls` probes endpoints for hybrid post-quantum key exchange. Library entry points: `CryptoInventory.Scan`, `InventoryScanner`, `CbomWriter`, `TlsEndpointProbe`. `Pkcs12File.Outline` reads a PKCS #12 file's outer algorithms without a password. See `docs/scan.md`.
- `onecrypto fix`: one command per scan finding. `reissue` replaces a certificate, request or key with one on a new post-quantum key (issued by your CA, self-signed for a root, or as a PKCS #10 request to submit); `re-sign` adds a post-quantum signature to CMS, OpenPGP and PDF signatures after verifying the original; `re-encrypt` opens a CMS or OpenPGP message and encrypts it again to new recipients in constant memory; `rotate` moves an OpenSSH key to Ed25519. Dry run by default, `--apply` writes beside the input, nothing is overwritten, `--from scan.json` applies a whole fix list. Library entry points: `Fix`, `CertificateFix`, `CmsFix`, `SshFix`, `PgpFixHandler`, `PdfFixHandler`. See `docs/fix.md`.

### Fixed

- Security: `CryptoPolicy.FipsMode` now covers the operations on keys the library holds. `PrivateKey.FromMlDsaPrivateKey`, `FromSlhDsa`, `FromMlKemDecapsulationKey` and `CmsDecryptionKey.FromMlKemDecapsulationKey` have policy overloads that copy the key into the platform and sign or decapsulate there; `PrivateKey.GenerateMlDsa`, `GenerateSlhDsa`, `GenerateMlKem` and the policy's `GenerateSigningKey`/`GenerateDecryptionKey` generate on the platform. Composite ML-DSA/ML-KEM, LMS/HSS, XMSS/XMSS^MT and OpenPGP post-quantum keys are refused in FIPS mode with `AlgorithmNotSupportedException`.
- Security: FIPS mode now reaches the certificate, CRL and OCSP signature checks made by the path validator; before, the validator verified post-quantum signatures with the library's own code even when `CryptoPolicy.FipsMode` was set. Composite ML-DSA signature checks and composite ML-KEM recipients are refused in FIPS mode (the platform has no composite) instead of running on the library's own ML-DSA and ML-KEM.
- Security: OpenPGP post-quantum algorithms are bound to key versions (RFC 9980 §3.5): ML-DSA, SLH-DSA and ML-KEM-1024 + X448 are accepted only in version 6 keys, ML-KEM-768 + X25519 in version 4 and 6 keys, for signatures, encryption and decryption.
- A truncated signature state file is reported as damage (`SignatureStateException`) instead of an end-of-stream error, and an in-memory state store started beyond the key's capacity is refused instead of making the remaining-signature count wrap around.
- `PostQuantumMode.Off` now makes OpenPGP encryption prefer a recipient's classical encryption subkey, as documented for the per-recipient opt-out; a recipient with only a post-quantum key still gets it.
- The KEM secret of a KEMRecipientInfo and the hedging randomness of ML-DSA signing are wiped on every path.

### Known limitations

- OpenPGP keys with an ML-KEM subkey: RNP 0.17.0 (bundled by Thunderbird) refuses to import such certificates, and GnuPG 2.4 and 2.5 import them but cannot decrypt to the subkey. New keys therefore stay classical by default; `pq-subkey` and `onecrypto fix` add the subkey where the recipients can use it.
- Composite ML-DSA has no independent implementation to compare with (OpenSSL 3.5 and 3.6 lack it); it is checked against the vectors of draft-ietf-lamps-pq-composite-sigs-19 and by round trips. XMSS^MT likewise has no external oracle.
- OnePDF 1.17 cannot verify ML-DSA PAdES signatures on its own; use `RecursiveAI.OneCrypto.Pdf` until OnePDF builds on OneCrypto.
- LMS with SHA-256 takes about 1.5 to 1.7 times as long as BouncyCastle for key generation, signing and verification on x64 (signing is 0.35 times on arm64), for the same reason as the SLH-DSA SHA2 sets: the platform one-shot SHA-256 has a per-call cost that matters for LMS's short fixed-layout messages and cannot start from a stored state.
- SLH-DSA with the SHA2 parameter sets takes about 1.3 to 1.45 times as long as BouncyCastle in our measurements. OneCrypto takes SHA-2 from the platform, whose one-shot hash cannot resume from a stored state, so each internal hash costs two compression calls instead of one. The SHAKE parameter sets are faster than BouncyCastle.

## [0.4.0-preview.2] - 2026-11-05

### Added

- `PgpWriteOptions.HiddenRecipients` writes public-key encrypted session key packets without naming the recipient (an all-zero key ID in version 3 packets, no key version or fingerprint in version 6 packets; RFC 9580 sections 5.1.1 and 5.1.2), for blind copies. The default is unchanged. Readers must try each of their keys; OneCrypto, GnuPG and Sequoia do.

### Documentation

- `PgpCertificate.UserIds` now says it includes User IDs with no valid self-signature and points to `PgpUserIds.HasSelfSignature` for the certified ones.
- Importing an unprotected secret key with a Curve25519 encryption subkey into GnuPG 2.5.24 (built with libgcrypt 1.12.4) shows the subkey as missing (`ssb#`), also for keys GnuPG 2.4 itself exported; GnuPG 2.4 and Sequoia accept the same files, so this is GnuPG 2.5's import, not the key export (`docs/openpgp.md`).

### Fixed

- CMS EC key agreement (P-256, P-384, P-521) now interoperates with Windows (Outlook's S/MIME). EnvelopedData and AuthEnvelopedData we write carry an explicit NULL parameter on the AES key-wrap AlgorithmIdentifier, the same encoding that goes into the RFC 5753 SharedInfo, because Windows otherwise cannot open the message (RFC 3565 §2.3.2 says the parameter is absent; OpenSSL opens both forms). Messages written by Windows, which also put NULL on the originator key's algorithm identifier, now decrypt. X25519 and X448 key agreement is unchanged.

## [0.4.0-preview.1] - 2026-11-02

### Added

- `RecursiveAI.OneCrypto.Keys` is a package: PKCS #11 tokens (`Keys.Pkcs11`), gpg-agent and ssh-agent (`Keys.Agents`) behind the key interfaces, with two-phase signing across processes. Its first release is a preview and carries no API baseline. Tested against SoftHSM2 2.6.1 and 2.7.0, GnuPG 2.4 and 2.5 agents and OpenSSH agents; there is no hardware token in the test set and no live Cloud Signature Consortium provider (see `docs/conformance.md`).

### Changed
- The managed ChaCha20-Poly1305 fallback writes its keystream and ciphertext as 8-byte words and reads each Poly1305 block as two 8-byte loads, removing a data-dependent store-to-load timing effect seen on x64; output is unchanged. Timing targets now build and wipe key objects outside the timed call, with more controls ([docs/timing.md](docs/timing.md)).

- **Preview:** the key-backend glue (PKCS #11, gpg-agent and ssh-agent in `.Keys`; the Cloud Signature Consortium client in `.Online.Csc`) had an internal review (`docs/key-backend-review.md`); it has not been independently audited. This replaces the earlier "not yet reviewed" note.
- PKCS #11 signatures are checked against the key's public key before release; every length a PKCS #11 module reports is bounded (a module answering with more objects than the buffer holds is a typed error, not an overrun); external-key decryption failures are uniform; non-canonical two-phase state is refused (`docs/key-backend-review.md`, K1 to K8).
- `PgpKeyGenerationOptions.Profile` now defaults to `PgpKeyProfile.Rfc4880Curve25519` (a version 4 key), the same as `Pgp.GenerateKey` and `sop generate-key`, instead of `PgpKeyProfile.Rfc9580` (version 6). Set `Profile = PgpKeyProfile.Rfc9580` for a version 6 key.
- **Breaking for this preview:** `SkippedSubkeyComponent` moved from `RecursiveAI.OneCrypto.OpenPgp.Packets` to `RecursiveAI.OneCrypto.OpenPgp`, next to `PgpCertificate`, whose `SkippedSubkeys` returns it. Code that names the type needs a `using` change. Package validation against 0.3.0-preview.2 reports this move and the entries are in `src/OneCrypto.OpenPgp/CompatibilitySuppressions.xml`.
- `onecrypto --help`, `onecrypto sop --help` and the per-subcommand help wrap at 80 columns.
- `PgpSecretKey.FromExternalKey` refuses an external key whose public key is not the key packet's (different algorithm, curve or key material) with the new `PgpFailure.KeyMismatch`, instead of failing later at the verifier.
- gpg-agent, ssh-agent, PKCS #11 and Cloud Signature Consortium keys refuse a signature with `AlgorithmNotSupportedException` when the platform cannot verify its scheme, instead of releasing it unchecked. `AllowUncheckedSignatures` (`GpgAgentOptions`, `SshAgentOptions`, `Pkcs11Session`, `CscKeyOptions`) opts out and weakens the check.

### Fixed

- An EC public key whose point is not on its curve is a typed failure on Windows too: CNG reports it as `PlatformNotSupportedException`, which escaped OpenPGP signature checks and ECDH session-key handling. It is now a `CryptographicException` (malformed key) when the platform has the curve and stays `AlgorithmNotSupportedException` when it lacks it.

## [0.3.0-preview.2] - 2026-11-02

A fix release for 0.3. A certificate with one unusable subkey is now kept. Key generation defaults to the version 4 form every major OpenPGP implementation reads. The `onecrypto` tool has help output. It also carries early key-backend work from the next stage: the Cloud Signature Consortium client in `.Online` is a **preview that has not been reviewed yet**, so don't rely on it. The `.Keys` package (PKCS #11, gpg-agent, ssh-agent) is listed below but is not published in this release. This library has not been independently audited.

### Added

- `PgpCertificate.SkippedSubkeys`, `TransferableKey.SkippedSubkeys` and `SkippedSubkeyComponent` (`.OpenPgp`): a subkey that does not decode (for example a LibrePGP version 5 Kyber subkey with no key material) or has an unknown key version is skipped with its signatures and the reason, instead of failing the whole certificate (RFC 9580 §10.1). The packets are kept, so the certificate writes back byte for byte; a primary key that does not decode still fails with `OpenPgpParseException`. `UnrecognizedPacket.DecodeFailure` carries the reason.
- `Pgp.GenerateKey(userId, profile, password, time)`: choose the key profile (version 6 `PgpKeyProfile.Rfc9580`, version 4 `PgpKeyProfile.Rfc4880Curve25519`, ...).
- `onecrypto --help`, `onecrypto sop --help` and `onecrypto sop <subcommand> --help` list the commands, the sop subcommands and their options.
- `sop verify`, `inline-verify` and `decrypt --verifications-out` end each VERIFICATIONS line with the optional `{"signers":[...]}` JSON field (draft-dkg-openpgp-stateless-cli §7.10.1). `sop list-profiles generate-key` also lists `rfc9980` (alias of `pqc`).
- PKCS #11 in `.Keys` (`RecursiveAI.OneCrypto.Keys.Pkcs11`): `Pkcs11Module`, `Pkcs11Slot`, `Pkcs11Session` and the token keys `Pkcs11RsaKey` (`IRsaKey`: PKCS #1 v1.5, PSS, OAEP), `Pkcs11EcKey` (ECDSA and ECDH) and `Pkcs11EdKey` (Ed25519, Ed448). Modules load by path; PINs are passed through and wiped; failures are typed (`Pkcs11ModuleException`, `Pkcs11PinException`, `Pkcs11PinLockedException`, `Pkcs11TokenException`, `Pkcs11KeyException`, `Pkcs11MechanismException`). 64-bit macOS and Linux. Tested against SoftHSM2 (docs/keys.md).
- Agent key backends in `RecursiveAI.OneCrypto.Keys.Agents` (`.Keys`, new, not yet released): `GpgAgentClient` talks to gpg-agent over Assuan (socket discovery as GnuPG names it, keys by keygrip, RSA / ECDSA / EdDSA signing, RSA decryption and ECDH / X25519 agreement; the passphrase prompt is the agent's own) and `SshAgentClient` to an ssh-agent (RSA with SHA-256/512, ECDSA, Ed25519; SSH signature blobs for SSHSIG). Keys are `ISigningKey`, `IDecryptionKey` and `IAgreementKey`; the private key never leaves the agent, replies are bounded and checked, and every failure is a typed `AgentException`. See `docs/keys.md`.
- `PgpSecretKey.FromExternalKey` and `PgpReadOptions.ExternalKeys` (`.OpenPgp`): decrypt OpenPGP messages with a key that lives in an agent or another backend. `SignatureSpec.VerifyDigest` (core): check a signature over a digest computed by the caller.
- `RecursiveAI.OneCrypto.Online.Csc`: a client for the Cloud Signature Consortium API v2.2 (`CscClient`: `info`, `credentials/list`, `credentials/info`, `credentials/authorize`, `signatures/signHash`) over the guarded transport, and `CscSigningKey`, a remote credential as an `ISigningKey` (RSA PKCS #1 v1.5, RSA-PSS, ECDSA; SAD bound to the digests; every signature checked against the credential's certificate). Tokens come from an `ICscTokenSource`, with a client-credentials source provided. See `docs/online.md`.
- `SignatureSpec.VerifyDigest`: checks a signature over a digest the caller already computed.
- `FetchRequest.Idempotent`, `FetchRequest.MaxRedirects` and `FetchRequest.KeepErrorBody`.

### Changed

- `Pgp.GenerateKey(userId, password)` and `sop generate-key` (profile `default`) now make a version 4 EdDSA/ECDH Curve25519 key instead of a version 6 key: GnuPG 2.4 and 2.5 and RNP cannot use version 6 keys, while every implementation tested reads the version 4 form. Ask for `PgpKeyProfile.Rfc9580` or `--profile=rfc9580` for version 6.
- **Preview, not yet reviewed:** the gpg-agent and ssh-agent backends (`.Keys`) and the Cloud Signature Consortium client (`.Online.Csc`) have had no security review yet; do not rely on them until it is done.

### Fixed

- A certificate with one unusable subkey is no longer dropped as a whole: `KeyDiscovery` (WKD, HKP and VKS answers) keeps it and `PgpCertificate.Parse` returns it, as GnuPG does.
- `PadesSignatureReport.Cms` is documented to be null exactly for document time-stamps, sub-filters the bridge does not evaluate, and signatures with no usable CMS.
- An OCSP query over POST no longer fails when the responder closed the pooled connection after its last answer: the client repeats the request once on a fresh connection, and the reason of a transport failure now says what the peer did.

## [0.3.0-preview.1] - 2026-11-02

Third preview. Adds OpenPGP in a new package, `RecursiveAI.OneCrypto.OpenPgp`: RFC 9580 version 6 and 4, the post-quantum algorithms of RFC 9980, LibrePGP read and written only for recipients that need it, version 3 read, key management, GnuPG home and cert-d, two trust models, WKD, HKP, VKS and Autocrypt. It also adds the `onecrypto` tool with `sop`. Decryption paths in CMS and OpenPGP have had an internal review, and its findings are fixed. The API is not stable yet. This library has not been independently audited. Interop results, timing evidence and the documented deviations are in [docs/conformance.md](docs/conformance.md).

### Added

- Certificate discovery: `WkdClient`, `WkdAddress`, `WkdPolicy` (Web Key Directory: advanced and direct methods, z-base-32 hash, `l=`, policy file, read-only submission address), `HkpClient`, `HkpServer`, `HkpSearch`, `HkpIndex` (HKP legacy `get`, `index`, `vindex`, `/pks/add`) and `VksClient` (keys.openpgp.org: by fingerprint, key ID and email, upload, verification request) in `.Online`, returning `KeyFetchResult`; `FetchResult.TransportFailure` says why a transport failed. `KeyDiscovery` in `.OpenPgp` finds the certificates in a response and keeps only what answers the query: the queried User ID alone, third-party certifications removed, no secret keys.
- Autocrypt Level 1 in `.OpenPgp`: `AutocryptHeader` (read, write, gossip), `AutocryptPeer` (the update and gossip rules), `AutocryptRecommender` (the recommendation at a given time) and `AutocryptSetupMessage` (code, create, open); see `docs/autocrypt.md`.
- `RecursiveAI.OneCrypto.OpenPgp`, new (not yet released): the OpenPGP packet layer. Every packet of RFC 9580 §5 plus the LibrePGP OCB packet, versions 3 to 6 of keys and signatures (LibrePGP version 5 read only), all signature subpackets with critical-bit handling, the RFC 9980 post-quantum key and PKESK formats, ASCII armor (CRC optional, checked when present), and `TransferableKey`. Reading is lossless (write-back is byte-identical) and bounded by `OpenPgpLimits`; a stream reader exposes packet bodies without buffering. See `docs/openpgp.md`.
- `onecrypto sop`, new in the `onecrypto` tool: the Stateless OpenPGP CLI (draft-dkg-openpgp-stateless-cli-16) over the OpenPGP library: every subcommand is implemented (see the entries below for messages, keys and trust). `tools/oracles/` installs the oracles (GnuPG, Sequoia, RNP, OpenPGP.js, GopenPGP) and runs the OpenPGP interoperability test suite against `sop` as a scoreboard; see `docs/sop.md`.
- `RecursiveAI.OneCrypto.OpenPgp.GnuPG`: reads a GnuPG home directory: `pubring.kbx` keyboxes (OpenPGP and X.509 blobs, byte-identical write-back), legacy keyrings with GnuPG's ring-trust packets, `trustdb.gpg` and `--export-ownertrust` text, and `private-keys-v1.d` key files, unprotected or passphrase-protected (OCB and CBC modes), unlocked into `ISigningKey`, `IDecryptionKey` and `IAgreementKey` for RSA, NIST and Brainpool curves, Ed25519, Cv25519, Ed448 and X448. `GnuPGHome` walks a directory. `RecursiveAI.OneCrypto.OpenPgp.CertD`: the shared OpenPGP certificate directory (draft-nwjw-openpgp-cert-d), read and write, with merge on insert, tags and the write lock, interoperating with Sequoia's `sq`. See `docs/gnupg-home.md`.
- `PrivateKey.FromRsaComponents`: an RSA key from n, e, d, p, q and the inverse, deriving the CRT exponents without branching on the secret.
- OpenPGP messages in `RecursiveAI.OneCrypto.OpenPgp` and `onecrypto sop`: sign, verify, encrypt and decrypt (`sign`, `verify`, `inline-sign`, `inline-verify`, `encrypt`, `decrypt`) with `PgpMessageReader`/`PgpMessageWriter` and async twins. Signatures v3/v4/v6 over RSA, DSA, ECDSA, EdDSA and the ML-DSA composites; PKESK for RSA, ECDH, X25519, X448 and ML-KEM composites; SKESK v4/v5/v6; SEIPD v1 and v2 (EAX, OCB, GCM), LibrePGP OCB data, old SED behind an opt-in, legacy ciphers decrypt-only; ZIP and ZLIB; cleartext signatures; plaintext is released only after authentication. See `docs/openpgp.md`.
- OpenPGP certificate evaluation and message grammar follow the interoperability suite's cases: hard and soft revocations, expiring bindings and revocations, user ID revocations, primary user ID, critical subpackets, empty key flags, issuer hints, and decryption only with encryption-capable keys; one-pass headers and session keys must be closed; unknown packet versions, string-to-key types and hash algorithms are skipped; armor headers may be UTF-8; the first partial chunk is at least 512 octets; ECDH recipients with non-AES key wrap or a KDF hash under SHA2-256 are refused. A platform without ML-DSA, ML-KEM or the RSA key size gives `PgpFailure.Unsupported`. Small messages no longer allocate the 64 KiB copy buffers (a 1 KiB decrypt went from 304 KB to 42 KB per call). See `docs/openpgp.md`, `docs/sop.md`.
- LibrePGP in `RecursiveAI.OneCrypto.OpenPgp`: `PgpMessageWriter.Write` now returns a `PgpWriteResult` (`Format`, `Cipher`, `Aead`, `Reason`; `WriteAsync` returns it too) and picks the container from the recipients: SEIPD v2 when all of them read it, LibrePGP OCB Encrypted Data (with version 5 SKESK for passwords) when all of them are LibrePGP keys, SEIPD v1 for a mix; `PgpWriteOptions.ForceLibrePgp` asks for OCB Encrypted Data regardless. A version 5 key signs with version 5 signatures. Reading adds version 5 keys in full (version 5 signatures, OCB-protected secret keys), GnuPG 2.5's Kyber composite (X25519 + ML-KEM-768, X448 + ML-KEM-1024) for decryption and encryption, and GnuPG's S-expression form of its secret key. See `docs/openpgp.md`.
- OpenPGP ECDH keys that name Curve25519 by the native OID 1.3.101.110 (as GnuPG 2.5 makes its version 5 keys) encrypt and decrypt, like the legacy-OID ones. A key that lists its AEAD modes without OCB (rfc4880bis EAX-only keys) is no longer sent OCB Encrypted Data.
- SHA-224 and RIPEMD-160 (verify-only) in OpenPGP: old signatures made with them verify and keys or messages whose string-to-key uses them open; new signatures with them are refused. `CryptoPolicy` knows RIPEMD-160 (SHA-1's dates in `Standard`, rejected in `Strict`). Checked against the NIST SHA-224 and the designers' RIPEMD-160 examples and against GnuPG output (`tools/oracles/oldhash-fixtures.sh`).
- BZip2 (algorithm 3) in OpenPGP messages, read only: a decompressor written from the published format, with block and stream CRC checks and a default output ceiling (128 MiB plus 1032 times the compressed octets) that raises `PgpFailure.LimitExceeded`. `tools/oracles/librepgp-fixtures.sh` and `librepgp-interop.sh` regenerate the fixtures and run the two-way checks against GnuPG and RNP.
- `SignPadesArchive`, `SignPadesArchiveAsync` and `PadesSigner.SignArchive`/`SignArchiveAsync` (`.Pdf`): sign at B-T, then add the document security store and the archive time-stamp with revocation data collected after the signature time-stamp, in one call. `PadesTimestamp.RequireReport()`, `RequireToken()` and `TryGetReport`, `TimeStampReport.RequireToken()`/`TryGetToken`, `PdfSignature.OpenSignedDataOrThrow()`/`TryOpenSignedData` and `PadesError.NotPresent`: non-nullable accessors for straight-line code.
- `TsaClient(fetcher, authority)` and `TsaClient.GetTimestampAsync` (`.Online`): a method with the shape of the bridge's `PadesTimestampFunction`, so `Timestamp = tsa.GetTimestampAsync` needs no hand-written HTTP.
- `DigestNames` (OID ↔ `HashAlgorithmName` for SHA-1, SHA-2, SHA-3 and SHAKE256), `SignedData.HashAlgorithmFor`, `HashAlgorithmName` overloads of `SignedData.CreateDetachedFromDigest` and `PrepareDetachedFromDigest`, and `DigestMismatchException` (an `ArgumentException`) naming both algorithms when a digest does not fit.
- `PrivateKey.SigningKeyFromCertificate` and `TrySigningKeyFromStore`: `ISigningKey`-typed twins of the operating-system key lookups, so `CmsSignerSpec.Key` needs no cast.
- `DistinguishedName.FromDer`, `TryFromDer`, `Parse(string)` and `TryFromString`: names that say whether the input is DER or RFC 4514 text. `Parse(bytes)` stays and still means DER.
- `TimeStampVerifyOptions.RevocationModel` and `RevocationDataTime`: judge the authority's revocation data in the past-time model.
- `docs/decryption-review.md`: an internal review of the CMS, PKCS#8/#12 and OpenPGP decryption paths with 13 findings (each with a test; all fixed, see its Status column) and the list of what was checked and found correct. Not an external audit.
- OpenPGP trust in `RecursiveAI.OneCrypto.OpenPgp.Trust`: `TrustNetwork` (certification edges from certificates at a reference time, with the reason for every dropped signature), `WebOfTrust` (flow-based authentication: trust amounts and depths, regular-expression scopes, maximum flow, the paths used) and `ClassicTrust` (GnuPG's marginal/complete validity with trust signatures, depth and GnuPG's regular expressions, fed by the GnuPG home's owner trust), all bounded by `TrustLimits` with the typed `TrustLimitExceededException`. Checked against 162 generated scenarios answered by Sequoia `sq` and GnuPG. `onecrypto pgp authenticate` prints the verdicts. See `docs/openpgp-trust.md`.
- OpenPGP key management in `RecursiveAI.OneCrypto.OpenPgp`: `PgpKeyGenerator` (version 6 and 4 keys: Ed25519/X25519, Ed448/X448, RSA, NIST curves, legacy Curve25519, the RFC 9980 composites where the platform has them; never version 5), `PgpKeyEditor` (user IDs, subkeys, expiry, flags, preferences, hard and soft revocations, revocation certificates, certifications at every level and trust signatures, merge, refresh, secret-key protection with AEAD and Argon2 for version 6 and iterated and salted CFB for version 4), `PgpUserIds.IsCertified`, `PgpPreparedSignature` (serialisable two-phase OpenPGP signing) and the happy-path `Pgp.GenerateKey`, `ChangePassword`, `Revoke` and `Certify`. `PgpCertificate.Export`, `ExportPublic(bool armor)` and `ToPublicCertificate`.
- `onecrypto sop`: `generate-key`, `change-key-password`, `revoke-key`, `update-key`, `merge-certs`, `certify-userid` and `validate-userid`, `version --sopv` and `onecrypto sopv`.

### Fixed (decryption paths, from the internal review)

- OpenPGP: a public-key session-key packet that cannot be unwrapped and one that unwraps to a wrong key now fail the same way (`CannotDecrypt`, one message, the same steps), so an RSA key is no padding oracle (RFC 9580 §13.5); `docs/openpgp.md` no longer overstates this.
- OpenPGP: a session-key packet that does not align with the encrypted data's version is discarded (RFC 9580 §10.3.2.1); at most 64 session-key packets (`OpenPgpLimits.MaxSessionKeyPackets`) and a string-to-key budget (`OpenPgpLimits.MaxS2kWork`) bound the work, and one hostile password packet costs a skip, not the message.
- OpenPGP: the SEIPD v1 spool file is created owner-only from the start and removed on every exit path; every key that passes the quick check is judged by the MDC, so a false positive cannot hide the right key; the first-chunk probe of the AEAD readers allocates its buffers once.
- CMS: CBC padding is checked by the library in constant time (also in the streaming call, PBES2 and legacy PEM), not by a platform exception; truncated zlib CompressedData is an error (Adler-32, RFC 1950); an AuthEnvelopedData tag shorter than `CryptoPolicy.MinAuthTagBytes` is refused; the password recipients of one decrypt call share `CmsLimits.MaxPbkdf2IterationsPerMessage`; the CBC streaming decrypt works for Triple DES; `CmsLimits.MaxDecompressionRatio` is 1032, as in OpenPGP.
- Timing: `OpenPgpSessionKey` targets take their class by a byte mask and have A/A controls; new targets for the RSA session-key failure paths and the CBC padding check.

### Fixed (OpenPGP, from the release interop runs)

- Timing evidence: every timing group was re-run in exclusive jobs on x64 and arm64. Twofish and Camellia-128 key setup, ChaCha20-Poly1305 and IDEA with secret data are claimed on arm64 only until an x64 flag is explained ([docs/timing.md](docs/timing.md)).

- OpenPGP: ECDH session-key values padded to 40 octets to hide the key size (RFC 9580 §11.5) are accepted; up to 24 octets of padding were rejected before.
- OpenPGP: encryption refuses an RSA key smaller than the policy's size for new data (`PgpFailure.PolicyViolation`; RFC 9580 §12.4) instead of encrypting to it.

### Added (decryption paths)

- `PgpReadResult.Protection` (`PgpProtection`: `Aead`, `OcbEncryptedData`, `Mdc`, `None`, `NotEncrypted`).
- `EnvelopedData.DecryptWithReport`, `EncryptedData.DecryptWithReport`, `AuthEnvelopedData.DecryptWithReport` returning `CmsDecryptResult` (`Authenticated`, `Reasons`): CBC says it is unauthenticated.
- `CryptoPolicy.MinAuthTagBytes` and `CheckAuthTag`; `OpenPgpLimits.MaxSessionKeyPackets` and `MaxS2kWork`; `CmsLimits.MaxPbkdf2IterationsPerMessage`.

### Changed

- ASCII armor is now written with the CRC-24 line by default (`ArmorWriteOptions.Checksum`), because GnuPG 2.4 and 2.5 reject armor without it when the data length is a multiple of 3. Readers still treat the CRC as optional.
- Trust anchors (`ValidationOptions.StrictAnchorStructure`, new): a root whose basicConstraints is not marked critical anchors a path. An anchor is a name and a key (RFC 5937 §2), so its own extensions are no longer held to the CA-certificate rules; `ValidationOptions.StrictAnchorStructure` (default false) turns that check back on. Malformed or duplicated anchor extensions still fail.
- The PAdES verifier judges the authority of a signature time-stamp in the past-time model when a trusted document time-stamp covers the stored revocation data, so a file whose data was collected after the signature time-stamp now reaches B-LTA instead of stopping at B-T.
- `SignedData.CreateDetachedFromDigest` without a key raises an `InvalidOperationException` that points to `PrepareDetachedFromDigest`.
- `CertificateAuthority.IssueCrl` still refuses a `ThisUpdate` outside the CA certificate's validity (RFC 5280 §5.1.2.4); the message now says what to do, and docs/issuance.md gives the reason.

## [0.2.0-preview.1] - 2026-11-01

Second preview. Adds path validation to the core package (still a preview; an internal review is done, an external audit is not), the issuer side, and two new packages: `RecursiveAI.OneCrypto.Online` and `RecursiveAI.OneCrypto.Pdf`. The API is not stable yet. This library has not been independently audited. What is tested, against what, and the documented deviations: [docs/conformance.md](docs/conformance.md).

### Fixed

- `SignaturePacket.IssuerKeyId` and `IssuerFingerprint` returned an empty value instead of null when the subpacket was absent, so a signature that names its issuer only by fingerprint (what GnuPG writes for version 5 keys) never matched its one-pass header.
- Verification and validation no longer raise `X509ParseException` when a received certificate, CRL or OCSP response carries an extension that cannot be decoded. `SignedData.Verify` and key-identifier matching treat such a certificate as not matching and say so in the `signer-certificate` check; the path validator skips an unusable CRL, delta CRL or CRL entry and reports the revocation as unknown; `SignedData` chain extraction and the CRL client's delta discovery ignore malformed data. `Certificate.TryGetExtension<T>` is the additive way to read an extension of a received certificate without throwing.
- In the browser runtime, AES (PBES2 and PKCS#12 decryption, CMS and OpenSSH ciphers), triple DES and RC2, and RSA, ECDSA and ECDH key objects now fail with `AlgorithmNotSupportedException` naming the algorithm and platform, not the runtime's `PlatformNotSupportedException`.
- `SshPublicKey.ToPublicKeyInfo` builds RSA and ECDSA keys from their numbers instead of through the platform, so it works where the platform has no RSA or ECDSA.

### Added

- `RecursiveAI.OneCrypto.Online`, new: a guarded HTTP transport (only `http`/`https`; certificate-supplied URLs cannot reach loopback, private, link-local, carrier-grade NAT, multicast or IPv4-wrapping IPv6 addresses, checked on the address actually connected to; timeouts, size and redirect limits applied to every hop), an RFC 9111 cache that also honours CRL and OCSP `thisUpdate`/`nextUpdate` at the caller's reference time, record and replay transports for test fixtures, clients for RFC 3161 time-stamps, OCSP (POST and the RFC 5019 GET form), CRLs with delta CRLs, and `caIssuers` certificates, and `ICertificateSource`/`IRevocationSource` implementations so `PathValidator.ValidateAsync` can fetch what is missing. Nothing is fetched unless a call asks; offline revocation stays unknown. See `docs/online.md`.
- `RecursiveAI.OneCrypto.Pdf`, new: the PDF bridge on OnePDF 1.17.1: PAdES signing from B-B to B-LTA with any `ISigningKey` (RSA, ECDSA, Ed25519, Ed448 and, as a preview, ML-DSA), where OnePDF writes the signature hole and core builds the CMS (signature time-stamp, document security store, document time-stamp; the time-stamp authority and revocation sources are the caller's); signing in two steps across processes (`PadesTwoPhase`, with a serialisable `PadesPendingSignature`); augmentation of signed files and archive time-stamp renewal; and verification that adds OneCrypto's CMS verifier, RFC 3161 verifier and path validator (past-time model through signature and document time-stamps, the store's contents, per-rule reports, the PAdES level) to OnePDF's own verdict without weakening it. For EdDSA and ML-DSA, which OnePDF does not check, the bridge's verdict is the one reported. See `docs/pdf.md`.
- `SignedData.CreateDetachedFromDigest`, `PrepareDetachedFromDigest`, `DigestAlgorithmFor` and `HashContent`: a detached CMS signature (content type, message digest, ESS signing-certificate-v2) from a digest the caller already computed, in one call or as a serialisable two-step state.
- The browser-wasm suite runs in a pinned headless Chromium and is compared case by case with Node and a native run ([docs/browser.md](docs/browser.md)).
- `Argon2Phc`: Argon2 PHC string formatting, strict parsing with typed errors, and password verification ([docs/kdf.md](docs/kdf.md)).
- `Pkcs12Contents.PrivateKeyBags`, exposing `FriendlyName` and `LocalKeyId` of private-key entries.
- A win-x64 section in the platform availability table ([docs/availability.md](docs/availability.md)).

### Changed

- `RecursiveAI.OneCrypto.Pdf` moves to OnePDF 1.17.1. `VerifyPades`, `VerifyPadesAsync`, `PadesVerifier.Verify(document, …)` and `VerifyAsync(document, …)` no longer take the file bytes: they read the document's original bytes through `PdfDocument.OpenRead()`, and a file that changed after opening gives `PadesException` with the new `PadesError.SourceChanged`. Empty page trees and signatures on documents certified with no changes allowed surface OnePDF's `PdfSigningException` (`NoPage`, `CertificationForbidsChanges`); `AllowBreakingCertification` is honoured. A failed `onepdf` check now names the refused change.

- PKCS#12 files are now written at 300,000 PBKDF2 iterations by default (`Pkcs12WriteOptions.DotNetCompatible`), which `X509CertificateLoader` opens with its default limits; the previous 600,000 made it throw `Pkcs12LoadLimitExceededException`. The old counts remain as `Pkcs12WriteOptions.StrongIncompatibleWithDotNet`. See [docs/pkcs.md](docs/pkcs.md).
- The nuget.org readme links to the changelog and licences at the release tag of the packed version.
- The validator's internal review (not an external audit) is closed: all eight findings and observations O1–O5 and O7 are fixed; O6, about report contents only, is open. See `docs/validation-review.md`. The validator stays a preview.
- `docs/policy.md` is retitled "CryptoPolicy: algorithm and key-size policy".
- `CryptoPolicy` asks by signature use: PKI signatures (certificates, CRLs, OCSP, requests) use `CryptoUse.VerifyPki`, under which `Standard` rejects SHA-1 from 2017-01-01 (flagged from 2011) while message signatures keep the later SP 800-131A dates. The validator asks the policy about CRL, delta CRL, OCSP response and responder-certificate signatures too, reports the decisions in `RevocationReport.PolicyDecisions` and the reasons data was not used in `RevocationReport.Notes`. Revocation: an authentic stale CRL that lists a certificate for a final reason gives `Revoked`; delegated OCSP responders without `nocheck` are checked against supplied CRLs; `removeFromCRL` lifts only holds. Nested CRL-signer validations share one work budget and the pool is indexed (`MaxSignerValidations`).

### Removed

- `CryptoPolicy.WebPki`: `Standard` now refuses SHA-1 in certificate, CRL and OCSP signatures from 2017, which is what the preset was for (see `docs/policy.md`). An intentional break of the preview API, recorded in `src/OneCrypto/CompatibilitySuppressions.xml`.

## [0.1.0-preview.1] - 2026-11-01

First preview of `RecursiveAI.OneCrypto`, the core package. The API is not stable yet. This library has not been independently audited. What is tested, against what, and the documented deviations: [docs/conformance.md](docs/conformance.md).

### Added

- ASN.1 (`RecursiveAI.OneCrypto.Asn1`): BER, CER and DER readers over spans and streams (indefinite lengths in constant memory), DER and streaming BER writers, limits on by default, typed errors with `Try` forms. PEM (RFC 7468).
- Primitives the platform lacks (`RecursiveAI.OneCrypto.Primitives`): Ed25519 (with ctx and ph) and Ed448 (with ph), X25519 and X448; OCB3, EAX and AES key wrap; Argon2d/i/id, scrypt and bcrypt-pbkdf with cost limits; Camellia; CAST5, IDEA, Blowfish and Twofish for decryption only. Secret-handling code avoids secret-dependent branches and table indices.
- Platform dispatch: the platform's own algorithms first; verify-only RSA and ECDSA, SHA-3/SHAKE and ChaCha20-Poly1305 fallbacks only where the platform has none; otherwise `AlgorithmNotSupportedException` naming the algorithm and platform. A generated availability table per platform ([docs/availability.md](docs/availability.md)).
- CMS (RFC 5652 and successors): SignedData, EnvelopedData, AuthEnvelopedData, AuthenticatedData, EncryptedData, DigestedData and CompressedData; every RecipientInfo form including KEMRecipientInfo with ML-KEM (preview); RSA PKCS#1 v1.5 and PSS, ECDSA, Ed25519, Ed448 and ML-DSA signers; countersignatures and ESS signing-certificate attributes; per-signer verification reports; decryption that fails closed; streaming sign, verify, encrypt and decrypt in constant memory with synchronous and asynchronous forms; two-phase signing (`PreparedSignedData`).
- PKCS#8 (plain and encrypted, PBES2 with PBKDF2 or scrypt), PKCS#12 read and write (PBMAC1 and the classic MAC; legacy PBEs read only), legacy PEM private keys, and OpenSSH public keys, private keys and certificates (`RecursiveAI.OneCrypto.Wire.Ssh`).
- Issuer side in core, as I/O-free handlers over the key interfaces with two-phase signing throughout: `CertificateAuthority` (profiles as data: root, intermediate, TLS server/client, S/MIME, code signing, OCSP signing, time-stamping; issuance from a CSR or a key; unpredictable serials; AKI/SKI, AIA and CRL-DP; CRLs and delta CRLs with numbers, reasons and issuing distribution point; the TLS validity schedule of the CA/Browser Forum requirements), `TimeStampRequest`/`TimeStampResponse`/`TstInfo`, `TimeStampVerifier` (structured report per RFC 3161 rule, the authority's certificate validated by `PathValidator` against caller-supplied anchors) and `TimeStampAuthority` (RFC 3161/5816 handler with serial source, accuracy, policy selection and failure info), and `OcspResponder` (RFC 6960 handler: CA or delegated responder, byName/byKey, nonce, multi-request, preproduced responses, errors as statuses). Two-way with OpenSSL 3.5.9 `ts`, `ocsp`, `verify` and `crl`. Docs: `docs/issuance.md`, `docs/tsp.md`, `docs/ocsp-responder.md`.
- `SignedDataVerifyOptions.Chain`: each signer and countersigner of a SignedData is validated by the path validator, with the message's certificates, CRLs and OCSP responses as untrusted input; `SignerReport.Chain` holds the validator's report and the `chain` check summarises it.
- `Crypto.Load`: one call that takes bytes, a stream or a path and returns what a key or certificate file holds, typed (`LoadedItems`): certificates and chains, CRLs, certification requests, OCSP responses, public keys, private keys as usable `ISigningKey`/`IDecryptionKey`/`IAgreementKey`, PKCS#7 certificate bags, PKCS#12 contents, OpenSSH keys, certificates and `authorized_keys`, from PEM or DER by a fixed decision table. A password callback is asked at most once per distinct secret. Bad input raises `CryptoLoadException` (or `Crypto.TryLoad`) with the formats considered. See `docs/load.md`.
- `CryptoPolicy` (`Standard`, `Strict`, dated SHA-1/MD5/RSA rules, explicit reference time, decisions with rule ids and references); key interfaces (`ISigningKey`, `IDecryptionKey`, `IAgreementKey`, `IRsaKey`) with in-memory, library-curve and operating-system backends (`PrivateKey`); `SignatureSpec`; serialisable two-phase signing (`PreparedSignature`) with two-phase certificates, requests and revocation lists. RSASSA-PSS certificates with any salt length or MGF1 hash now verify.
- X.509 models in the root namespace, immutable and lossless over the received octets: `Certificate` (with `X509Certificate2` conversion both ways), `CertificateSigningRequest`, `CertificateRevocationList` (complete, delta and indirect), `OcspRequest`, `OcspResponse`, `OcspBasicResponse` and read-only `AttributeCertificate`, with names (RFC 4514), general names, public keys and typed values for the RFC 5280 extensions; builders for certificates, requests, CRLs and OCSP messages that sign through `X509Signer`; structured signature results. See `docs/x509.md`.
- The RFC 5280 path builder and validator (`RecursiveAI.OneCrypto.Validation`), as a **preview**: per-rule reports for every path tried, revocation from supplied CRLs and OCSP responses (offline is never "good"), validation at any instant, an opt-in server-authentication profile and an opt-in side-by-side report from the platform's chain engine. It has had an internal review; its follow-ups are still landing, so don't rely on it for trust decisions yet.
- Platform gaps in AES-GCM, AES-CCM, named curves (for example Brainpool on macOS) and ML-KEM/ML-DSA keys now surface as `AlgorithmNotSupportedException` naming the algorithm and platform, never the platform's own `PlatformNotSupportedException`; the availability table lists AES-GCM and AES-CCM (macOS has no AES-CCM; AuthEnvelopedData defaults to AES-256-GCM and writes CCM only when asked).
- Package metadata, package validation, NativeAOT and browser-wasm smoke apps, fuzz targets for every parser, and benchmarks against the managed libraries this one replaces.

[Unreleased]: https://github.com/recursive-ai-oss/onecrypto-csharp/compare/v1.0.1...HEAD
[1.0.1]: https://github.com/recursive-ai-oss/onecrypto-csharp/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/recursive-ai-oss/onecrypto-csharp/compare/v0.5.0-preview.1...v1.0.0
[0.5.0-preview.1]: https://github.com/recursive-ai-oss/onecrypto-csharp/compare/v0.4.0-preview.2...v0.5.0-preview.1
[0.4.0-preview.2]: https://github.com/recursive-ai-oss/onecrypto-csharp/compare/v0.4.0-preview.1...v0.4.0-preview.2
[0.4.0-preview.1]: https://github.com/recursive-ai-oss/onecrypto-csharp/compare/v0.3.0-preview.2...v0.4.0-preview.1
[0.3.0-preview.2]: https://github.com/recursive-ai-oss/onecrypto-csharp/compare/v0.3.0-preview.1...v0.3.0-preview.2
[0.3.0-preview.1]: https://github.com/recursive-ai-oss/onecrypto-csharp/compare/v0.2.0-preview.1...v0.3.0-preview.1
[0.2.0-preview.1]: https://github.com/recursive-ai-oss/onecrypto-csharp/compare/v0.1.0-preview.1...v0.2.0-preview.1
[0.1.0-preview.1]: https://github.com/recursive-ai-oss/onecrypto-csharp/releases/tag/v0.1.0-preview.1
