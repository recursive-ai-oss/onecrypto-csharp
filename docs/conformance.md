# Conformance

What is checked, against what, and where the library deviates. Gaps are listed, not hidden. The numbers come from runs of the test suite and its opt-in vector and oracle tests (see each area's document). This table is updated at each release.

Oracles run black-box at pinned versions: OpenSSL 3.5.9, Go 1.26.8, GnuPG 2.4.8, OpenSSH 9.6 (and 10.2), .NET 10.0.

| Area | Vectors and suites | Interoperability | Documented deviations and gaps | Details |
|---|---|---|---|---|
| ASN.1 BER/CER/DER, PEM | `AsnReader` differential: x509-limbo 40,194, Wycheproof 62,682, 4M generated valid inputs, 0 differences; 4M mutated inputs, 46 differences (44 GeneralizedTime fraction forms, 2 object identifiers), all documented | n/a | tag 0, BER unused bits kept, GeneralizedTime minute/hour fractions refused, OID arcs up to 128 bits, UniversalString | [asn1.md](asn1.md) |
| Ed25519, Ed448, X25519, X448 | RFC 8032 21/21, RFC 7748 incl. 1,000,000 iterations, Wycheproof ed25519 210, ed448 87, x25519 518, x448 510, C2SP CCTV ed25519 914/914 | OpenSSL 3.5.9, both directions, x64 and arm64 | verification semantics: [curves.md](curves.md) | [curves.md](curves.md) |
| ML-DSA-44/65/87 (own implementation, every platform) | NIST ACVP keyGen 75/75, sigGen 360/360 and 720/720 (pure, pre-hash, internal, external mu; hedged and deterministic), sigVer 180/180 (144 expected rejections); Wycheproof verify 180/210/241, sign-from-seed 86/105/96, sign-from-expanded-key 73/78/69 (44/65/87), 0 failures; C2SP accumulated 100 and 10,000 iterations (3 sets) and the exhaustive field-operation digest over all 8,380,417 residues; Decompose and UseHint against the standard for every residue | OpenSSL 3.5.9 and the platform ML-DSA (OpenSSL 3.5.5 backed), both directions, 3 sets, pure with contexts of 0, 9 and 255 bytes, hedged and deterministic (deterministic output byte-identical to OpenSSL): 36 and 18 directions, 0 failures | verification refuses non-canonical hints and wrong lengths; timing claim covers one signing attempt and key generation at equal sampling cost, not the number of attempts: [pq.md](pq.md) | [pq.md](pq.md) |
| OCB3, EAX, AES-KW | RFC 7253, EAX paper vectors, RFC 3394, Wycheproof aes_eax / aes_wrap / aes_kwp files | OpenSSL 3.5.9 | AES-KWP comes from the platform | [aes-modes.md](aes-modes.md) |
| LMS/HSS, XMSS/XMSS^MT (stateful hash-based signatures) | RFC 8554 Appendix F cases 1 and 2 verify; ACVP LMS-keyGen-1.0 9/9, LMS-sigGen-1.0 20/20, LMS-sigGen-SP800-208 42/42, LMS-sigVer-1.0 8/8, LMS-sigVer-SP800-208 8/8 (all pass); XMSS and XMSS^MT have no published vectors | Botan 3.10.0, both directions: XMSS 7 sets (SHA2-256, SHA2-192, SHAKE256/256, SHAKE256/192, SHA2-512, SHAKE128, SHAKE256/512 at h = 10) and Botan height 16 verifying here, LMS/HSS 8 single-tree sets and 2 two-level sets | Botan has no XMSS^MT, so XMSS^MT has no oracle (shared code paths and self-consistency only); Botan has no SHA-256/192 LMS, so those sets stand on the ACVP vectors; OpenSSL 3.5.9 and 3.6.2 have no LMS | [pq.md](pq.md) |
| Argon2, scrypt, bcrypt-pbkdf | RFC 9106 3/3, RFC 7693 1/1, RFC 7914 §12 4/4 and §13, RFC 9580 A.12 3/3 | `openssl kdf` 20/20, `ssh-keygen` bcrypt keys 5/5 | Argon2d, scrypt and bcrypt-pbkdf have data-dependent memory access by design; no constant-time claim for them | [kdf.md](kdf.md) |
| Camellia; CAST5, IDEA, Blowfish, Twofish (decrypt only) | RFC 3713 3/3, RFC 2144 B.1 3/3 and B.2, published IDEA/Blowfish/Twofish known answers, Wycheproof camellia_cbc 216/216 | OpenSSL 3.5.9 both directions; GnuPG 2.4.8 OpenPGP-CFB fixtures 14/14 | legacy ciphers are decrypt-only | [legacy-ciphers.md](legacy-ciphers.md) |
| Raw ChaCha20, Poly1305, AES-CTR, UMAC | RFC 8439 block and Poly1305 vectors, draft-agl-tls-chacha20poly1305-04 §7 (8-byte nonce), SP 800-38A F.5.1/3/5, RFC 4418 appendix with erratum 3507 (32, 64 and 96-bit tags) | OpenSSL 3.5.9 (ChaCha20 both layouts, Poly1305, AES-CTR); OpenSSH 10.6p2 both directions (chacha20-poly1305, AES-CTR with each UMAC MAC) | UMAC-128 has no published vectors and OpenSSL has no UMAC; no constant-time claim yet (timing targets not run) | [stream-primitives.md](stream-primitives.md) |
| Platform-gap fallbacks (SHA-3/SHAKE, ChaCha20-Poly1305, verify-only RSA/ECDSA) | CAVP SHA-3/SHAKE 4,642/4,642, RFC 8439 all, Wycheproof with the fallback forced: ChaCha 316 (9 skipped), ECDSA 22,428 (4,880 skipped: SHA-224, SHAKE and Brainpool-224/320 curves), RSA PKCS#1 v1.5 9,826, PSS 4,788, 0 failures | n/a | strict DER ECDSA and exact-length RSA signatures on every platform | [fallbacks.md](fallbacks.md) |
| X.509, CSR, CRL, OCSP models | x509-limbo 30,377/30,379 certificates (2 refused with a typed error at the name-element limit), 18/18 CRLs, 0 differences from `X509Certificate2`; Wycheproof 5,701 signatures | OpenSSL 3.5.9 both directions: RSA, RSA-PSS, P-256, P-384, Brainpool, Ed25519, Ed448, ML-DSA, SLH-DSA | composite ML-DSA has no external implementation to compare with: checked against the draft's vectors and by round trips | [x509.md](x509.md) |
| Path validation (internal review done) | x509-limbo 9,802 test cases with 3 documented deviations; NIST PKITS 245/247 (the 2 others use DSA, which is not verified); BetterTLS 9,572/9,572 | differential with `openssl verify` 3.5.9 and Go 1.26.8 `crypto/x509` over 19,357 cases: all three agree on 18,918, 439 differ (435 equal the corpus expectation, 4 documented), each class explained | internal review (not an external audit): all 8 findings and observations O1–O5 and O7 fixed, O6 (report contents only, the verdict is unaffected) open. Released as stable in 1.0; there has been no independent audit, so decisions that depend on one should wait for it | [validation.md](validation.md), [validation-review.md](validation-review.md) |
| CMS | content types and recipient forms tested both ways where OpenSSL supports them | `openssl cms` 3.5.9 matrix: 169 passed, 0 failed, 20 skipped (EdDSA and ML-DSA without signed attributes, X25519/X448 key agreement and ML-KEM KEM recipients, which OpenSSL 3.5.9 cannot produce or open); CompressedData against OpenSSL 3.5.5 | X25519/X448 key agreement (RFC 8418) and KEMRecipientInfo (RFC 9629) are checked by our own reader and writer only; EC key agreement writes an explicit NULL on the key-wrap algorithm identifier (and in the SharedInfo), against RFC 3565 §2.3.2, because Windows opens it only that way, and reads NULL on the originator key as absent (messages made by Windows are in the tests); AuthEnvelopedData decryption buffers up to a limit | [cms.md](cms.md) |
| PKCS#8, PKCS#12, OpenSSH keys | PBES2/PBKDF2/scrypt, PBMAC1 (RFC 9579), legacy PKCS#12 PBEs (read) | OpenSSL 3.5.9 (`pkcs8`, `pkey`, `pkcs12`), the platform's PKCS#8/#12 export and import, `ssh-keygen` (keys, certificates, RFC 4716) | `chacha20-poly1305@openssh.com` key files and RC4 PKCS#12 PBEs are not read | [pkcs.md](pkcs.md) |
| `CryptoPolicy`, keys, two-phase signing | policy decisions per preset and rule | two-phase signatures and certificates verified by OpenSSL 3.5.9 | macOS login-keychain keys need an interactive session | [policy.md](policy.md), [keys.md](keys.md) |
| Key backends (`RecursiveAI.OneCrypto.Keys`): PKCS #11, gpg-agent, ssh-agent | every token, agent and fake-agent test of the `.Keys` suite: 184 tests, 0 failures (see [Keys](#keys-and-remote-signing-04)) | SoftHSM2 2.6.1 (Linux) and 2.7.0 (macOS); gpg-agent of GnuPG 2.4.4, 2.4.8 and 2.5.24; OpenSSH 9.6 ssh-agent (Linux) and the macOS system agent; signatures and decryptions checked against OpenSSL 3.0.13 and 3.5.9, `gpg`, `sqop` and `ssh-keygen -Y` | no locked-token test (SoftHSM2 never locks a PIN); Windows PKCS #11 refused; no hardware token; gpg-agent has no RSA-PSS | [keys.md](keys.md), [key-backend-review.md](key-backend-review.md) |
| Remote signing: Cloud Signature Consortium API v2.2 (`.Online.Csc`) | the spec's calls against a test server that follows the spec: 82 tests in the CSC classes, 81 passed, 1 opt-in (recording fixtures) | two-phase signature prepared, signed through the service in another process and completed, checked with OpenSSL | no live provider was available; the client never retries or redirects | [online.md](online.md#remote-signing-the-cloud-signature-consortium-api) |
| Issuer side: CA, CRLs and delta CRLs, RFC 3161 TSA and client messages, OCSP responder | profile, serial, status and nonce rules per RFC 5280 §5, 3161, 5816, 6960 | `openssl ts` 3.5.9 both ways (Ed25519 TSA keys ours only, OpenSSL cannot sign them), `openssl ocsp` 68/68, `openssl verify` and `crl -verify` for issued chains and CRLs | code-signing and S/MIME validity limits are our defaults | [issuance.md](issuance.md), [tsp.md](tsp.md), [ocsp-responder.md](ocsp-responder.md) |
| `RecursiveAI.OneCrypto.Online`: guarded transport, cache, RFC 3161, OCSP, CRL and AIA clients | record/replay fixtures for every client; SSRF guard cases (loopback, private, link-local, carrier-grade NAT, multicast, IPv4-wrapping IPv6, checked on the connected address and on every redirect) | OpenSSL 3.5.9 `ts`/`ocsp` 11 cases; a live run against public TSAs and a public CA's OCSP, CRL and AIA endpoints | revocation is fetched only after a path is chosen; nothing is fetched unless a call asks, and offline revocation stays unknown | [online.md](online.md) |
| Enrollment clients: ACME, EST, SCEP, CMP (`.Online.Enrollment`) and `Acme` | RFC 8555, 8737, 8738, 9773, 7030, 8894, 4210, 9483, 4211 sessions against an in-process server that checks every JWS and CMS, replayed recordings (ACME, EST, SCEP capabilities), guard cases (oversized answer, redirect to a private address, rubbish) for all three non-ACME clients, PBM and PBMAC1 recomputed independently | Pebble 2.10.3 (issue, renew, revoke both ways, ARI, EAB, rollover, `badNonce`, real `http-01` and `dns-01`), the globalsign EST test server 1.0.7, step-ca 0.30.2 SCEP, OpenSSL `cmp -port` mock (ML-DSA-65 keys included), Let's Encrypt staging account and order (opt-in) | no server accepts PBMAC1 or a KEM proof of possession (not implemented), so PBMAC1 has the independent MAC check only; step-ca does not answer SCEP GetCert; no public name to complete a Let's Encrypt issuance | [enrollment.md](enrollment.md) |
| `RecursiveAI.OneCrypto.Pdf`: PAdES B-B to B-LTA on OnePDF 1.29.0 | OnePDF's set of changed and unchanged signed PDFs through the bridge: no disagreement with OnePDF's own verdict; certification (DocMDP) levels with document time-stamps | `openssl cms`/`ts` 3.5.9 on the embedded CMS and time-stamps; poppler `pdfsig` 26.01.0 agrees for RSA and ECDSA signatures (it reports every EdDSA and ML-DSA signature as invalid, including those made by other PDF signers, so it is not an oracle for them); **Adobe Acrobat Reader** 2026.002.22031 (Windows, test root trusted): RSA B-LT/B-LTA, RSA-PSS B-LTA and ECDSA P-256 B-B/B-T/B-LT/B-LTA signatures valid, document time-stamps valid with LTV, the tampered control reported as altered; B-B reads "validity unknown" (no revocation evidence, by definition of the level) and B-T files sometimes read "errors in the formatting", but that verdict depends on the Reader session, not on the file: in a second, one-property-at-a-time sample set, of two files of the same kind one failed and one was accepted, the first set's failing file was later accepted unchanged, every signature, token and certificate in them is strict DER, they verify with `openssl cms`, and poppler `pdfsig` accepts all of them ([pdf.md](pdf.md#reader-compatibility)); Ed25519 is not supported by Reader (ISO/TS 32002), though the Ed25519 B-LTA document time-stamp is valid | EdDSA and ML-DSA signatures are judged by the bridge alone (OnePDF does not check them); ML-DSA in PDF is not yet standardised, so readers may report it as unverifiable. Separately, the ETSI verdict (`PdfDocument.ValidateEtsi`: EN 319 102-1 result, qualification, TS 119 102-2 report) runs on `.AdES` over the same files: the PAdES B-LT and B-LTA files the bridge writes judge `TOTAL-PASSED` at the matching level, a changed byte in the signed range does not (`PadesProcessTests`); `OneCrypto.Pdf.Tests` 203 run, 0 failed, 3 skipped (Linux x64). | [pdf.md](pdf.md) |
| `RecursiveAI.OneCrypto.AdES`: CAdES B-B to B-LTA (EN 319 122-1 V1.3.1) | 14 round trips over RSA, ECDSA, Ed25519 and ML-DSA keys at every level, detached and attached, two-phase signing, augmentation and archive time-stamp renewal; the archive imprint is rebuilt in the tests with the BCL's `AsnReader`, not the library's own slicing | OpenSSL 3.5.9 `cms -verify` accepts our B-B and B-T, and an OpenSSL-made CMS (with and without `-cades`) raised to B-LTA by us; **EU DSS 6.5.1** (release libraries on Java 25, black box, `tools/dss`): our B-B, B-T, B-LT and B-LTA read as CAdES-BASELINE-B/T/LT/LTA and validate TOTAL_PASSED against our test root with revocation fetched from a local responder, the OpenSSL-made B-LTA validates as CAdES-BASELINE-LTA, our verifier accepts what DSS signs at all four levels and our B-B that DSS augments to B-LTA; replay fixtures made by DSS are in `testdata/cades/dss` | the verifier is the CAdES-level check on core's validator; the EN 319 102-1 process and TS 119 102-2 reports are in `Validation`; detached signatures over a `Stream` run in constant memory (1 GiB: sign, verify and augment to B-LTA peak at 43–47 MiB resident, a changed last byte refused); the plugtest sets are not run yet | [cades.md](cades.md) |
| `RecursiveAI.OneCrypto.AdES`: ASiC-S and ASiC-E with CAdES, XAdES and time-stamp tokens, and archive manifests (EN 319 162-1 V1.1.1, §A.7) | container tests: mimetype first, stored, no extra field, wrong mimetype, tampered data object, extra unsigned file, zip bomb, unsafe names, duplicate entries, manifest rules; archive manifests written, renewed and checked (a changed data file, signature file, manifest or token, a broken link and a self-referencing manifest each fail closed); ASiC-XAdES written, raised in place and extended; fuzz target `asic` 2,204,605 in-process mutations in 60 s over five seeds (two with archive chains), 0 crashes (no coverage feedback: no libFuzzer host on that node) | **EU DSS 6.5.1**: our ASiC-S and ASiC-E containers with CAdES (B-B to B-LTA, one and two archive manifests, tampered data files) and with XAdES (B-B to B-LTA, raised in place, a second signature file) and the containers DSS makes: 46 recorded verdict comparisons, 46 identical, 0 different (61 test cases; replay fixtures in `testdata/asic/dss`) | the archive-chain check on its own evidence is ours (DSS reports the signature at CAdES-LTA and checks the manifest entry digests, as ours does); an ASiC-S time-stamp-only chain is judged by its tokens, not by the process | [asic.md](asic.md) |
| OpenPGP packets and armor (`RecursiveAI.OneCrypto.OpenPgp`) | every packet of RFC 9580 §5 with versions 3 to 6 of keys and signatures, RFC 9980 key and PKESK formats; RFC 9580 Appendix A and RFC 9980 Appendix A samples; a corpus of keys, certificates, signatures and messages written by GnuPG 2.4.4, 2.4.8 and 2.5.24, Sequoia `sq` 1.5.0, RNP 0.17.0, OpenPGP.js 6.3.2 and gosop 1.1.0: every file parses and writes back byte for byte; interoperability suite section "Packet parser": 48 successes, no failures | fingerprints agree with each tool's own listing | LibrePGP version 5 is read, never generated | [openpgp.md](openpgp.md) |
| OpenPGP messages: sign, verify, encrypt, decrypt, cleartext, streaming | RFC 9580 Appendix A (inline, cleartext, detached, OCB/EAX/GCM, Argon2 SKESK), RFC 9980 Appendix A.1–A.4, GnuPG-written messages in every legacy cipher, old SED, bzip2 and zlib; the interoperability suite through `onecrypto sop` ([sop.md](sop.md)): 251 tests | two-way through `sop` on the merged tree: GnuPG 2.4.8 42/0 and 2.5.24 42/0, RNP 0.17.0-3 54/0, Sequoia `sqop` 0.38.0 62/0, `gosop` 1.1.0 (GopenPGP 3.0.0) 81/0, OpenPGP.js 6.3.2 72/0 with 4 not supported by it (passed/failed). Streaming at 1 GiB: peak resident set 51,112 KiB to encrypt, 99,664 KiB to decrypt, 41,236 KiB to inline-sign and 43,724 KiB to inline-verify, against 43,916, 100,688, 40,812 and 43,524 KiB at 128 MiB | **RFC 9580 §12.4**: the library verifies with RSA keys of 1024 to 2047 bits (flagged, `key.rsa.weak-from`) and does not look at the size of a certifying primary key; it decrypts with a weak RSA key without a warning. 59 interoperability cells where Sequoia succeeds and we do not ([sop.md](sop.md)); GnuPG 2.5.24 does the same operation in 56 of them and cannot in 3 for a technical reason. **RSA PKCS#1 v1.5 key transport:** a bad padding and a bad checksum differ by timing (|t| 40.9, the platform's RSA throws); no constant-time claim. Kyber PKESK over NIST or Brainpool curves: `AlgorithmNotSupportedException` | [openpgp.md](openpgp.md), [sop.md](sop.md), [decryption-review.md](decryption-review.md) |
| OpenPGP keys: generation, edits, revocation, certification, secret-key protection, two-phase signing | every profile with and without a password through signing, encryption, revocation, certification and password change; suite sections "Key Generation" (205 successes, no failures) and "Revocations" (88 successes, no failures) | passed/failed/not applicable: GnuPG 2.4.8 121/0/8, GnuPG 2.5.24 113/0/16, RNP 0.17.0-3 93/0/4, `sqop` 302/0/6, `gosop` 237/0/83, OpenPGP.js 272/0/48 (cells the other side cannot run are not applicable). Three-process two-phase signing verified by us, `sqop` and GnuPG 2.5.24: 46/0; GnuPG 2.4.8: 36/0 | n/a causes are the oracle's (version 6 keys, native Ed25519, unprotected ECDH subkeys in 2.5, a terminal prompt in the 2.5 build's `--gen-revoke`, no `update-key` in `gosop`), see openpgp.md | [openpgp.md](openpgp.md) |
| LibrePGP (read in full; written only for recipients that need it) | draft-koch-librepgp-06: version 5 keys and signatures, OCB Encrypted Data, SKESK v5, Kyber keys read; GnuPG-made fixtures | GnuPG 2.4.8 31/0 (2 skipped: no RNP in that run); GnuPG 2.5.24 with RNP 0.17.0-3: 34/0 (7 skipped: the 2.5.24 oracle build writes no bzip2, RNP does not import version 5 keys); our OCB messages open in GnuPG 2.5.24 | Sequoia cannot read OCB Encrypted Data, so the 3 production cells with version 5 keys score Failure for us (GnuPG writes and reads the same container); Kyber over NIST/Brainpool curves is not supported | [openpgp.md](openpgp.md) |
| GnuPG home and cert-d | `pubring.kbx` 45/45, key files 126/126, legacy rings and ownertrust of GnuPG 2.2.45, 2.4.4, 2.4.8 and 2.5.24 homes, cert-d 13/13 | `gpg` signature and decryption checks 8/8 with 2.4.8 and 2.5.24 (re-run on the merged tree: pass), Sequoia `sq` 1.5.0 lists, merges and waits on our lock 4/4 (re-run: pass) | unsettled keybox fields are listed in the document; an update that only adds unhashed subpackets is not merged | [gnupg-home.md](gnupg-home.md) |
| OpenPGP trust: classic and flow models | 162 generated scenarios (90 classic, 72 flow), 30 of each random; 10,000-node graph within limits | classic model against `gpg --with-colons` 2.4.8 and 2.5.24, flow model against `sq pki authenticate` 1.5.0: 162 of 162 agree or are the two documented deviations below | deviations: a revoked or expired ultimate key vouches for nothing here and a certification dated after the reference time is ignored (GnuPG scenarios c44 and c27) | [openpgp-trust.md](openpgp-trust.md) |
| Key discovery: WKD, HKP, VKS (`.Online`) and `KeyDiscovery` | the drafts' examples; recorded WKD (both methods, missing policy, 404), HKP and VKS exchanges; filtering of hostile key responses | 5 of 5 opt-in live checks (WKD, HKP and VKS endpoints, about 14 requests); no HKP server was available as an oracle | HKP version 1 only; the live checks never run in CI | [online.md](online.md) |
| Autocrypt Level 1 | the specification's examples (setup message, header values, gossip) | GnuPG 2.4.8 opens the specification's setup message and ours, and we open one it makes (the 2.5.24 oracle build lacks zlib and cannot open the specification's message); no Autocrypt client was available as an oracle | header handling and peer-state rules are tested against the specification's text and our own round trips | [autocrypt.md](autocrypt.md) |
| Browser (WebAssembly) | the browser suite in headless Chromium (Chrome for Testing 156.0.8078.80): 13 areas, including 920 Wycheproof signature verifications, 153 x509-limbo validations and 778 certificates; compared case by case with Node and a native run, 1,940 cases, 0 differences | n/a | the browser runtime has no AES, so encrypted PKCS#8, PKCS#12 and OpenSSH keys cannot be opened there (typed `AlgorithmNotSupportedException`) | [browser.md](browser.md) |
| Android (trimmed app on an API 35 x86_64 emulator) | the phone smoke, 13 steps: curves, AEAD and key wrap, KDFs, ML-KEM, ML-DSA/SLH-DSA/LMS/XMSS, X.509 parse and validate, CMS sign/verify/encrypt/decrypt, OpenPGP keys, messages and post-quantum, `Crypto.Load`, scan, fallbacks; 13/13 pass, 0 unsupported; the printed availability table matches `android-x64` | n/a | the emulator is x86_64 under KVM; no device, no arm64 run; trimming only, no NativeAOT run | [availability.md](availability.md) |
| iOS (trimmed Mono app on an iOS 27.0 simulator, iPhone 17, arm64) | the same phone smoke, 13 steps; 13/13 pass, 0 unsupported; the printed availability table matches `ios-arm64` (AES-CCM not supported by the platform). The whole smoke takes about 5 s, of which XMSS H10 key generation is 4.2 s. The device NativeAOT build (`ios-arm64`) compiles with 0 warnings but is not run | n/a | simulator only, no device; NativeAOT compile-only (the simulator RIDs do not support it) | [availability.md](availability.md) |
| `Crypto.Load` | 159-file corpus (OpenSSL, `ssh-keygen`, platform exports), 0 misclassifications | n/a | OpenPGP, age and minisign files are not loaded yet | [load.md](load.md) |

## Release gate run (0.3)

Run on one tree on a 32-core Linux x64 machine (.NET 10.0.402), with the oracles pinned in the repository's tool scripts. The suite ran twice, as hosted CI does with the system OpenSSL 3.0.13 and with OpenSSL 3.5.9, which has ML-KEM and ML-DSA.

| Project | OpenSSL 3.0.13 (total / passed / failed / skipped) | OpenSSL 3.5.9 |
|---|---|---|
| `OneCrypto.Tests` | 1405 / 1312 / 0 / 93 | 1407 / 1366 / 0 / 41 |
| `OneCrypto.OpenPgp.Tests` | 713 / 686 / 0 / 27 | 719 / 705 / 0 / 14 |
| `OneCrypto.Online.Tests` | 305 / 296 / 0 / 9 | 305 / 296 / 0 / 9 |
| `OneCrypto.Pdf.Tests` | 165 / 159 / 0 / 6 | 165 / 162 / 0 / 3 |

The OpenPGP counts on 3.5.9 include the 6 tests added for the two fixes of this run; the OpenSSL 3.0 column ran before them. What the skips are:

- **Opt-in runs** (all platforms): the live public-endpoint checks (`ONECRYPTO_ONLINE_LIVE`, 9 in `.Online`), the million-iteration and 1–2 GiB vectors (`ONECRYPTO_LONG_VECTORS`, `ONECRYPTO_BIG_VECTORS`: 6), the two large streaming checks of CMS (`ONECRYPTO_STREAM_BYTES`; the OpenPGP 1 GiB runs are in the table above), the validator differential (`ONECRYPTO_DIFF_CASES`), the PDF corpus, Acrobat sample-set and DER-walk directories (3 in `.Pdf`), and the tests that need `ONECRYPTO_GPG` or `ONECRYPTO_SQ` (13 in `.OpenPgp`). With `gpg` 2.5.24 and `sq` 1.5.0 supplied, the OpenPGP project runs 711 passed and 1 failed: the specification's Autocrypt setup message does not open in the 2.5.24 oracle build, which was built without zlib; with `gpg` 2.4.8 the Autocrypt tests pass (32 of 32).
- **What OpenSSL 3.5.9 cannot do** (31 in the core project): sign or open CMS forms without signed attributes for EdDSA and ML-DSA, X25519 and X448 key agreement and ML-KEM recipients, `ts -reply` with an Ed25519 key, CompressedData (it was built without zlib). Those forms are covered by our own reader and writer.
- **Platform**: the one test that needs a platform without AES-CCM.
- **OpenSSL 3.0 only**: tests that need ML-KEM or ML-DSA (and `openssl` features of 3.5) skip rather than fail: 52 in the core project, 13 in `.OpenPgp`, 3 in `.Pdf`.

**Platform smokes** on the same tree: NativeAOT publish for linux-x64 with warnings as errors, no trim or AOT warning, and the smoke app runs (including key discovery and Autocrypt); the browser-wasm smoke app runs under Node and its availability table matches [availability.md](availability.md); the browser suite in headless Chromium (Chrome for Testing 156.0.8078.80) passes 1,940 cases in 13 areas, with 0 differences against Node and 0 in the judged areas against a native run (17 expected platform differences: the browser has no AES, and uses the managed RSA, ECDSA and SHA-3 fallbacks).

**Interoperability scoreboard**: [sop.md](sop.md#the-scoreboard).

## Keys and remote signing (0.4)

Run on one tree on a 32-core Linux x64 machine (.NET 10.0.402) and on an Apple-silicon Mac (.NET 10.0.403), each suite twice on Linux: with the system OpenSSL 3.0.13 and with OpenSSL 3.5.9.

| `OneCrypto.Keys.Tests` | total / passed / failed / skipped |
|---|---|
| Linux x64, OpenSSL 3.0.13, gpg 2.4.4 | 184 / 182 / 0 / 2 |
| Linux x64, OpenSSL 3.0.13, gpg 2.5.24 | 184 / 182 / 0 / 2 |
| Linux x64, OpenSSL 3.5.9, gpg 2.4.4 | 184 / 183 / 0 / 1 |
| Linux x64, OpenSSL 3.5.9, gpg 2.5.24 | 184 / 183 / 0 / 1 |
| Linux x64 (development host), OpenSSL 3.6.2, gpg 2.4.8, no `sqop` | 184 / 179 / 0 / 5 |
| macOS arm64, OpenSSL 3.5.9, SoftHSM2 2.7.0, system ssh-agent, no GnuPG | 184 / 134 / 0 / 50 |

The skips: one test that needs a mechanism the token lacks (SoftHSM2 has them all, so it skips everywhere); one Ed25519 CMS check that OpenSSL 3.0 cannot make (OpenSSL 3.0 rows only); on the development host, three Sequoia cross-checks (no `sqop`) and Ed448 (gpg 2.4.8 cannot make such keys); on macOS, 46 gpg-agent tests (no GnuPG installed) and the three Sequoia cross-checks. The gpg-agent tests need the environment `tools/oracles/gpg-agent-home.sh` sets up for GnuPG 2.5 (its libraries on the library path).

- **Two-phase signing across processes.** 14 tests in `OneCrypto.Keys.Tests` prepare a CMS or OpenPGP signature in one process, sign it with the PKCS #11 token or through gpg-agent in a second, and complete it in a third; all pass with gpg 2.4.4 and 2.5.24. The CSC client does the same through the test service (`CscInteropTests`, 7 tests, all pass).
- **Other suites on the same tree** (total / passed / failed / skipped; OpenSSL 3.0.13, then 3.5.9): `OneCrypto.Tests` 1409 / 1316 / 0 / 93 and 1411 / 1370 / 0 / 41; `OneCrypto.Online.Tests` 389 / 379 / 0 / 10 for both (live checks and fixture recording are opt-in); `OneCrypto.OpenPgp.Tests` 737 / 710 / 0 / 27 and 737 / 723 / 0 / 14; `OneCrypto.Pdf.Tests` 172 / 166 / 0 / 6 and 172 / 169 / 0 / 3.
- **Platforms.** The NativeAOT smoke app publishes for linux-x64 with warnings as errors and no trim or AOT warning, and runs with SoftHSM2 present (its PKCS #11 smoke passes), the agent smoke and the CSC call (`csc info Ok`). The browser-wasm smoke app runs under Node and its availability table matches. The browser suite in headless Chromium (Chrome for Testing 156.0.8078.80) agrees with Node on all 1,940 shared cases; against the native run only the platform probes differ (17, all listed, none in a judged area).
- **Package** (as of the 0.4 gate; each stable release is checked against the one before it, 1.1.1 against 1.1.0, for all nine packages). `dotnet pack` built all six packages then, with package validation against 0.4.0-preview.1 for all six (`PackageValidationBaselineVersion` in each project file), `.Keys` included. 0.4.0-preview.2 adds API only and needs no compatibility suppressions. Against 0.3.0-preview.2, the one reported break was the move of `SkippedSubkeyComponent` in 0.4.0-preview.1.
- **Gaps.** No locked-token test (SoftHSM2 never locks a user PIN; the return-code mapping is tested directly). PKCS #11 on Windows is refused. No hardware token or card in the test set. No live CSC provider. The cloud KMS adapters are not released.

## Azure Key Vault keys

`RecursiveAI.OneCrypto.AzureKeyVault` (see [Azure Key Vault keys](keys-azure.md)), run on Linux x64 (.NET 10.0.400) with OpenSSL 3.5.9 as the black-box verifier and GnuPG 2.4.8.

| `OneCrypto.AzureKeyVault.Tests` | total / passed / failed / skipped |
|---|---|
| No credentials in the environment (stand-in service and recorded session) | 127 / 86 / 0 / 41 |
| Sandbox vault settings present (RSA 2048 and P-256 keys, plus created P-384, P-521, RSA 3072 and RSA 4096 keys) | 127 / 126 / 0 / 1 |

The one skip is the recorder, which runs only when a target file is named. Live: RSA PKCS #1 v1.5 and PSS and ECDSA signatures with SHA-256, SHA-384 and SHA-512 (both encodings for ECDSA) verified by the library, the platform and `openssl dgst`; RSAES-OAEP (SHA-1, SHA-256) and PKCS #1 v1.5 decryption of messages made by the platform and by `openssl pkeyutl`; CMS SignedData (verified by `openssl cms`), EnvelopedData opened in the vault (OpenSSL-made messages included); a CA key in the vault issuing a leaf (checked by `openssl verify`), also in two phases; PAdES (report valid); OpenPGP signatures (checked by GnuPG) and message decryption; a two-phase signature whose second phase ran in a separate process. The stand-in service adds RSA 3072 and P-384/P-521 keys, every error outcome, retry on throttling and a vault returning a bad signature. The recorded session replays through the SDK's pipeline in order, and a test proves it carries no token, secret or account identifier.

The 18 live cases of `LiveSizesTests` (P-384, P-521, RSA 3072, RSA 4096) cover signatures with every hash and padding or encoding (library, platform and `openssl dgst`), RSA OAEP SHA-1/SHA-256 and PKCS #1 decryption (platform and `openssl pkeyutl` ciphertexts), CMS SignedData, a vault CA with leaf issuance in one and two phases, and a two-phase signature with the second phase in a separate process; the keys are created per run and deleted and purged afterwards.

Gaps: Managed HSM, HSM-protected keys and secp256k1 were not tried against the real service; no key agreement or post-quantum key type exists in the service; no Sequoia `sq` check of the OpenPGP signature; the tool `onecrypto` does not open vault keys; no arm64 run.

The NativeAOT smoke app for the package (`tests/AzureAotSmoke`) publishes for linux-x64 with warnings as errors and no trim or AOT warning, and runs.

## Speed

Ratio = OneCrypto time ÷ the fastest managed .NET library for the row (BouncyCastle 2.7.0; also Konscious 1.3.1 and Isopoh 2.0.0 for Argon2 and `System.Formats.Asn1` for ASN.1), lower is faster. The bar is a geomean of at most 1.0 per area and no row above 1.25. Measured for this release with BenchmarkDotNet on an AMD Ryzen 9 7950X3D (x64) and an Apple M2 (arm64), .NET 10.0.403, on exclusive benchmark jobs that passed the publishability check (x64: CPU busy mean at most 7.1%, worst 5 s sample at most 12.0%; arm64: at least 91% idle before each run). Method, allocations and the native comparators are in [benchmarks.md](benchmarks.md). Path validation is also reported against the platform's offline `X509Chain`, which calls native code: 1.21 on x64 and 0.55 on arm64, not part of the bar.

| Area | x64 | arm64 |
|---|---|---|
| Ed25519 sign / verify | 0.59 / 0.87 | 0.49 / 0.89 |
| Ed448 sign / verify | 0.51 / 0.62 | 0.65 / 0.90 |
| X25519 / X448 agreement | 0.70 / 0.50 | 0.77 / 0.73 |
| OCB, EAX (geomean) | 0.19 | 0.12 |
| AES key wrap / unwrap | 1.40 / 1.34 (exception 2) | 0.30 / 0.30 |
| Argon2 / scrypt | 0.41 / 0.89 | 0.47 / 0.89 |
| Camellia CBC encrypt / decrypt | 2.26 / 1.13 (exception 1) | 2.27 / 1.16 (exception 1) |
| ASN.1 certificate / 50k-element SEQUENCE (vs `AsnReader`) | 0.90 / 0.89 | 1.05 / 0.98 (exception 4) |
| X.509 parse / verify (geomean) | 0.43 / 0.83 | 0.44 / 0.31 |
| CMS sign / verify / envelope (geomean) | 0.16 / 0.26 / 0.46 | 0.34 / 0.17 / 0.10 |
| PKCS#12 load / PKCS#8 decrypt | 0.19 / 0.21 | 0.11 / 0.20 |
| Certificate path validation | 0.84 | 0.56 |
| RFC 3161 time-stamp verify (geomean; worst row) | 0.86; 1.57 (exception 3) | 0.34; 1.10 |
| OpenPGP sign / verify / encrypt / decrypt (geomean; worst row) | 0.17; 0.87 | 0.13; 0.85 |

The post-quantum rows are unchanged since 0.5 and are listed in their own sections below. The curve span operations allocate nothing. The platform-gap fallbacks are reported, not gated (they run only where the platform lacks the algorithm): on x64 SHA-3 0.68 and ChaCha20-Poly1305 1.44 against BouncyCastle; the SHA-3 row is not measured on arm64, where the platform has no SHA-3 to compare with. The legacy decrypt-only ciphers are reported only.

Documented exceptions to the bar:

1. **Camellia** encrypts at about 2.3× and decrypts at about 1.1× BouncyCastle. OneCrypto's Camellia never indexes a table with secret data (its S-box is computed with an AES instruction and nibble shuffles), while table-driven implementations leak through the cache. CBC encryption is a serial chain that parallel blocks cannot shorten.
2. **AES key wrap on x64** is 1.40× (unwrap 1.34×): RFC 3394 key wrap is a chain of dependent single-block AES calls, and the cost is the platform's per-call overhead; OneCrypto does not reimplement AES.
3. **ECDSA P-256 verification** on x64, worst rows: 1.60× for a certificate, 1.58× for a CMS message and 1.57× for a time-stamp token. Verification calls the platform's ECDSA; the area geomeans meet the bar.
4. **ASN.1 parsing on arm64** has an area geomean of 1.01 (certificate 1.05, 50k-element sequence 0.98, at full iteration counts), just above the 1.0 bar and inside the row limit; the same code measured 0.95 and 0.91 at the previous release, and 0.90 and 0.89 on x64. It allocates a quarter of what `AsnReader` does per certificate (448 against 1,816 bytes).

## ML-KEM (FIPS 203)

OneCrypto's own implementation, used on every platform ([pq.md](pq.md#ml-kem-fips-203)). Counts are cases run / passed / failed / skipped.

| Suite | Result |
|---|---|
| NIST ACVP `ML-KEM-keyGen-FIPS203` | 75 / 75 / 0 / 0 |
| NIST ACVP `ML-KEM-encapDecap-FIPS203` | 165 / 165 / 0 / 0 |
| NIST ACVP `ML-KEM-encapDecap-FIPS203-tr1` (seed and expanded decapsulation, key checks) | 261 / 261 / 0 / 0 |
| Wycheproof `mlkem_{512,768,1024}_test` | 200, 201, 202 cases, all passed |
| Wycheproof `_encaps_test` | 261, 265, 269 cases, all passed |
| Wycheproof `_keygen_seed_test` | 100 each, all passed |
| Wycheproof `_semi_expanded_decaps_test` | 9 each, all passed |
| C2SP CCTV intermediate values | 12 checks per set, all passed |
| C2SP CCTV modulus (every invalid encapsulation key) | 775, 780, 1040 keys, all rejected |
| C2SP CCTV strcmp, unlucky sampling | 1 vector per set each, all passed |
| C2SP CCTV accumulated, 10,000 tests per set | hash matches for all three sets |
| openssl 3.5.9 (derive from seed, then each side decapsulates the other's ciphertext) | 3 sets x 3 rounds, no difference |
| Platform `MLKem` (where present) | 5 rounds per set, keys, secrets and implicit-rejection secrets equal |

The suites ran on x64 Linux; on macOS arm64 the CCTV files pass as well (the NIST and Wycheproof files were not fetched there).

**Speed (indicative, `class: heavy` runs on shared machines, not publishable).** Median time per operation, ours / BouncyCastle 2.7.0, ratio below 1 is faster; ours allocates nothing on the span path, BouncyCastle 12 to 32 KB per call.

| Operation | x64 (512 / 768 / 1024) | arm64 (512 / 768 / 1024) |
|---|---|---|
| Key generation from a seed | 0.59 / 0.59 / 0.54 | 0.78 / 0.79 / 0.77 |
| Encapsulation | 0.85 / 0.82 / 0.74 | 1.09 / 1.10 / 1.06 |
| Decapsulation | 0.73 / 0.74 / 0.67 | 0.96 / 0.95 / 0.94 |

On arm64, encapsulation is above the bar's geomean of 1.0 (worst row 1.10, inside the 1.25 row limit): a two-way `AdvSimd` four-way Keccak now exists there but moves no row beyond the noise (indicative Apple M2 runs of the same build with the vector path off and on, ratios to BouncyCastle: encapsulation 1.10 / 1.07 / 1.03 off and 1.07 / 1.10 / 0.96 on for 512 / 768 / 1024, decapsulation 0.96 / 0.95 / 0.92 and 0.93 / 0.95 / 0.88, key generation 0.80 / 0.79 / 0.76 and 0.78 / 0.80 / 0.72); matrix sampling is a small part of an encapsulation, so the remaining gap is outside the Keccak permutation. The platform's `MLKem` was not available on either machine, so no native row. Machines: x64, a 32-thread Linux host with .NET 10.0.402 and load 1 to 9 during the runs; arm64, an Apple-silicon Mac with .NET 10.0.403 and load 4 to 10.

## Robustness

Every parser has a fuzz target (`fuzz/`). All 30 targets ran 600 s each on the 0.4 tree, libFuzzer with SharpFuzz, four at a time with their own work directories, with no crash, hang or memory blow-up and no finding. The three added since 0.3 are `agents` (the Assuan, S-expression and ssh-agent readers), `csc` (Cloud Signature Consortium responses) and `pkcs11attrs` (lengths and attributes a PKCS #11 module reports). Every finding made during development is a committed regression test. Limits are on by default. The batches were built before the last small changes of the release (a type move in `.OpenPgp` and the help text of the tool), which touch no parser.

| Target | Executions | Coverage features | | Target | Executions | Coverage features |
|---|---|---|---|---|---|---|
| agents | 6,451,254 | 5,355 | | pem | 23,366,526 | 1,683 |
| asn1 | 19,812,203 | 7,328 | | pgpkey | 227,035 | 7,276 |
| autocrypt | 1,916,848 | 7,690 | | pgpmessage | 250,763 | 8,557 |
| bzip2 | 2,130,425 | 892 | | pgppacket | 11,318,839 | 9,531 |
| cms | 5,653,597 | 16,100 | | phc | 25,650,040 | 282 |
| cmsenv | 2,479,035 | 10,811 | | pkcs11attrs | 25,915,986 | 1,389 |
| csc | 12,864,046 | 3,535 | | pkcs12 | 15,268,993 | 4,744 |
| gnupghome | 14,584,000 | 9,183 | | pkcs8 | 15,758,168 | 4,133 |
| hkpindex | 7,404,296 | 6,688 | | placeholder | 1,116,141 | 16,702 |
| keys | 21,172,971 | 4,379 | | ssh | 1,409,729 | 2,568 |
| load | 7,057,318 | 8,795 | | trust | 1,042,921 | 12,353 |
| ocsp | 17,883,891 | 4,714 | | tsa | 16,124,239 | 9,567 |
| ocspresp | 21,308,447 | 5,225 | | validate | 7,932,757 | 14,297 |
| online | 11,032,014 | 12,594 | | verify | 2,996,673 | 418 |
| pades | 367,324 | 38,107 | | x509 | 13,883,344 | 9,867 |

The slowest targets are the ones that build keys or whole messages (`pgpkey`, `pgpmessage`, `pades`).

## Platforms

The per-platform availability of each algorithm (linux-x64 with OpenSSL 3.0 and 3.5, osx-arm64, browser-wasm) is generated by the test suite and checked so it cannot drift: [availability.md](availability.md). NativeAOT (linux-x64, osx-arm64) and the browser (WebAssembly under Node, and the browser suite in headless Chromium) run in CI.

## Inventory scan

`onecrypto scan` (docs/scan.md) is checked against its committed corpus (`tests/OneCrypto.Scan.Tests`: the expected algorithm and verdict per file, hostile archives stopped by the limits with typed issues), its CBOM against the CycloneDX 1.6 JSON schema, and its TLS probe against a local OpenSSL `s_server` that does and does not offer `X25519MLKEM768`, and against public endpoints that do.

## Fix commands

`onecrypto fix` (docs/fix.md) is checked three ways.

- **Tests** (`tests/OneCrypto.Fix.Tests`): each verb on its own files; scan, fix, scan again over the committed scan corpus (the asset is post-quantum afterwards and its finding is gone); a CMS message re-encrypted to an ML-KEM certificate and opened again with the new key (EnvelopedData, AuthEnvelopedData, PEM input); `--from scan.json` through the command line (a dry run writes nothing, `--apply` writes into `--out`, an existing result is never overwritten, a damaged scan result is a usage error).
- **Other tools, black box** (`tools/fix/interop.sh`, `tools/fix/pgp-sq.sh`, `tools/fix/stream.sh`): OpenSSL reads, verifies and (3.6) decrypts what the fixes write; `ssh-keygen` reads the rotated key; poppler `pdfsig` reads the PDF (it lists the ML-DSA signature as invalid because it cannot verify ML-DSA CMS; our verifier accepts it); Sequoia `sq` 1.5.0 opens an OpenPGP message re-encrypted to an RFC 9980 certificate (ours and its own), exchanges messages with a key rotated to carry an ML-KEM subkey in both directions, and verifies a re-signed detached signature (11 of 11).
- **Memory:** re-encrypting a 1 GiB CMS EnvelopedData message peaks at about 51 MiB resident and a 1 GiB OpenPGP message at about 111 MiB, and OpenSSL 3.6.2 decrypts the CMS result to the same bytes.

The reader behind `--from` has a fuzz target (`fixfrom`).

## Constant time

Secret-handling code is written without secret-dependent branches, memory indices or early exits, and each secret-handling primitive has a dudect-style timing test (fixed-vs-random classes, Welch's t-test; [timing.md](timing.md)).

- **Release runs (0.3, publishable):** every group ran at 1,000,000 measurements per class (Blowfish as two halves of 500,000) in exclusive benchmark jobs on x64 and arm64. Results per target are in [timing.md](timing.md#results-03-release-runs-publishable).
  - **Claimed on both machines:** Ed25519/Ed448 signing, X25519/X448, Camellia-256, CAST5, Blowfish, Twofish decryption, AES-OCB/EAX/KW, the OpenPGP session-key checksum glue, OpenPGP secret-key unlock and the CMS CBC padding check, with secret data and secret keys.
  - **Claimed on arm64 only; x64 pending a publishable run:** Twofish and Camellia-128 key setup, ChaCha20-Poly1305 and IDEA with secret data, and the ChaCha20-Poly1305 key targets (withdrawn on x64 for 0.4: a publishable 0.4 x64 run flagged `encrypt-key-17B` 6.49 and `decrypt-wrong-tag-key-100B` 8.43; under investigation). Each flagged in at least one 0.3 x64 run, by 0.1–15 ns. The causes were found for 0.4 (the platform's zeroing inside the timed key-setup call, a store-to-load pattern in the ChaCha20-Poly1305 fallback that is now fixed, and a harness effect for IDEA), and the 0.4 arm64 run passes everywhere; the 0.4 x64 runs were not publishable ([timing.md](timing.md#results-04-release-runs)).
  - **No claim:** the RSA PKCS #1 session-key path, which has a residual in the platform's RSA decryption.
  - **Argon2i** keeps its claim from the 0.1 runs on both machines; it is not part of the release groups.
- **ML-KEM (indicative short runs, 100,000 measurements per class, x64 and arm64):** no secret-dependent branch or index in key generation from a seed, encapsulation and decapsulation, and no division by a variable value. Measured on x64 and arm64 with every target below the 4.5 threshold ([timing.md](timing.md#ml-kem)): decapsulation under keys that differ in the secret vector and implicit-rejection value, with valid and with invalid ciphertexts; the implicit-rejection path (the same key given a valid and an invalid ciphertext); encapsulation with a secret message; the secret stage of key generation with a secret sigma. The claim does not cover the duration of sampling the public matrix, which depends on the public seed rho and is therefore different for different keys. Not yet a publishable-run claim.
- **Argon2id** uses data-dependent memory access after its first half-pass by design (RFC 9106 §3.4); only Argon2i is data-independent.

This library has not been independently audited.

## Post-quantum signatures: SLH-DSA

SLH-DSA (FIPS 205) is OneCrypto's own implementation on every platform; see [pq.md](pq.md).

| Area | Vectors and checks | Result |
|---|---|---|
| Key generation | NIST ACVP `SLH-DSA-keyGen-FIPS205`, 12 sets x 10 | 120 run, 0 failed |
| Signature generation | ACVP `SLH-DSA-sigGen-FIPS205` and `-tr1`: external pure and pre-hash and internal interfaces, hedged and deterministic, every set, all 12 pre-hash functions | 624 + 624 run, 0 failed (`s` sets in full) |
| Signature verification | ACVP `SLH-DSA-sigVer-FIPS205` and `-tr1`: modified R, FORS, hypertree, message, too short, too long | 504 + 504 run, 0 failed |
| OpenSSL 3.5.9 | every set, both directions (their signature verifies with us, ours with them, a key of theirs imported, a key of ours imported); deterministic signatures with a context byte-identical to OpenSSL's | 12 of 12 sets pass (24 tests, 0 failed) |
| Platform `SlhDsa` (OpenSSL 3.5.9 behind it) | same, both directions | 12 of 12 sets pass |
| Constant time | dudect-style targets for signing and key generation, [timing.md](timing.md#slh-dsa-signing-and-key-generation-indicative-runs) | x64: the four signing targets run pass (max abs t 1.98); arm64: eight of nine targets pass (max abs t 3.62); one was flagged before the Keccak permutation was reworked (SHAKE-128f signing with a varying SK.seed, 9.18, control 1.70); on the current code it passes (2.31, control 2.29, paired fixed seeds 1.61, N = 4,000, one Apple M2 run), cause of the earlier flag not found, see [timing.md](timing.md#the-arm64-shake-128f-sign-sk-seed-flag-re-examined) |
| Platforms | NativeAOT smoke (zero warnings, round trips for SHAKE-128f and SHA2-128f), browser-wasm smoke under Node 26 (the same round trips) | pass |

The claim, where it stands: no secret-dependent branch, loop bound or array index in SLH-DSA signing and key generation, and no flagged difference on the targets that pass above. It covers OneCrypto's code plus the platform SHA-2 and OneCrypto's Keccak as called; verification takes public data only. It does not cover the platform's SHA-2 beyond what the targets exercise, nor power or electromagnetic channels.

**Speed against BouncyCastle** (indicative, heavy-class run on a loaded x64 machine, in-process quick job; ratio is ours divided by BouncyCastle, below 1 is faster):

| Sets | key generation | signing (hedged) | verification | allocated per signing |
|---|---|---|---|---|
| SHAKE 128s, 128f, 192s, 256f | 0.84 to 0.92 | 0.79 to 0.88 | 0.84 to 0.87 | 0.5 to 7 KB (BouncyCastle 0.8 to 45 MB) |
| SHA2 128s, 128f, 192s, 256f | 1.32 to 1.41 | 1.26 to 1.32 | 1.40 to 1.45 | 0.6 to 7 KB (BouncyCastle 0.8 to 45 MB) |

The SHA2 sets are above the speed bar: the platform's SHA-2 cannot resume from a stored state, so every tweakable hash hashes the padded seed block again (two compressions instead of one for F), which a managed SHA-2 with a stored state avoids. OneCrypto does not write a managed SHA-2 for this.

## Post-quantum in the formats

| Area | Check | Result |
|---|---|---|
| Composite ML-KEM | the draft's published vectors (revision 24) for the six implemented pairings: decapsulate the published ciphertext, rederive the public key, re-export the private key | 6 / 6 |
| ML-KEM PKCS#8 (RFC 9935) | seed, expanded and both forms round-trip; OpenSSL 3.6.2 keys load and our keys load in OpenSSL (public keys agree) for ML-KEM-512/768/1024; a mismatching both form is refused | pass |
| SLH-DSA | PKCS#8 (RFC 9909 §6) read by OpenSSL; a self-signed certificate made by the library verifies in OpenSSL; a CMS SignedData made by the library verifies in `openssl cms -verify` | pass |
| HSS/LMS, XMSS, XMSS^MT | certificate and CMS signing and verification through the state store; a corrupted signature is rejected; an exhausted store releases no signature | pass; no external implementation was available for signing |
| CMS KEMRecipientInfo | ML-KEM-768 and composite ML-KEM-768 with X25519 round-trip through `CmsRecipient.Kem` and `CmsDecryptionKey`; the ML-KEM message in the scan corpus is now written by the library | pass |
| FIPS mode | SLH-DSA verification and ML-KEM encapsulation go to the platform and the library's own code is not called; without a platform implementation the answer is `AlgorithmNotSupported` | pass under OpenSSL 3.0.13 (platform has none) and 3.5.9 (platform has them) |
| Policy | presets, advisories, CNSA 2.0 rejections and flags (`PostQuantumPolicyTests`) | pass |
| Constant time (indicative, x64, one machine under load) | key-interface ML-KEM-768 decryption, valid against near-miss ciphertext, 200,000 measurements: max \|t\| 2.22; composite ML-KEM-768+X25519 decapsulation: max \|t\| 1.37; arm64 (macOS, same targets, same N): 2.11 and 2.74; threshold 4.5 | pass |

Full test projects on a Linux x64 node: OpenSSL 3.0.13, OneCrypto.Tests 1,445 passed / 0 failed / 234 skipped, Keys.Tests 124 / 0 / 60, Pdf.Tests 166 / 0 / 6, Scan.Tests 113 / 0 / 2; OpenSSL 3.5.9, OneCrypto.Tests 1,532 / 0 (after a fix to a test-only counter) / 148, Keys.Tests 125 / 0 / 59, Scan.Tests 114 / 0 / 1. The skips are platform and oracle skips of tests of the platform's own ML-KEM, ML-DSA and SLH-DSA, and of OpenSSL features newer than the installed version. On macOS arm64 (OpenSSL 4.0.3 as `openssl`), OneCrypto.Tests: 1,468 passed, 187 skipped, 24 failed; all 24 are `TimeStampTests.OpenSslVerifiesWhatOurAuthorityIssues`, an `openssl ts` check unrelated to post-quantum code that passes under OpenSSL 3.0.13 and 3.5.9. Not covered: the RSA-OAEP and Brainpool composite ML-KEM pairings.

### ML-DSA and composite ML-DSA in the formats

| Area | Check | Result |
|---|---|---|
| Composite ML-DSA | the 18 published vectors of draft-ietf-lamps-pq-composite-sigs-19 (signature with and without context verifies, wrong context and tampered signatures refuse, the private key gives the published public key and signs verifiably) | 18/18 |
| Composite ML-DSA | key, certificate, PKCS#8, `Crypto.Load` and CMS SignedData round trips (Ed25519, Ed448, ECDSA P-256, RSA-2048) | pass |
| ML-DSA PKCS#8 | seed, expanded and both forms round trip; inconsistent both-form refused; OpenSSL 3.6.2 reads all three forms and its keys load | pass |
| ML-DSA two-phase | external mu: state serialises, signer sees 64 bytes, result verifies as a plain signature, altered mu refused on read | pass |
| ML-DSA certificates, requests, CMS | `OpenSslInteropTests`, `OpenSslSignedDataTests`, `KeyInterfaceCmsTests` on the library's own ML-DSA | pass on OpenSSL 3.5.9 |
| Full projects, Linux x64 node, OpenSSL 3.5.9 | OneCrypto.Tests 1,380 passed / 6 failed / 205 skipped (the 6 are `LegacyCipherInteropTests`: the node's 3.5.9 build has no legacy provider); Keys.Tests 124 / 0 / 60; Pdf.Tests 169 / 0 / 3; Scan.Tests 114 / 0 / 1 | as stated |
| NativeAOT | `tests/AotSmoke` publish, linux-x64, zero warnings; run prints `ok` | pass |
| Browser suite, native | `post-quantum` area against OpenSSL 3.6.2 fixtures (ML-DSA-65, SLH-DSA certificates, CMS signed by both, a KEMRecipientInfo message to ML-KEM-768) and generated composite, LMS and XMSS certificates | 9/9 |
| Constant time (indicative, x64 AMD Ryzen 9 7950X3D, node under load, 200,000 measurements) | two-phase ML-DSA-65 `SignMu`, fixed against random mu: max \|t\| 1.97 and 2.05 (two runs); KEM glue 1.65, composite 2.14 | pass |
| XML-DSig and XAdES (`RecursiveAI.OneCrypto.AdES`) | W3C Canonical XML 1.0/1.1 and Exclusive examples: 10 run, 2 skipped (non-UTF-8 octets; internal DTD); signature-wrapping and hostile-input corpus (XSW1–8 shapes, comment injection, KeyInfo/algorithm substitution, XXE, entity, depth and width bombs, 400 mutations) all refused or reported uncovered; XAdES B-B to B-LTA with renewal, two-phase signing, certificate substitution | EU DSS 6.5.1 (black box): our enveloped, enveloping, detached B-B, B-T, B-LT (detected as LT), B-LTA and renewed B-LTA signatures all have intact signatures, references and time-stamps; DSS-made enveloped, enveloping and detached B-B verify in ours | indication INDETERMINATE only because DSS has no anchor for the test root; XPath Filter 2.0 accepted only as a subtract of `ds:Signature`; no XPath 1.0/XSLT; archive-stamp `Include` form not evaluated; plugtest sets and the full differential batch pending | [xmldsig.md](xmldsig.md), [xades.md](xades.md) |

## Release gate run (0.5)

The post-quantum release was checked on x64 (Ubuntu-family Linux, AMD Ryzen 9 7950X3D, .NET 10.0.403) and arm64 (macOS, Apple M2, .NET 10.0.403). Counts are tests run / failed / skipped.

| Check | Result |
|---|---|
| Speed against BouncyCastle 2.7.0, publishable runs | ML-KEM 0.68 (x64) and 0.90 (arm64) geomean, ML-DSA 0.86 and 0.94, SLH-DSA 0.90 to 0.98 (SHAKE sets below 1; SHA2 sets 1.28 to 1.40 on x64, accepted deviation) and 0.61 to 0.65, SHAKE/SHA3 0.69; LMS SHA-256 on x64 1.48 to 1.66, arm64 sign 0.35 (deviation, same cause as the SLH-DSA SHA2 sets); [benchmarks.md](benchmarks.md#results-05-release-gate-publishable) |
| Timing evidence, publishable runs | ML-KEM, ML-DSA, ML-DSA two-phase, LM-OTS/WOTS+/LMS and Keccak targets on x64 and arm64: every target below 4.5 (largest 3.83); SLH-DSA on x64 at 4,000 signatures: SHAKE-128f all targets (largest 3.24; the informational two-fixed-seeds pair, 9.62, is public chain-step variation, and the matched pair is 0.90), SHA2-128f `sign-sk-prf` 1.82 and `keygen-sk-seed` 1.56, SHA2-192f `sign-sk-seed`, control and matched at most 1.87; not run: SHA2-192f `sign-sk-prf` and `keygen-sk-seed`, SHA2-128f `sign-sk-seed`, control and matched, and the SHA2 sets on arm64; [timing.md](timing.md#results-05-release-gate-publishable) |
| arm64 test projects (macOS) | OneCrypto.Tests 1,795 / 2 / 179 (the two failures were the Brainpool composite vectors, which now report `AlgorithmNotSupported` and pass as a typed refusal there); Keys.Tests 184 / 0 / 105; Pdf.Tests 172 / 0 / 6; Scan.Tests 115 / 0 / 3 (the TLS-probe handshake tests skip on macOS, whose TLS stack has no TLS 1.3) |
| OpenPGP tests, x64 | 777 / 0 / 18 skipped (oracle-gated) |
| Fuzzing, 600 s per target, one process each | `pq` 3.25 M executions, `sigstate` 0.61 M, `hashsig` 1.49 M, `scan` 2.93 M, `fixfrom` 25.1 M, `pgppacket` 13.4 M, `pgpkey` 0.26 M, `x509` 18.0 M; no crashes in the final round. A first `pgpkey` round found that merging a certificate with itself added packets when it held the same User ID twice; fixed, with a committed test input |
| NativeAOT smoke app (linux-x64) | 170 runs (100 in sequence, 40 in parallel groups of eight, 30 first), 0 failures, no core dumps |
| Package validation | the six published packages pack with validation against 0.4.0-preview.2: additions only (1.0.0: against 0.5.0-preview.1, additions only; `.AdES`, `.Files` and `.AzureKeyVault` are new) |

## File formats (`.Files`)

| Area | Check | Result |
|---|---|---|
| age | C2SP CCTV `age/testdata` at `50a8ecf2` | 147 run, 147 passed, 0 skipped |
| age | age 1.4.0 and rage 0.13.0, both directions: X25519, hybrid `mlkem768x25519`, armor, ssh-ed25519, scrypt (age), ssh-rsa encrypt | 24/24 |
| age | ssh-rsa decrypt | not supported: typed `AlgorithmNotSupportedException` (the platform's RSA has no OAEP label); documented in `files.md` |
| minisign, signify, SSHSIG | minisign 0.12, signify (OpenBSD, Debian 32-1.1build1) and OpenSSH 10.2 `ssh-keygen -Y`, both directions, protected keys, `find-principals`, namespace and identity rejection | 31/31 |
| Sigstore | sigstore-conformance `bundle-verify` fixtures at `acb38c9e` through our own runner | 70 cases, 70 passed (the fixture `intoto-with-custom-trust-root` has a negative time-stamp serial number; the core parser accepts it) |
| Constant time | `age X25519 identity` and `X-Wing (age mlkem768x25519)`, see [timing.md](timing.md#age-recipients-indicative) | X25519 unwrap max abs t 1.85, X-Wing decapsulation valid vs near-miss 1.75 (100,000 per class, x64, indicative) |
| Large files | 1 GiB age encrypt and decrypt, peak resident memory | 1 GiB: peak RSS 41 to 44 MiB for encrypt and decrypt, X25519 and hybrid (x64, indicative) |

## Release gate run (1.0): OpenPGP, file formats, enrollment, key backends

Run on one tree (the head of the release branch) on Linux x64 (.NET 10.0.403, 8-core leases). Oracles as they report themselves: GnuPG 2.4.8 and 2.5.24 (built from the release tarballs with zlib and bzip2; compression lists `ZIP, ZLIB, BZIP2`), `sq` 1.5.0 (sequoia-openpgp 2.4.1, RustCrypto backend), `sqop` 0.38.0 (nettle backend, the interoperability suite's own build, and a second build on the pure-Rust backend with the experimental post-quantum algorithms), RNP 0.17.1 (Debian package, with the matching Botan 2), OpenPGP.js 6.3.2 (through our driver `tools/oracles/pgpjs6/sop.mjs`, Node.js 26.13.0), `gosop` 1.1.0 (GopenPGP 3.0.0), OpenSSL 3.5.9, age 1.4.0, rage 0.13.0, minisign 0.12, signify (OpenBSD, Debian 32-1.1build1), OpenSSH 10.2 `ssh-keygen`, SoftHSM2 2.6.1, Pebble 2.10.3, step-ca 0.30.2, globalsign/est 1.0.7.

### OpenPGP

| Row | Check | Result |
|---|---|---|
| Interoperability suite (251 tests, 14 sections) through `onecrypto sop`, with `sqop` (nettle), `sqop` (pure Rust, post-quantum) and `gosop` as drivers | scores per driver over all cells | `onecrypto` 1,368 success, 114 failure, 613 neutral, 9 unknown; `sqop` (nettle) 1,305 / 186 / 613; `sqop` (Rust) 1,412 / 73 / 613; `gosop` 1,281 / 210 / 613 |
| Cells where Sequoia (either build) succeeds and we fail | the list of the 0.3 run | the same 59, none new: 36 RSA primary-key sizes, 6 RSA subkey verification sizes (1024 to 2047 bits), 9 RSA subkey decryption sizes, 5 SHA-1 collision signatures, 3 LibrePGP OCB production cells; each explained in [sop.md](sop.md#the-scoreboard) |
| Cells where Sequoia and GnuPG agree and we fail | | none |
| Post-quantum (RFC 9980) cells: 53 tests with ML-KEM, ML-DSA or SLH-DSA | ours / `sqop` (Rust) / `sqop` (nettle) / `gosop` | ours 97 success, 0 failure; Sequoia (Rust) 96 success, 1 failure; the nettle build and `gosop` 50 success, 47 failure each (no post-quantum support) |
| `OneCrypto.OpenPgp.Tests` with GnuPG 2.5.24, `sq` 1.5.0 and `sqop` | total / failed / skipped | 777 / 0 / 0 (with GnuPG 2.4.8: 777 / 0 / 0) |
| Key management and message matrices through `sop` against `sqop`, `gosop`, OpenPGP.js 6.3.2 | cells passed / failed / unsupported | `sqop` 366 / 4 / 12, `gosop` 285 / 6 / 103, OpenPGP.js 326 / 6 / 62; every failure is the `pq-subkey` profile (an ML-KEM subkey on a classical key), which none of the three can decrypt to; for `gosop` and OpenPGP.js the cell where they re-extract our certificate and compare it with ours also differs |
| Keys and messages with GnuPG | `gpg-keys.sh` / `gpg-messages.sh` / `librepgp-interop.sh`, both directions | 2.5.24: 113 / 42 / 39 passed, 0 failed (16 not applicable, 2 skipped); 2.4.8: 115 / 42 / 35 passed, 0 failed (14 not applicable, 3 skipped) |
| Keys and messages with RNP 0.17.1 | `rnp-keys.sh` and `rnp-messages.sh` | 93 and 54 passed, 0 failed (4 not applicable) |
| 1 GiB through `onecrypto sop` (random input, SEIPD v2) | peak resident set | encrypt 47 MiB, decrypt 97 MiB, inline-sign 42 MiB, inline-verify 44 MiB; both round trips identical |

The skips: GnuPG (2.4.8 and 2.5.24 alike) does not read a version 6 password-encrypted message (`unknown version 6`), the Kyber cases need GnuPG 2.5 (2.4.8 row), and RNP does not import version 5 keys.

The `pq-subkey` cells are the documented behaviour of other tools (see [openpgp.md](openpgp.md)): GnuPG, `gosop`, OpenPGP.js and the nettle build of `sqop` import a certificate with an ML-KEM subkey and encrypt to its classical subkey, but cannot open a message addressed to the ML-KEM subkey.

### File formats

Run on the same tree: `OneCrypto.Files.Tests` 240 total, 240 passed, 0 failed, 0 skipped, with the C2SP CCTV age vectors (147 files at `50a8ecf2`) and the sigstore-conformance fixtures (`acb38c9e`) fetched. Our own runner over the 70 `bundle-verify` cases: 70 passed. age 1.4.0 and rage 0.13.0 both directions: 24 / 24 (X25519, hybrid `mlkem768x25519`, armor, ssh-ed25519, scrypt, ssh-rsa encrypt); minisign 0.12, signify and `ssh-keygen -Y`, both directions: 31 / 31. 1 GiB of random data through age: X25519 encrypt 3.5 s at 43.8 MiB peak, decrypt 3.5 s at 43.0 MiB; hybrid encrypt 22.5 s at 45.1 MiB, decrypt 4.7 s at 44.3 MiB; round trips identical.

### arm64 (Apple M2, macOS, .NET 10.0.403)

| Check | Result |
|---|---|
| `OneCrypto.OpenPgp.Tests` (no GnuPG, Sequoia or RNP on the machine, so the oracle-gated tests skip) | 777 total, 0 failed, 35 skipped. A first run failed 9 tests, every RFC 9980 key and message that uses SHA3-256: macOS has no SHA-3 in the platform, and OpenPGP hashing asked the platform for it. Fixed by computing SHA3-256 and SHA3-512 with the core Keccak fallback when the platform lacks them, and by naming the hash for policy checks without asking the platform. |
| `OneCrypto.Files.Tests` (CCTV age 147 files, sigstore-conformance fixtures at `acb38c9e`) | 240 total, 240 passed, 0 failed, 0 skipped |
| sigstore-conformance `bundle-verify`, our runner | 70 / 70 |
| age 1.4.0 and rage 0.13.0 (darwin-arm64 releases), both directions | 24 / 24 |
| minisign 0.12 and `ssh-keygen -Y` (OpenSSH 10.3), both directions | 26 / 26; the 5 signify cells did not run (signify has no macOS build here) |
| 1 GiB through age, peak resident set | X25519 encrypt 49.8 MiB (2.1 s), decrypt 48.0 MiB (2.4 s); hybrid encrypt 50.5 MiB (2.5 s), decrypt 49.3 MiB (2.7 s); round trips identical |

The age, rage and minisign release archives were fetched on the machine; their SHA-256 digests as downloaded: age `4df1e454…4876`, rage `d2a49d2b…4a7a`, minisign `89000b19…aac63`.

### Enrollment

`OneCrypto.Online.Tests` against Pebble 2.10.3, step-ca 0.30.2 (SCEP), the globalsign EST server, OpenSSL 3.5.9's CMP mock and Let's Encrypt staging: 477 total, 476 passed, 0 failed, 1 skipped (the CSC fixture recorder, which runs only when a target directory is named). That includes every Pebble flow listed in [enrollment.md](enrollment.md) and the ML-DSA-65 CMP exchanges. The staging run made one throwaway account and one order for a name nobody here controls, read the authorization (`tls-alpn-01`, `dns-01`, `http-01`, `dns-persist-01`; ARI offered) and deactivated the account; nothing was recorded. Pebble refuses an ML-DSA-65 certificate request (`badCSR`: its Go verifier does not know the algorithm), so the ACME client reports why and falls back to ECDSA P-256. step-ca answers SCEP `GetCert` with HTTP 500 and the client reports `Rejected`.

### Key backends

`OneCrypto.Keys.Tests`: 184 total, 0 failed; GnuPG 2.4.8 as the agent: 179 passed, 5 skipped; GnuPG 2.5.24: 180 passed, 4 skipped. SoftHSM2 2.6.1 (PKCS #11), gpg-agent, OpenSSH 10.2 `ssh-agent` and the CSC test service all run; the 14 two-phase tests (prepare in one process, sign in a second with the token or the agent, complete in a third) and the 7 CSC tests pass. The skips: one test that needs a mechanism SoftHSM2 has; three Sequoia cross-checks when `sqop` is not supplied; Ed448 under GnuPG 2.4.8.

## Release gate run (1.0): primitives, validation, CMS, robustness, platforms

Run on the 1.0 tree (OneCrypto.Tests and the other test projects, .NET 10.0.402 on Linux x64 and 10.0.403 on macOS arm64). Oracles: OpenSSL 3.5.9 built from the release tarball (and the node's system OpenSSL 3.5.5 where a zlib build was needed), Go 1.26.8, Botan 3.10.0, Wycheproof `d17cc89f`, C2SP CCTV `50a8ecf2` and `b88c4b20`, ACVP-Server `c719d09b`, x509-limbo `1080e565`, BetterTLS `bc5adea1`, NIST PKITS, CAVP SHA-3. Every run was a `heavy` lease of 8 cores (3 on the Mac).

| Row | Result |
|---|---|
| Core project, Linux x64, vectors on | 1,802 tests: 1,738 passed, 0 failed after the fixes below (6 legacy-provider failures in the first run were a test path bug: the legacy provider was looked for in `lib` on a `lib64` install), 58 skipped (Botan not on that node 18; forms OpenSSL 3.5.9 cannot make or open 12; zlib build for CompressedData; opt-in long runs) |
| Re-runs, Linux x64 | Wycheproof-through-the-models, AES modes and curve interop on the pinned OpenSSL library, Botan LMS/XMSS (18) and the RSA unreduced-signature test: 27/27 passed; CompressedData two-way with OpenSSL 3.5.5 (zlib): 19 passed, 7 skipped (X25519/X448 key agreement and ML-KEM recipients that OpenSSL cannot make or open) |
| Wycheproof | ML-DSA verify 180/210/241 and sign 86/105/96 and 73/78/69; ed25519 210, ed448 87, x25519 518 and x448 510 (key encodings: 537/518/529/510 in `asn` and `pem` forms), chacha20_poly1305 325 (316 run, 9 not applicable), camellia_cbc 216, aes_eax 240, aes_wrap 165, aes_kwp 254, KMAC256 261; RSA signature, PSS and ECDSA files on the platform and on the managed verifier: RSA 9,699 cases (7,307 run, 2,392 skipped for hashes the platform cannot name) and ECDSA 13,654 (11,214 run, 2,440 skipped) per path, 0 failed; the signature corpus through the models: 16 files, 792 keys, 5,701 signatures, 0 failures |
| ACVP, CCTV, CAVP | ML-DSA keyGen 75, sigGen 360 + 720 (tr1), sigVer 180; SLH-DSA in full: keyGen 120, sigGen 624 + 624, sigVer 504 + 504; LMS keyGen 9, sigGen 20 + 42, sigVer 8 + 8; ML-KEM files in 33 vector tests, 0 failed; CCTV ed25519 914 (172 accepted, 742 rejected, consistent); SHA-3 and SHAKE 4,642 in all 20 CAVP files; 0 failed |
| ASN.1 against `AsnReader` | 4,000,000 generated valid inputs: 0 differences; 4,000,000 mutated: 46 differences where the oracle accepts and we refuse (44 GeneralizedTime fraction forms, 2 object identifiers), none the other way; Wycheproof 62,680 and x509-limbo 40,194: 0 |
| Path validation | x509-limbo 9,802 cases, PKITS 245/247 (the two DSA cases), BetterTLS 9,572, all as asserted by the tests; differential with OpenSSL 3.5.9 and Go 1.26.8 over 19,357 cases: 18,918 agree, 439 differ, 435 of them equal the corpus expectation and 4 are documented ([validation.md](validation.md)); no unexplained difference |
| CMS, time-stamps, OCSP with OpenSSL 3.5.9 | signed data 55 passed, 12 skipped; enveloped 19 passed, 7 skipped (forms OpenSSL cannot make or open), and CompressedData two-way with a zlib OpenSSL 3.5.5 passes; EC key agreement 12; time-stamps 89 (12 skipped: `ts -reply` with Ed25519); OCSP responder 68; CA 30; X.509 interop 15; ML-DSA, ML-KEM and SLH-DSA interop 2, 6, 24; `.Online` against OpenSSL `ts` and `ocsp`: 452 passed, 26 skipped (live and container cases), 0 failed |
| Fuzz, 43 targets, libFuzzer with SharpFuzz, executions / coverage features | 30 targets ran 600 s each (executions from 319,765 for `sigstate` to 22,587,073 for `phc`, features from 123 to 50,107), 0 findings; `minisign` and `online` first found one bug each (below) and, re-run on the fixed tree for 600 s, finished with 0 findings (`online` 12,435,172 / 12,981, `minisign` 17,859,067 / 198); the other 11 ran once: the last five (`autocrypt` 1,718,427 / 8,360, `hkpindex` 8,332,493 / 6,704, `pkcs11attrs` 24,238,898 / 1,443, `agents` 5,278,474 / 5,531, `csc` 11,746,062 / 3,989) ran 580 s; `pgpmessage` 146,677 / 8,140, `pgpkey` 198,650 / 7,290, `gnupghome` 15,579,118 / 9,155, `bzip2` 1,482,287 / 890, `trust` 1,126,853 / 13,066, `enroll` 16,503,164 / 3,188 (600 s each); 0 crashes, hangs or memory blow-ups in any of the 43 |
| OnePDF's changed and unchanged signed PDFs through `.Pdf` | 172 tests: 169 passed, 3 skipped (environment-gated corpus directories), 0 failed; the 117 comparisons with OnePDF are among the passes |
| NativeAOT, linux-x64 | publish with warnings as errors: 0 warnings; smoke 100 runs, 0 failures; Azure smoke publishes with 0 warnings and runs |
| NativeAOT, osx-arm64 | the ILCompiler step reports 0 warnings; the smoke ran 20 times, 0 failures; the Xcode linker step printed module-cache errors for a missing temporary directory and exited 1, but wrote the binary; availability table matches `osx-arm64` |
| WebAssembly and browser | the smoke under Node 26.13.0 runs and its availability table matches `browser-wasm`; headless Chromium 156.0.8078.80: 14 areas, 1,956 shared cases, 0 differences between Chromium and Node, 18 platform-probe differences against native, none in a judged area |
| macOS arm64, Apple M2, 3 cores, OpenSSL 3.5.9 built on the machine | core 1,802 tests: 1,717 passed, 82 skipped, 3 failed (see below); AdES 285: 221 passed, 64 skipped; Pdf 173: 167 passed, 6 skipped; Scan 115: 112 passed, 3 skipped; HappyPath 86 passed; Fix 54 passed; Keys 184: 79 passed, 105 skipped (no GnuPG, SoftHSM2 or agents on that run); Online 478: 452 passed, 26 skipped; AzureKeyVault 127: 86 passed, 41 skipped |

**What the gate found, fixed with tests.**

- **`online`** (fuzz, 4,037,357 executions): a redirect to a host with no valid internationalised form threw `UriFormatException` out of the network guard; it is now refused with a reason.
- **`minisign`** (fuzz): a comment with a bare carriage return lost one on every write and re-read, so a parsed signature did not write back to itself; such a comment is now refused.
- **RSA signatures at or above the modulus on macOS.** The platform's PKCS #1 verification reduces an unreduced signature modulo n and accepts it (Wycheproof `SignatureMalleability`, `rsa_signature_*` cases 244 and 245, 4 files). The library now refuses any RSA signature that is not exactly the modulus length and below it before the platform sees it, in X.509, OpenPGP, SSH and Sigstore verification; a test builds the shifted form of a signature. (The managed fallback and the CMS path already did.)
- **SHA-3 digests in AdES.** ASiC manifests, CAdES and time-stamp imprints named SHA-3 through the platform's one-shot hash, which has no SHA-3 on macOS, so a SHA-3 reference could not be checked there. They now use the library's digest function, which falls back to the built-in sponge; test vectors pin the FIPS 202 digests of "abc".

**Skipped or failing on the Mac, not defects.** `BetterTlsTests` needs the BetterTLS suite, whose fetch needs Go (not on the Mac); it ran on Linux (9,572). `CbcBadPaddingTakesAsLongAsGoodPadding` is a timing assertion that failed under load on a 3-core machine mid-suite (bad padding 1,250 ticks, good 584) and passed when re-run alone; the dudect-style evidence is in [timing.md](timing.md). The core skips there are the vectors that need a platform SHAKE to drive a generator (CCTV ML-DSA accumulated), and the OpenSSL forms listed above.

The 1 GiB streams and 2 GiB KDF vectors ran on Linux in a separate heavy chunk (streams 27/27).

## AdES validation, Trusted Lists and qualification

- **Validation process** (`tests/OneCrypto.AdES.Tests/Validation`): cases written against EN 319 102-1 text for each process and sub-indication, including an expired signer rescued by a signature time-stamp, revoked before and after the proof of existence, a weak algorithm with and without an archive time-stamp, and missing revocation data answering `INDETERMINATE/TRY_LATER`.
- **Trusted Lists** (`tests/.../TrustedLists`, `Qualification`): the recorded list of lists and five member lists parse; a tampered list is refused; status at past instants follows the history; hostile DTDs and limits; qualification on synthetic lists. **Signatures verify for real** (`TrustedListXmlSignatureVerifier`): the list of lists and the five member lists verify with their published signing certificates, and a tampered list is refused. **Real certificate:** the list of lists' signing certificate (DigitalSign Qualified CA G1) matches a service in the recorded Portuguese list (`testdata/tl/tl-pt.xml`); the list's own qualifiers contradict (QCForESig with QCForESeal), so the specified answer is `Indeterminate`, and with the eSig qualifier removed it is a qualified seal certificate (`RealCertificateTests`).
- **TS 119 102-2 report**: validates against the published XSD (`tools/fetch-ades-schemas.sh`).
- **EU DSS 6.5.1 differential** (`tools/oracles/dss-diff`, the DSS libraries run through `tools/oracles/eu-dss.sh`, JDK 25): five generated PAdES cases, offline, same anchors and times: B-B passes, B-LTA passes, tampered B-LTA `TOTAL-FAILED/HASH_FAILURE`, signer revoked without proof of existence `INDETERMINATE/REVOKED_NO_POE`: identical on both sides. Documented deviation: an expired signer certificate, validated thirty years later with only revocation data issued before the expiry, is `OUT_OF_BOUNDS_NO_POE` here (EN 319 102-1 §5.2.6.4 step 7 and its NOTE 8 call a certificate known not revoked only when status was published after the expiry) and `OUT_OF_BOUNDS_NOT_REVOKED` in DSS. Zero unexplained differences.
- **Anchored EU DSS 6.5.1 differential** (`tools/oracles/eu-dss.sh`, JDK 17, our test roots anchored): 39 cases over CAdES and XAdES B-B to B-LTA (ours and DSS-made), ASiC-S/E with both signature kinds, tampered and revoked: 39 identical, 0 differences.
- **Fuzz** (60 s mutation smoke): `xades` 186,359 executions, `asic` 2,995,272, `tl` (with the signature check) 196,931; no crashes. NativeAOT smoke publish: 0 warnings, run prints ok.
