# Fuzzing

One executable (`fuzz/OneCrypto.Fuzz`) holds one target per input surface. SharpFuzz instruments `RecursiveAI.OneCrypto.dll`; libFuzzer drives it.

| Target | Input | Surface |
|---|---|---|
| `asn1` | a rules/mode byte, then ASN.1 bytes | the span reader over every type, the element model, the stream reader and its OCTET STRING stream, BER-to-DER |
| `pem` | a mode byte, then text | strict and lax PEM parsing and write/parse round trip |
| `cms` | a mode byte, then a CMS blob (or, with mode bits `10`, a time-stamp response) | BER-to-DER conversion, CMS SignedData parsing, signer verification with chain building, streamed verification and streaming decompression with their async twins, time-stamp response checks |
| `x509` | a structure byte, then its encoding | certificates, CRLs and their entries, certification requests, attribute certificates, every typed extension value (parse, encode, parse again), names, general names, public keys with signature checks |
| `cmsenv` | a content-type byte, then a ContentInfo | EnvelopedData, AuthEnvelopedData, AuthenticatedData, EncryptedData, DigestedData and CompressedData parsed and opened with fixed keys; streamed decryption and verification, each with its async twin required to reach the same verdict and the same plaintext |
| `tsa` | a structure byte, then octets | the time-stamp authority handler end to end (every granted token must verify against its own request), and the time-stamp request, response and TSTInfo parsers |
| `ocspresp` | a structure byte, then octets | the OCSP responder handler end to end, CA-signed and delegated (every successful response must verify and echo the request), and the CA's certification request path |
| `ocsp` | a structure byte, then its encoding | OCSP requests, responses, basic responses and CertIDs, with signature checks against embedded certificates |
| `keys` | a serialised two-phase signing state | `PreparedSignature` and `PreparedSignedData` decode, re-encode identity and signature checks against whatever decodes |
| `pkcs8` | a structure byte, then bytes or PEM text | PrivateKeyInfo with every key conversion, EncryptedPrivateKeyInfo with decryption under tight cost caps, legacy and PKCS#8 PEM private keys |
| `pkcs12` | a PFX | structure, MAC check (both kinds), decryption of every safe, every bag type |
| `ssh` | a structure byte, then bytes or text | OpenSSH public keys (blob, authorized_keys line, RFC 4716 text), certificates with signature check, private key files with a bcrypt round cap |
| `sshkrl` | a surface byte, then a key revocation list, or a public key and a signature blob | the KRL reader, checks of a key and a certificate, update and rewrite to the same verdicts; FIDO, WebAuthn and `ssh-dss` signature checks |
| `sshkex` | a surface byte, then a key-exchange value or group | sntrup761 public keys, ciphertexts and stored secret keys; finite-field DH groups chosen by the peer (`FromSafePrime`) and peer public values |
| `load` | a file as `Crypto.Load` takes it | the sniffing table and every container parser behind it (PEM, DER/BER, PKCS#8, PKCS#12, PKCS#7 bags, OpenSSH, X.509 objects), with a password callback that always answers |
| `scan` | a file name chosen by the first byte, then the file | the inventory scan with every detector and small limits: nothing escapes, depth limit holds, the CBOM writer accepts the result |
| `fixfrom` | a scan result as JSON | the reader behind `onecrypto fix --from`: only the documented refusals escape, every finding it returns prints back |
| `agefile` | an age file (binary or armored) or an age recipient or identity string | the header, armor and payload reader with a hybrid and an X25519 identity: only `AgeException` escapes |
| `minisign` | a minisign or signify key or signature file | typed parse errors only; a parsed minisign signature writes back to itself |
| `sshsig` | an armored SSHSIG or an `allowed_signers` file | typed parse errors only; the cryptographic check never throws on a parsed signature |
| `sigstore` | a Sigstore bundle or trusted-root JSON | typed parse errors only; verification of a parsed bundle against an empty trusted root reports, never throws |
| `tl` | an EU Trusted List (XML) | `TrustedListParser.TryParse`/`Parse` agree, and walking every service's status history raises nothing but the typed parse error |
| `phc` | an Argon2 PHC string | `Argon2Phc.TryParse`/`Parse`, and that anything which parses formats back to the same text |
| `sigstate` | the bytes of a signature state file | `FileSignatureStateStore` read and reserve: a counter inside the capacity or `SignatureStateException`, never another exception, and a reservation advances the counter by what it returns |
| `hashsig` | scheme byte, public key, message, signature | `Lms`, `Hss`, `Xmss` and `XmssMt` `Verify`: a bool for every input, never an exception |
| `pq` | operation and set byte, then a key, signature or ciphertext | the ML-KEM, ML-DSA, SLH-DSA and composite decoders and verifiers: a bool or a typed `CryptographicException`, never another exception |
| `pades` | a signed PDF with its document security store and time-stamps, behind a header carrying the reference time and the trust anchor | OnePDF's parser, the signature layout checks, the store reader, the CMS and time-stamp verifiers and the path validator behind `PadesVerifier`; a result must never be `bridge-error` and never more lenient than OnePDF |
| `xades` | a signed XML document (enveloped, detached; B-B to B-LTA) behind a header carrying the reference time and the trust anchor | the XML parser and its limits, the canonicaliser, the XML-DSig verifier and the XAdES verifier with time-stamps and path validation; a result never throws, and a valid report has every reference resolved and matching |
| `asic` | an ASiC-S or ASiC-E ZIP file with its mimetype entry, data objects, manifests and CAdES signatures or time-stamp tokens | the container reader and its limits, the mimetype and manifest rules, write-back of a read container, and the verifier's reports; a read may fail only with a typed finding and a verification may only return a report |
| `placeholder` | a (mutated) PDF, behind a byte choosing the reserve and a jitter | OnePDF's `AddSignaturePlaceholder` and `PdfSignatureHole.Fill`: only typed errors, the update extends the input, the reported digest is that of the two ranges, a fill changes the hole and nothing else, a wrong offset or an oversized CMS is refused without a write |
| `online` | a surface byte, a status, length flags, a header block, then a body | the HTTP response handling of the online clients: the fetcher (redirects, size and truncation limits, the RFC 9111 cache with validators and stale-on-error), the time-stamp, OCSP, CRL and issuer-certificate interpretation of what it returns, and the Cache-Control, HTTP-date and recorded-exchange parsers; nothing may throw |
| `pgppacket` | a surface byte, then packets or armor text | the OpenPGP packet parser and its typed fields (every accepted stream must write back byte for byte, in memory and through the stream reader's frame operations), transferable-key grouping, ASCII armor decode and encode, and the armor stream read in tiny pieces |
| `pgpmessage` | a surface byte, then a message, detached signature or cleartext message | decrypting and verifying messages with a fixed test key and password: every packet nesting (encrypted, compressed, one-pass, literal), SEIPD v1 and v2, OCB Encrypted Data, signature checks and the cleartext framework. Only the typed exceptions may escape; KDF costs are capped small |
| `pgpkey` | a surface byte, then a key, certificate or serialised two-phase signature | unlocking the secret keys of a certificate (S2K parameters and protected key material from the input, Argon2 costs capped small), evaluating and merging certificates, and decoding a prepared signature then completing it with junk. Only the typed exceptions may escape |
| `gnupghome` | a surface byte, then a keybox, private-key file, trust database, owner-trust text or legacy keyring | the GnuPG home readers: an accepted keybox must write back byte for byte and every OpenPGP blob is read as a key; a key file is parsed, unlocked under a small S2K budget and its key objects built; typed errors only |
| `bzip2` | a bzip2 stream | the bzip2 decompressor: any input either decodes (output capped at 64 MiB) or raises `InvalidDataException`; nothing else may escape |
| `trust` | a mode byte, a root count, owner-trust bits, then a bundle of OpenPGP certificates | the trust network builder, the flow model and the classic model under small limits; typed parse and limit errors only, and no path may carry a non-positive amount |
| `autocrypt` | a surface byte, then header text, key data or a setup message | Autocrypt header values (an accepted header must write back to the same header and be valid as gossip), the peer update and gossip rules, the recommendation, and opening a setup message with a fixed code; typed results only |
| `pkcs11attrs` | a kind byte, then two length-prefixed attribute values | the public key a PKCS #11 module's object attributes describe (RSA modulus and exponent, EC parameters and point, Ed25519/Ed448 points as a bare point or a DER OCTET STRING): only a key or null may come out, never an exception |
| `agents` | a surface byte, then what a gpg-agent says after its greeting, an S-expression, an ssh-agent key list or an ssh-agent signature reply | the Assuan reader (line, reply and data limits, percent-escapes, inquiries), the canonical S-expression reader and the public-key and signature readers built on it, and the ssh-agent framing; only the typed agent errors may escape |
| `hkpindex` | a surface byte, then an HKP index, a policy file or address text, or key bytes | the HKP machine-readable index parser (bounded entries and User IDs), the Web Key Directory policy and address readers, and the discovery filter on hostile key responses (no secret keys kept, the certificate cap holds) |
| `csc` | a call byte, a status byte, then the body a service sends | the Cloud Signature Consortium client reading hostile answers: `info`, `credentials/list`, `credentials/info`, `credentials/authorize`, `signatures/signHash`, and opening a credential and signing with it; nothing may throw but `CscSigningException`, and a signature is released only if it verifies against the credential's certificate |
| `enroll` | a reader byte, then the body an enrolment server sends | the ACME JSON documents (directory, order, authorization, challenge, account, problem, renewal information, certificate chain), a CMP response through a whole `ir` exchange, the SCEP capabilities and CA certificate answers, the EST certificate, CSR-attribute and multipart answers: only `EnrollmentException` and the typed parse exceptions escape |
| `verify` | a case byte, then a signature or a public key | the verify-only managed RSA (PKCS#1 v1.5, PSS) and ECDSA (P-256 and Brainpool, DER and fixed-width) verifiers, and their public-key validation |

Only the library's typed exceptions (and `OperationCanceledException`) may come out of a target. Any other exception, a hang (`-timeout`) or a memory blow-up (`-rss_limit_mb`) is a finding.

## Running

    export ONECRYPTO_FUZZ_TOOLS=/path/to/tools     # holds fuzz/libfuzzer-dotnet and sharpfuzz/sharpfuzz
    export ONECRYPTO_FUZZ_WORK=/path/to/workdir    # builds, corpora, findings; must be outside the checkout
    fuzz/run.sh cms 600                            # fuzz the CMS target for 10 minutes
    fuzz/run.sh replay cms some-input...           # run saved inputs once, without libFuzzer

`run.sh` builds the harness in release mode into `$ONECRYPTO_FUZZ_WORK/bin`, writes seeds into `$ONECRYPTO_FUZZ_WORK/corpus/<target>/`, instruments the library, and runs libFuzzer. Findings land in `$ONECRYPTO_FUZZ_WORK/findings/<target>/`. Per-input timeout and memory limit: `FUZZ_TIMEOUT` (10 s) and `FUZZ_RSS_MB` (1024). Extra arguments after the corpus directory go to libFuzzer. Run one fuzz process at a time.

The tools:

* `libfuzzer-dotnet`: the C++ host from the SharpFuzz project, compiled with `clang++ -fsanitize=fuzzer`.
* `sharpfuzz`: `dotnet tool install SharpFuzz.CommandLine --tool-path <dir>/sharpfuzz`.

Reading the output: `ft` (features) is the number to watch. The host's own `cov` stays small because only the .NET side is instrumented.

Without a libFuzzer host the executable has local modes, run as `dotnet OneCrypto.Fuzz.dll <mode>`: `mutate <target> <seconds> <seed>...` (random mutation in process; a crashing input is saved under `$ONECRYPTO_FUZZ_WORK/findings/mutate`), `replay` and `seeds`.

## Adding a target

1. Write `Run(ReadOnlySpan<byte> data)` that lets only the library's typed exceptions escape.
2. Add one line to `Targets` in `Program.cs`, one `case` in `run.sh` with its maximum input length, and its seeds to `SeedsFor`.
