# Review of the file formats, the enrollment clients and the Azure Key Vault glue

An adversarial read by a reviewer who wrote none of the code, before 1.0.

## Scope and method

Read in full against the specifications:

- `src/OneCrypto.Files`: age (header, payload STREAM, armor, X25519, scrypt, SSH and X-Wing recipients, HPKE), minisign and signify, SSHSIG and `allowed_signers`, Sigstore bundle verification and its models, the entry points.
- `src/OneCrypto.Online/Enrollment`: ACME (JWS, nonce, key change, challenge material, the reissue fix), EST, CMP/CRMF (protection, polling, certificate confirmation), SCEP (CMS checks), and the shared fetcher guard they use.
- `src/OneCrypto.AzureKeyVault` and the recording scrubber in its tests.

Specifications: C2SP age and the X-Wing and HPKE drafts, `PROTOCOL.sshsig`, `ssh-keygen(1)`, the minisign and signify documentation, the Sigstore client specification and bundle format, in-toto Statement v1, RFC 8555, 7030, 8894, 4210, 4211, 9483, 5280, 8018 and 9579, the Key Vault REST documentation. Each suspected defect was settled by a failing test. Tests: `tests/OneCrypto.Files.Tests/ReviewFindingsTests.cs`, and the named cases in the Online and Key Vault test projects. Each new test was run against the code before the fixes and failed there (the CMP validity and SCEP key cases were not run on the old code because they need members the fix adds or a changed fake).

Commit: the merged tree `0602e41` (the three branches) plus the fix commits on this branch.

## Findings

| # | Severity | Finding | Spec | Test | Fix |
|---|---|---|---|---|---|
| 1 | high | A DSSE Sigstore bundle verified against any artifact: the envelope's signature, certificate and log entry were checked, but nothing tied the payload to the artifact the caller supplied. A valid envelope by the expected signer verified every file. | Sigstore client spec §4.5; in-toto Statement v1 `subject` | `ADsseEnvelopeOnlyVerifiesTheArtifactItsStatementNames`, `ADssePayloadThatIsNotAStatementMustBeTheArtifactItself`, `ADsseStatementWithoutSubjectsVerifiesNothing` | In-toto payloads must list the artifact digest among their subjects (`sha256`; `sha384` and `sha512` when the bytes are given); other payload types must be the artifact. Reported as the `artifact-digest` rule. The 70 sigstore-conformance bundles still pass. |
| 2 | medium | An ACME authorization's identifier came from the server and went unchecked into `DnsRecordName` and the responder, so a hostile or compromised server chose the name the caller's hook published. | RFC 8555 §7.1.4, §8.4 | `AnAuthorizationForAnIdentifierThatWasNotRequestedIsRefusedBeforeAnythingIsPresented` | The authorization must match an ordered identifier (a wildcard one: the base domain of a `*.` name), else `VerificationFailed` before `PresentAsync`. |
| 3 | medium | `EstClient` accepted an `http://` base URL and would send the `Authorization` header, and fetch CA certificates and the issued certificate, unprotected. | RFC 7030 §3.3, §3.2.3 | `EstIsSpokenOverHttpsOnlyUnlessATestServerIsAllowed` | `https` required; `EstOptions.AllowInsecureHttp` for a loopback test server. |
| 4 | medium | A signify secret key with 2^31 or more bcrypt rounds, and a minisign secret key whose scrypt cost parameters give N above 2^30, raised `OverflowException` before any limit was consulted (untyped error on file input). | the library's typed-error rule | `ASignifySecretKeyWithAnImpossibleRoundCountIsATypedLimitError`, `AMinisignSecretKeyWithAnImpossibleCostIsATypedLimitError` | `MinisignFormatException` with `SignifyFormatError.LimitExceeded`. |
| 5 | medium | The Key Vault recording scrubber replaced identifiers only in kept headers. A refusal body names the caller's application, object and tenant identifiers, and a path or request could carry one; a token would have been recorded as it was. | recording rule: no credentials or account identifiers | `TheScrubberRemovesCallerIdentifiersFromABodyAndRefusesAToken` | Identifier-shaped values are replaced everywhere in a recorded exchange; a JWT-shaped string stops the recording. The committed recording had none. |
| 6 | low | A CMP response signer certificate issued by a pinned CA was accepted outside its validity period. | RFC 4210 §5.1.3.3, RFC 5280 §6.1.3(a)(2) | `ASignerCertificateIssuedByAPinnedCaMustBeInsideItsValidityPeriod` | Checked against `CmpOptions.Time`; a pinned certificate itself is the caller's choice and does not age out. |
| 7 | low | A SCEP success answer for an enrolment or renewal could hold no certificate for the requested key (ACME, EST and CMP already refuse that). | RFC 8894 §3.3.2 | `ASuccessWithoutACertificateForTheRequestedKeyIsRefused` | `VerificationFailed`. `PollAsync` keeps no key and is not checked. |
| 8 | low | `AgeScryptIdentity(passphrase, maxWorkFactor)` took any integer; above 30 the shift wraps. | C2SP age, scrypt recipient | `AnAgePassphraseIdentityTakesOnlyAWorkFactorScryptCanRun` | 1 to 30 only. |
| 9 | low | A malformed `Location` header on an ACME answer raised `UriFormatException`; `Acme.RenewAsync` leaked its key object when the PEM did not import. | RFC 8555 §7.3 | none (no fake server hook) | typed `EnrollmentException`; the key is created inside the `try`. |

## Found sound

- **age:** the header MAC is checked after unwrapping and before the payload key is derived; stanza and header limits; canonical base64; all-zero X25519 shares are rejected; scrypt must be the only stanza; the STREAM reader tries a full block as non-final first, requires a final chunk, refuses an empty final chunk after others and data after the final chunk, and releases a chunk only after its tag verifies; the X-Wing combiner order, SHAKE256 expansion and the HPKE key schedule follow the drafts (CCTV 147/147); armor is strict and bounded.
- **SSHSIG and `allowed_signers`:** namespace and hash algorithm are inside the signed data and the namespace is compared before hashing; SHA-1 `ssh-rsa` is refused; the signature algorithm must match the key type; wildcards, negation, `namespaces=`, `cert-authority` entries (never match a plain key) and `valid-after`/`valid-before` against an explicit time behave as the manual says.
- **minisign and signify:** key id, legacy `Ed` opt-in, the trusted-comment signature, the secret-key checksum and public-half check.
- **Sigstore, the rest:** the Merkle proof follows RFC 9162 §2.1.3.2; checkpoint size, root and signature are tied to the proof; the signed entry timestamp's canonical JSON; time-stamp tokens bind to the signature bytes and are validated at their own generation time; the leaf is non-CA with code-signing key usage, the chain comes only from the trusted root, every authenticated time must fall inside every certificate and authority window; the entry body is compared with the bundle's signature, digest and certificate or key; a bundle missing its certificate, log entry, time or proof fails a rule.
- **ACME:** JWS construction (protected header, nonce, url, `jwk` or `kid`, key-change inner and outer, EAB), nonce syntax, challenge tokens checked as base64url before they become a path (`TokenPath`), server-supplied URLs through the fetcher guard (cross-host requests count as certificate-supplied; credentials dropped on a cross-host redirect; https to http refused).
- **CMP:** transaction id and nonce echo, protection verified before any content is used, PBM and PBMAC1 iteration counts capped, an unprotected error is never success, the issued certificate must carry the requested key.
- **SCEP:** the signer must be a pinned certificate, the signature is verified before the content is decrypted, transaction id and nonce echo.
- **EST:** the issued certificate must carry the requested key; credentials stay with their host.
- **Key Vault:** a signature is verified against the key's public key before it is released (an unverifiable platform is a typed refusal unless the caller opts in), ECDSA digests are fitted to the algorithm's length as FIPS 186-5 §6.4.1 says and the result converted once to the requested encoding, errors map to typed outcomes, only three response headers are recorded, request headers never.

## Left as it is

- The age passphrase identity allows work factor 22 by default, which asks scrypt for 4 GiB for a file an attacker chose (the age command-line default is the same). `maxWorkFactor` is the knob.
- The Bech32 checksum of an identity (`AgeX25519Identity.ToString`) branches on bits derived from the secret. It runs only to print the key, whose text is the output.
- An SSH RSA identity cannot decrypt (the platform's OAEP has no label and private-key RSA is never managed code); documented.
- Sigstore: a v0.3 bundle that carries a certificate chain instead of one certificate is accepted (the leaf is used and the chain ignored); the checkpoint origin line is not compared with the log; identities match exactly and only the first suitable subject alternative name is considered. None accepts anything a stricter reading would reject for a wrong signer.
- Sigstore has no revocation step in its specification (certificates live ten minutes); nothing here reports a verdict that should read "revocation unknown".
- CMP/PBMAC1 caps the iteration count at 10 million, which costs seconds before authentication for a hostile response; lowering it is a policy choice.
- `ScepClient.PollAsync` does not re-check the requested key.

## Checks run

Files.Tests 240/0 (age CCTV 147, sigstore-conformance 70, the new cases), Online.Tests 465/0/11 skipped with Pebble 2.10.3, step-ca 0.30.2 and the globalsign EST server on the node (the 11 skips are live endpoints and oracles not installed), AzureKeyVault.Tests offline 86/0/23 skipped (live), Fix.Tests 54/0, HappyPath.Tests 48/0, NativeAOT smoke app published with warnings as errors and run: ok. In-process mutation fuzz, 25 s each, no crash: minisign 1.98M runs, sigstore 1.30M, agefile 0.82M, sshsig 1.85M, enroll 2.22M.
