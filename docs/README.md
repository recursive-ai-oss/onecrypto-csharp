# docs

Normative, language-neutral notes on behaviour: verification semantics, policy presets, resource limits and the methods behind the tests and benchmarks.

- [happy-path.md](happy-path.md): the one-call entry points (`Cms`, `Pki`, `Tsa`, `Pgp`, `Crypto.Load`, the PDF extensions): what each does, the two rules they follow, and what they leave to the layers.
- [migrate/](migrate/): task-by-task maps from BouncyCastle, PgpCore and `System.Security.Cryptography.Pkcs`.
- [conformance.md](conformance.md): what is tested, against what, documented deviations, speed against the bar, constant-time evidence.
- [browser.md](browser.md): what runs in the browser engine, how the suite is run and compared, what the browser cannot do.
- [cms.md](cms.md): CMS content types, verification rules, limits, failing closed, streaming and the openssl matrix.
- [issuance.md](issuance.md): the certificate authority, its profiles, serial numbers, CRLs and delta CRLs, and two-phase issuing.
- [tsp.md](tsp.md): RFC 3161 requests, responses and TSTInfo, the verifier's rules and the time-stamp authority handler.
- [ocsp-responder.md](ocsp-responder.md): the OCSP responder handler, its status mapping, preproduced responses and the openssl checks.
- [online.md](online.md): the online package: the guarded transport, the cache, the TSA, OCSP, CRL and issuer-certificate clients, the validator's sources, certificate discovery (WKD, HKP, VKS), record and replay.
- [enrollment.md](enrollment.md): the ACME, EST, SCEP and CMP clients and the `Acme` entry point: what each speaks, how a post-quantum key falls back, limits, what was checked against which server, and `fix reissue --acme`.
- [autocrypt.md](autocrypt.md): Autocrypt Level 1: header values, peer state, the recommendation and the setup message.
- [load.md](load.md): `Crypto.Load`: the formats it reads, the sniffing decision table, password rules, limits and errors.
- [legacy-ciphers.md](legacy-ciphers.md): Camellia and the decrypt-only CAST5, IDEA, Blowfish and Twofish; how they avoid secret-indexed tables, their cost, and how they are checked.
- [stream-primitives.md](stream-primitives.md): the raw ChaCha20, Poly1305, AES-CTR and UMAC, what they must not be used for, and how they are checked.
- [reviews/pq.md](reviews/pq.md): the internal review of the post-quantum paths: findings, decisions and fixes.
- [reviews/files-enrollment.md](reviews/files-enrollment.md): the internal review of the `.Files` package, the enrollment clients and the Azure Key Vault adapter.
- [decryption-review.md](decryption-review.md): the internal review of every decryption path (CMS, key wrap, PKCS#8, OpenPGP): findings, decisions and fixes.
- [finite-field-dh.md](finite-field-dh.md): finite-field Diffie-Hellman: the groups, what is checked about a supplied group and a peer value, how the private exponent is handled.
- [kdf.md](kdf.md): Argon2, scrypt and bcrypt-pbkdf: behaviour, limits, side channels, tests.
- [files.md](files.md): the `.Files` package: age (with the post-quantum hybrid recipient), minisign and signify, SSHSIG and `allowed_signers`, Sigstore bundle verification; rules, limits, checks and gaps.
- [gnupg-home.md](gnupg-home.md): reading a GnuPG home (keybox, keyrings, private-keys-v1.d, trust database) and the cert-d certificate directory: layout as settled, gaps, limits, checks.
- [keys.md](keys.md): key interfaces, signature specs, two-phase signing (with the serialised state), and the key backends of the `.Keys` package: PKCS #11 tokens, gpg-agent and ssh-agent.
- [openssh.md](openssh.md): OpenSSH signatures (security keys and WebAuthn included), `ssh-dss`, certificate issuance and key revocation lists.
- [keys-azure.md](keys-azure.md): the Azure Key Vault adapter: RSA and EC keys that stay in the vault, what the service offers, errors, two-phase signing, testing.
- [openpgp.md](openpgp.md): the OpenPGP packet layer: what is read and preserved, armor, transferable keys, limits, streaming.
- [openpgp-trust.md](openpgp-trust.md): the flow-based web of trust and the classic GnuPG trust model: rules, settled behaviour, limits and checks.
- [pdf.md](pdf.md): the PDF bridge: PAdES signing from B-B to B-LTA, augmentation, two-step signing, the verifier's rules and time model, and how Adobe Reader treats the files.
- [ades.md](ades.md): the `.AdES` package in one page: formats, the one validation process, Trusted Lists and qualification, what was checked against EU DSS and the real certificate.
- [ades-validation.md](ades-validation.md): EN 319 102-1 validation (basic, with time, long-term), the input every format adapter fills, qualification and the TS 119 102-2 report.
- [trusted-lists.md](trusted-lists.md): EU Trusted Lists and the list of lists, signature checking seam, history-aware trust sources.
- [policy.md](policy.md): `CryptoPolicy`, the reference-time contract, the dated rules and the presets.
- [fix.md](fix.md): `onecrypto fix`: reissue, re-sign, re-encrypt and rotate, what each keeps and changes, and the limits.
- [scan.md](scan.md): `onecrypto scan`: the inventory, its classification and fix list, the CycloneDX CBOM mapping, the TLS probe and the limits.
- [sop.md](sop.md): the `onecrypto sop` command, the interoperability scoreboard and how to run it.
- [xmldsig.md](xmldsig.md): the hardened XML-DSig layer: parser limits, Canonical XML 1.0/1.1 and Exclusive, references and transforms, the wrapping defence, signing.
- [xades.md](xades.md): XAdES B-B to B-LTA: signing, augmentation, verification, and the EU DSS 6.5.1 black-box comparison.
