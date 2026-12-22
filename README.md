# OneCrypto

[Website](https://recursiveai.org/onecrypto/) · [Docs](https://recursiveai.org/onecrypto/docs/) · [Cookbook](https://recursiveai.org/onecrypto/cookbook/)

> [!WARNING]
> **Don't rely on `IsValid`, or on a passed result from `ValidateEtsi` or `ValidateEtsiAt`, for PDFs you receive.** In versions up to 1.0.1, they may accept a PDF that was changed after it was signed. Until a fixed version is out, check PDFs from other people with another tool. Signing PDFs is not affected.

**Cryptography (not cryptocurrency) for .NET: OpenPGP, CMS, X.509,
time-stamps, PDF and XML signatures, age and Sigstore, with one call for
each common task and post-quantum keys by default.** Pure managed code on
the base class library alone, written from the specifications: a
clean-room alternative to BouncyCastle that is faster on most operations
measured. Stable since 1.0, with the public API under semantic
versioning. OneCrypto is unaffiliated with other products named OneCrypto.

[![NuGet](https://img.shields.io/nuget/v/RecursiveAI.OneCrypto)](https://www.nuget.org/packages/RecursiveAI.OneCrypto)
[![.NET 10](https://img.shields.io/badge/.NET-10.0-512BD4)](#install)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)

```csharp
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.OpenPgp;

byte[] data = "Meet at noon."u8.ToArray();

// A development CA and a signing certificate from it. Under the default
// policy both keys are hybrid post-quantum (ML-DSA-65 with Ed25519).
using PkiIdentity ca = Pki.CreateCa("Dev CA");
using PkiIdentity alice = Pki.IssueSigner(ca, "alice@example.org");

// A detached CMS signature, verified with full path validation to the CA.
byte[] signature = Cms.SignDetached(data, alice);
SignedDataReport report = Cms.VerifyDetached(signature, data, [ca.Certificate]);
Console.WriteLine(report.Outcome);   // RevocationUnknown: everything held, but no
                                     // revocation data was given, so it is not "Valid"

// OpenPGP: generate a key, encrypt to it, decrypt.
PgpCertificate bob = Pgp.GenerateKey("Bob <bob@example.org>");
byte[] message = Pgp.Encrypt(data, bob);
Console.WriteLine(Pgp.Decrypt(message, bob).Content.AsSpan().SequenceEqual(data)); // True
```

## Why OneCrypto

- **One call per task, no algorithm knobs.** `Cms.SignDetached`,
  `Pgp.Encrypt`, `Pki.IssueTlsServer`, `Tsa.StampAsync`, `Age.Encrypt`,
  `Sigstore.Verify`, `Crypto.Load` for any key or certificate file. The
  keys, the recipients and a `CryptoPolicy` decide the algorithms;
  `CryptoPolicy.Cnsa2` switches the same code to ML-DSA-87 and
  ML-KEM-1024. Every layer underneath (ASN.1, wire formats, streaming
  operations) is public when you need control
  ([the one-call API](docs/happy-path.md)).
- **Post-quantum by default, where it can be read.** New X.509, CMS and
  age keys are hybrid post-quantum (ML-DSA and ML-KEM, its own managed
  implementations, on every platform including the browser). OpenSSL 3.5
  and most TLS servers cannot read composite ML-DSA certificates, so pass
  `CryptoPolicy.Permissive` where classical keys are needed. New OpenPGP
  keys stay classical Curve25519 by default because GnuPG, RNP and
  Thunderbird cannot decrypt to an ML-KEM subkey; one setting opts in
  ([post-quantum](docs/pq.md), [OpenPGP](docs/openpgp.md)).
- **Verdicts you can trust.** An RFC 5280 path validator of its own,
  with the same verdict on every OS, structured per-rule reports and
  validation at a past time. Offline verification reports
  `RevocationUnknown`, never "valid". Nothing touches the network unless
  a call asks, and the network clients are guarded against SSRF by
  default ([validation](docs/validation.md), [network](docs/online.md)).
- **Checked against the other implementations.** Two-way interoperability
  runs against GnuPG, Sequoia, RNP, OpenPGP.js, gosop, OpenSSL, age,
  minisign, OpenSSH and EU DSS, with every deviation listed
  ([conformance](docs/conformance.md)). Not independently audited.
- **Fast.** Median time as a ratio to BouncyCastle 2.7.0 on an x64 AMD Ryzen 9 7950X3D (below 1
  is faster):

  | Operation | OneCrypto ÷ BouncyCastle |
  |---|---|
  | CMS sign / verify | 0.16 / 0.26 |
  | OpenPGP sign, verify, encrypt, decrypt (geomean) | 0.17 |
  | PKCS#12 load | 0.19 |
  | X.509 parse | 0.43 |
  | Ed25519 sign | 0.59 |
  | Argon2 (against the fastest of BouncyCastle, Konscious and Isopoh) | 0.41 |
  | AES key wrap (slower) | 1.40 |
  | Camellia CBC encrypt (slower) | 2.26 |

  Apple M2 (arm64) numbers, native comparators such as NSec, and every
  slower row are in [benchmarks](docs/benchmarks.md).

## Install

```sh
dotnet add package RecursiveAI.OneCrypto           # ASN.1, X.509, CMS, time-stamps, PKCS, primitives
dotnet add package RecursiveAI.OneCrypto.OpenPgp   # OpenPGP
```

Target framework `net10.0`. Namespace `RecursiveAI.OneCrypto`. All
packages share one version.

| Package | What it adds |
|---|---|
| `RecursiveAI.OneCrypto` | ASN.1 and PEM, X.509, CSR, CRL, OCSP, CMS, RFC 3161, PKCS#8 and #12, OpenSSH keys, path validation, a dev CA, TSA and OCSP responder, and the primitives .NET lacks (Ed25519/Ed448, X25519/X448, ML-KEM, ML-DSA, SLH-DSA, OCB, EAX, Argon2, scrypt, ...). Depends on nothing but .NET |
| `RecursiveAI.OneCrypto.OpenPgp` | OpenPGP messages and keys (RFC 9580, post-quantum RFC 9980, GnuPG's LibrePGP read), streaming, reading a GnuPG home, web of trust, key lookup by email |
| `RecursiveAI.OneCrypto.Online` | The network side: time-stamp servers, revocation checks, Let's Encrypt and other certificate enrolment, remote signing, over a transport guarded against SSRF, with record/replay for tests |
| `RecursiveAI.OneCrypto.Files` | age encryption, minisign, signify and SSH signatures, Sigstore bundle verification |
| `RecursiveAI.OneCrypto.AdES` | EU-standard electronic signatures on files and XML (CAdES, XAdES, XML-DSig, ASiC containers), their validation, and EU Trusted Lists |
| `RecursiveAI.OneCrypto.Pdf` | PAdES signing B-B to B-LTA and PDF signature validation, on [OnePDF](https://www.nuget.org/packages/RecursiveAI.OnePdf) |
| `RecursiveAI.OneCrypto.Keys` | Keys in PKCS#11 tokens, gpg-agent and ssh-agent, with two-phase signing |
| `RecursiveAI.OneCrypto.AzureKeyVault` | Keys in Azure Key Vault and Managed HSM |
| `RecursiveAI.OneCrypto.Cli` | The `onecrypto` tool: the standard OpenPGP command line (`sop`), a scanner that finds the keys and certificates in files, archives and TLS servers and flags the quantum-vulnerable ones (`scan`), inspection |

## Where to go

- **Tasks:** [samples/](samples/README.md) has a complete program for
  each common task (OpenPGP, CMS with a PFX, a dev CA, Let's Encrypt,
  time-stamps, PDF B-LTA, age, Sigstore, loading any key file);
  [the one-call API](docs/happy-path.md) says what each call does.
- **Migrating:** from [BouncyCastle](docs/migrate/bouncycastle.md),
  [PgpCore](docs/migrate/pgpcore.md) or
  [System.Security.Cryptography.Pkcs](docs/migrate/system-security-cryptography-pkcs.md).
- **Every area in depth:** [docs/](docs/README.md), one page per format,
  protocol and package.
- **Evidence:** [conformance and interoperability](docs/conformance.md),
  [benchmarks](docs/benchmarks.md).
- **Building from source:** [docs/building.md](docs/building.md).
- **What changed:** [CHANGELOG.md](CHANGELOG.md).

## License

Licensed under either of [MIT](LICENSE-MIT) or
[Apache-2.0](LICENSE-APACHE) at your option. Third-party test material
and its terms are in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

Copyright (c) Recursive AI, LLC.
