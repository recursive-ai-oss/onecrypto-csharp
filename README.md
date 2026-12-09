# OneCrypto

Cryptography (not cryptocurrency) for .NET: message formats, certificates and the primitives the platform lacks, written from the specifications on the base class library alone. OneCrypto is unaffiliated with other products named OneCrypto.

**Status: 1.0, post-quantum by default.** The public API follows semantic versioning. What is tested, against what, and where the library deviates is in [docs/conformance.md](docs/conformance.md); behaviour is specified in [docs/](docs/README.md).

```csharp
using RecursiveAI.OneCrypto;

using LoadedItems file = Crypto.Load("server.pfx", _ => password);   // any key or certificate file
```

## Getting started

Each common task is one call, and the keys, recipients and `CryptoPolicy` decide the algorithms: under the default policy new keys are hybrid post-quantum, and `CryptoPolicy.Cnsa2` gives ML-DSA-87 and ML-KEM-1024 with no other change. [samples/](samples/README.md) has a complete program for each task (`dotnet run samples/03-cms-sign-with-pfx.cs`); [docs/happy-path.md](docs/happy-path.md) says what each call does.

```csharp
using RecursiveAI.OneCrypto;

using PkiIdentity ca = Pki.CreateCa("Dev CA");                                  // a development CA
using PkiIdentity server = Pki.IssueTlsServer(ca, ["localhost", "127.0.0.1"]);  // a TLS certificate from it
byte[] signature = Cms.SignDetached(data, "signer.pfx", password);              // CMS signature with a PFX
SignedDataReport report = Cms.VerifyDetached(signature, data, [ca.Certificate]);
byte[] message = Pgp.Encrypt(data, bob);                                        // OpenPGP to a certificate
TimestampResult stamp = await Tsa.StampAsync(data, new Uri("https://tsa.example/"), [tsaRoot]);
```

Under the default policy the dev CA and its certificates use composite ML-DSA keys, which OpenSSL 3.5 and most TLS servers cannot read yet; pass `CryptoPolicy.Permissive` to both calls (`Pki.CreateCa("Dev CA", CryptoPolicy.Permissive)`) for classical ones.

Coming from another library: [BouncyCastle](docs/migrate/bouncycastle.md), [PgpCore](docs/migrate/pgpcore.md), [System.Security.Cryptography.Pkcs](docs/migrate/system-security-cryptography-pkcs.md).

## Security

OneCrypto has not been independently audited.

## Known limitations

- OpenPGP keys with a post-quantum (ML-KEM-768 + X25519) encryption subkey are refused whole by RNP 0.17.0-3, and so by Thunderbird versions built on it. GnuPG 2.4.8 and 2.5.24, gosop 1.1.0 and OpenPGP.js 6.3.2 import them but cannot decrypt messages encrypted to that subkey. sq 1.5.0 works both ways. This is why new keys are classical version 4 Curve25519 keys by default; the `pq-subkey` sop profile (`PgpKeyProfile.Rfc4880Curve25519PqSubkey`) and `PgpSubkeyKind.PostQuantumEncryption` opt in, and a message to a certificate that has such a subkey uses it unless `PgpWriteOptions.ClassicalOnlyRecipients` names the recipient. Details are in `docs/openpgp.md`.

## Packages

All packages share one version.

| Package | Contents | Status |
|---|---|---|
| `RecursiveAI.OneCrypto` | ASN.1 and PEM, X.509/CSR/CRL/OCSP, CMS, RFC 3161, PKCS#8/#12, OpenSSH keys, `CryptoPolicy`, key interfaces with two-phase signing, CA/TSA/OCSP-responder handlers, `Crypto.Load`, the primitives the platform lacks (Ed25519/Ed448, X25519/X448, OCB, EAX, AES-KW, Argon2, scrypt, bcrypt-pbkdf, Camellia, legacy decrypt-only ciphers); path validation. Depends on nothing but the base class library | 1.0 |
| `RecursiveAI.OneCrypto.OpenPgp` | OpenPGP: RFC 9580 version 6 and 4, RFC 9980 post-quantum algorithms, LibrePGP read (written only for recipients that need it), version 3 read; messages, streaming, key management, GnuPG home and cert-d, trust models, WKD, HKP, VKS and Autocrypt | 1.0 |
| `RecursiveAI.OneCrypto.Online` | RFC 3161, OCSP, CRL and AIA clients over a pluggable, guarded transport with a cache and record/replay; sources for the path validator. Nothing is fetched unless a call asks | 1.0 |
| `RecursiveAI.OneCrypto.Keys` | PKCS#11, gpg-agent and ssh-agent key backends | 1.0 |
| `RecursiveAI.OneCrypto.AdES` | CAdES, XAdES, XML-DSig, ASiC and ETSI validation, EU Trusted Lists and qualification | 1.0 |
| `RecursiveAI.OneCrypto.Files` | age, minisign, signify, SSHSIG, Sigstore bundle verification | 1.0 |
| `RecursiveAI.OneCrypto.Pdf` | PAdES B-B to B-LTA signing, augmentation and verification on OnePDF, with OneCrypto keys, CMS, time-stamps and path validation | 1.0 |
| `RecursiveAI.OneCrypto.AzureKeyVault` | Azure Key Vault key backend | 1.0 |
| `RecursiveAI.OneCrypto.AwsKms`, `.GoogleKms` | cloud key backends | planned, a later minor |
| `onecrypto` (dotnet tool, package `RecursiveAI.OneCrypto.Cli`) | `sop` and `sopv` (the Stateless OpenPGP CLI), inspection and convenience verbs | 1.0 |

## Install the tool

    dotnet tool install --global RecursiveAI.OneCrypto.Cli
    onecrypto --help

## Building

The repository pins its SDK in `global.json` (.NET 10).

    dotnet build
    dotnet test

Build output goes to `$ONECRYPTO_ARTIFACTS` when that variable is set, otherwise to `artifacts/` in the checkout.

Other projects: `tests/AotSmoke` (NativeAOT publish and run), `tests/WasmSmoke` (browser-wasm, needs the `wasm-tools` workload; see its `run.sh`), `fuzz/` (SharpFuzz targets under libFuzzer, see `fuzz/README.md`), `bench/` (BenchmarkDotNet).

## Clean-room rule

OneCrypto is written from published specifications, standards and test vectors. Other implementations are used only as black-box programs to compare behaviour; their source is not read. Third-party test material and its terms are listed in `THIRD-PARTY-NOTICES.md`.

## Licence

MIT OR Apache-2.0, at your option. See `LICENSE-MIT` and `LICENSE-APACHE`. Copyright (c) Recursive AI, LLC.
