# OneCrypto

Cryptography (not cryptocurrency) for .NET: OpenPGP, CMS, X.509, time-stamps, PDF and XML signatures, age and Sigstore, with one call for each common task and post-quantum keys by default. Pure managed code on the base class library alone, written from the specifications: a clean-room alternative to BouncyCastle that is faster on most operations measured. It is unaffiliated with other products named OneCrypto.

```sh
dotnet add package RecursiveAI.OneCrypto           # ASN.1, X.509, CMS, time-stamps, PKCS, primitives
dotnet add package RecursiveAI.OneCrypto.OpenPgp   # OpenPGP
dotnet tool install --global RecursiveAI.OneCrypto.Cli   # the onecrypto tool: sop, scan, inspect
```

```csharp
using RecursiveAI.OneCrypto;

byte[] data = "Meet at noon."u8.ToArray();

// A development CA and a signing certificate from it, hybrid post-quantum by default.
using PkiIdentity ca = Pki.CreateCa("Dev CA");
using PkiIdentity alice = Pki.IssueSigner(ca, "alice@example.org");

// A detached CMS signature, verified with full path validation to the CA.
byte[] signature = Cms.SignDetached(data, alice);
SignedDataReport report = Cms.VerifyDetached(signature, data, [ca.Certificate]);
Console.WriteLine(report.Outcome);   // RevocationUnknown: no revocation data was given
```

- README, benchmarks and every package: <https://github.com/recursive-ai-oss/onecrypto-csharp>
- Samples for each common task: <https://github.com/recursive-ai-oss/onecrypto-csharp/blob/v{VERSION}/samples/README.md>
- Changelog: <https://github.com/recursive-ai-oss/onecrypto-csharp/blob/v{VERSION}/CHANGELOG.md>
- License: MIT OR Apache-2.0, <https://github.com/recursive-ai-oss/onecrypto-csharp/blob/v{VERSION}/LICENSE-MIT> and <https://github.com/recursive-ai-oss/onecrypto-csharp/blob/v{VERSION}/LICENSE-APACHE>

OneCrypto has not been independently audited.
