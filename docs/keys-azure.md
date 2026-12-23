# Azure Key Vault keys

`RecursiveAI.OneCrypto.AzureKeyVault` makes keys that live in Azure Key Vault (vaults and Managed HSM) usable everywhere OneCrypto takes a key. The private key never leaves the service: the library hashes locally, sends the digest, and checks what comes back. It is an adapter: it references the core package and one SDK, `Azure.Security.KeyVault.Keys` (with its `Azure.Core`). The caller supplies the `TokenCredential`, so the package does not reference `Azure.Identity` and does not decide how a process signs in.

```csharp
using RecursiveAI.OneCrypto.AzureKeyVault;

AzureKeyVaultKey key = await AzureKeyVaultKeys.OpenAsync(
    new Uri("https://my-vault.vault.azure.net/keys/signing-key"), new DefaultAzureCredential());

Certificate cert = ...;                                   // a certificate for key.PublicKey
SignedData sd = SignedData.Create(content, [new CmsSignerSpec { Certificate = cert, Key = key }]);
```

## What it offers

| Key in the vault | Class | Interfaces | Operations |
|---|---|---|---|
| RSA, RSA-HSM (2048, 3072, 4096) | `AzureKeyVaultRsaKey` | `IRsaKey` (`ISigningKey`, `IDecryptionKey`) | RSASSA-PKCS1-v1_5 and RSASSA-PSS over SHA-256/384/512; RSAES-OAEP (SHA-1, SHA-256) and RSAES-PKCS1-v1_5 decryption |
| EC, EC-HSM P-256, P-384, P-521, secp256k1 | `AzureKeyVaultEcKey` | `ISigningKey` | ECDSA over SHA-256/384/512, DER or fixed-width `r \|\| s` |

What the service does not have, and so the adapter does not offer:

- **Key agreement.** Key Vault has no ECDH operation: no `IAgreementKey`. A CMS or OpenPGP message to an EC vault key cannot be opened with it.
- **Post-quantum keys.** Key Vault and Managed HSM list no ML-DSA, ML-KEM or SLH-DSA key types (checked against Microsoft's key-type documentation, December 2026). `Open` reports `AlgorithmNotSupportedException` for any key type that is not RSA or EC. When the service adds them, the signing and decryption specs of the key interfaces already name them.
- **OAEP with SHA-384 or SHA-512, SHA-1 signatures, Ed25519 and other algorithms.** `Supports` is false and the call is refused before any request is made.

`Supports(spec)` is the truth about a key: it is false when the spec does not fit the key type or when the key's allowed operations in the vault leave out signing or decryption (`Capabilities` is read from the key's `key_ops`).

## Opening a key

`AzureKeyVaultKeys.OpenAsync(keyIdentifier, credential, options)` (and `Open`, and the overload taking the vault address, key name and version) reads the key's public part with one `GET /keys/{name}[/{version}]` and builds the `PublicKeyInfo`. With no version in the identifier the vault's newest enabled version is read; `key.Version` and `key.KeyId` then name the version this object is bound to, so a rotation later does not change which key an object signs with. `AzureKeyVaultKeys.From(KeyVaultKey, credential)` wraps a key the caller already has from the SDK.

The SDK's `CryptographyClient` reads the key once more, on its first operation, to decide what it could do locally. That is one extra request per opened key; the credential therefore needs the `get` permission on keys (it needs it to open the key anyway), besides `sign` and/or `decrypt`. Roles that fit: *Key Vault Crypto User* (operations) with *Key Vault Reader*, or an access policy with `get`, `sign` and `decrypt`.

`AzureKeyVaultOptions` carries `ConfigureClient` (an action applied to the SDK's client options: transport, retry policy, diagnostics, a sovereign-cloud audience), `DefaultSpec` and `AllowUncheckedSignatures`.

## Signing

Every signature request is a digest request: `Sign(data, spec)` hashes with the spec's hash and calls `SignDigest`. The document never reaches the service.

- **ECDSA and the hash.** Key Vault signs an EC digest of exactly the curve's size: ES256 takes 32 octets for P-256, ES384 48 for P-384, ES512 64 for P-521. A caller may ask for another hash than the curve's own (a profile that fixes SHA-256, an OpenPGP certification). The adapter then does what ECDSA itself does (FIPS 186-5 §6.4.1): a longer digest is cut to its leftmost octets, a shorter one is the same integer with leading zeros. The signature verifies as ECDSA over the requested hash.
- **Encoding.** The service returns ECDSA as fixed-width `r || s` (RFC 7518 §3.4). `EcdsaSignatureFormat.Der` (the default) is converted to the DER SEQUENCE of X.509 and CMS; `Rfc4754` stays fixed-width. OpenPGP takes the two integers from either. This is done once, here.
- **RSA-PSS.** The service salts with the digest length. Verifiers that demand another length (some FIPS profiles) need another key backend; OneCrypto's own verifier accepts any salt.
- **Every signature is verified against the key's public key before it is returned.** A signature that does not verify raises `AzureKeyVaultException` with `AzureKeyVaultOutcome.BadSignature`; nothing is released. If the platform cannot check an algorithm (a curve it lacks), the default is `AlgorithmNotSupportedException`; `AzureKeyVaultOptions.AllowUncheckedSignatures` releases such a signature unchecked.

## Decryption

`AzureKeyVaultRsaKey.Decrypt(ciphertext, spec)` is the service's `decrypt` operation. `CmsDecryptionKey.FromKey(key, certificate)` and `PgpSecretKey.FromExternalKey(pgpKey, key)` open CMS and OpenPGP messages with it. The service reports a failed padding check as an error (HTTP 400); `Decrypt` reports it as a plain `CryptographicException` that does not say why, as `IDecryptionKey` requires. Applications that decrypt PKCS #1 v1.5 data from untrusted senders must not reveal whether it failed, or use OAEP (RFC 8017 §7.2.2). OneCrypto's CMS and OpenPGP paths turn every decryption failure into the same typed failure; applications that call `Decrypt` with PKCS #1 v1.5 on data from untrusted senders must do the same or use OAEP.

## Two-phase signing

The prepared state of `PreparedSignature` (and of `PgpPreparedSignature`, the PAdES pending signature and `CertificateAuthority.PrepareIssue`) serialises. The vault call is the second phase: any process that can reach the vault takes the state, calls `key.SignDigest(state.ToSign, state.Spec)` (or `state.SignWith(key)`), and hands the signature back to whoever completes the state, which checks it against the public key in the state. The first phase needs neither the key nor the network.

```csharp
PreparedSignature prepared = PreparedSignature.Prepare(key.PublicKey, spec, data, policy, now);
File.WriteAllBytes("state.der", prepared.Encode());       // process A
// ... process B, days later, with the vault credential:
byte[] signature = PreparedSignature.Decode(File.ReadAllBytes("state.der")).SignWith(key);
// ... process C completes it:
byte[] done = PreparedSignature.Decode(state).Complete(signature);
```

## CMS, X.509, PAdES, OpenPGP

- **CMS.** `CmsSignerSpec.Key = key` signs SignedData; `CmsDecryptionKey.FromKey(rsaKey, certificate)` opens EnvelopedData (OAEP SHA-1/SHA-256 and PKCS #1 v1.5).
- **X.509.** `X509Signer.FromKey(key, spec)` is the issuer signer of `CertificateBuilder.CreateSelfSigned` and `CertificateAuthority.CreateRoot`/`Issue`, and of CSRs and CRLs. A CA key in the vault is the supported way to run a CA whose key may not leave a service.
- **PAdES.** `PdfDocument.SignPades(output, key, certificate, chain, options)` from `RecursiveAI.OneCrypto.Pdf`. The certificate must carry the vault key's public key (Key Vault certificates are not read here: export the certificate, or issue one with the vault key).
- **OpenPGP.** `PgpExternalKeys.CreateCertificate(key.PublicKey, key, userIds, now)` builds a version 4 certificate around an RSA or NIST-curve vault key, self-signed by the vault; `PgpSecretKey.FromExternalKey(cert.Primary, key)` then signs detached or inline signatures and, for an RSA key flagged for encryption, opens messages. A vault key is a primary key here: Key Vault cannot hold the encryption subkey of an EC key (no ECDH).
- **The `onecrypto` tool.** The tool does not open vault keys yet; code that re-signs or re-issues with a key takes any `ISigningKey`, so it works with a vault key when called as a library.

## Errors

| Situation | Exception |
|---|---|
| Key or version not found (HTTP 404) | `AzureKeyVaultException`, `KeyNotFound` |
| Not allowed (403): role, access policy, the key's allowed operations | `Forbidden` |
| Token refused (401) | `Unauthenticated` |
| Throttled (429) after the SDK's retries | `Throttled`, with `RetryAfter` when the service gave one |
| 5xx or no connection after the SDK's retries | `Unavailable` |
| Bad request (400): wrong digest size | `BadRequest` |
| Bad request (400) on decryption: undecryptable ciphertext | plain `CryptographicException` |
| Signature that does not verify | `BadSignature` |
| Algorithm or key type the service or key does not offer; platform cannot check | `AlgorithmNotSupportedException` naming the algorithm and "Azure Key Vault" |

`AzureKeyVaultException` derives from `CryptographicException` and carries `StatusCode`, `ErrorCode` and `RetryAfter`. The SDK retries 429, 408 and 5xx (three times by default, honouring `Retry-After`) before the adapter sees the failure; tune it with `ConfigureClient`. Failures of the caller's `TokenCredential` surface as the credential throws them. A cancelled token raises `OperationCanceledException`.

## Trimming and NativeAOT

The adapter's own code is trim- and AOT-clean. `tests/AzureAotSmoke` publishes it with NativeAOT on its own: the SDK's warning count and the run result are in `docs/conformance.md`. Applications that trim should publish and test with their own credential type.

## How it is tested

- Against the SDK's own pipeline with a stand-in service (`FakeVault` in the tests) that has the service's JSON shapes: sign and decrypt for RSA 2048/3072 and P-256/384/521, every error, throttling with retry, a vault that returns a bad signature, CMS, X.509, PAdES and OpenPGP.
- Against a recorded session of the real service (`testdata/azure-key-vault/`), replayed through the pipeline in order. Request headers are never recorded, response headers are filtered to three, the tenant in the sign-in challenge and the vault and key names are replaced, and a test proves no token, secret or account identifier is in the file.
- Live, against a sandbox vault, when `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`, `AZURE_KEYVAULT_URL`, `AZURE_KEY_RSA` and `AZURE_KEY_EC` are in the environment (skipped otherwise). Against the vault's RSA 2048 and P-256 keys, and against software keys of EC P-384, EC P-521, RSA 3072 and RSA 4096 that the live tests create (names `onecrypto-test-*`) and delete and purge at the end: signatures checked by the library, the platform and OpenSSL; OAEP and PKCS #1 decryption of messages made by the platform and by OpenSSL; CMS, a CA, PAdES (2048/P-256), OpenPGP (2048/P-256, checked with GnuPG) and a two-phase signature whose second phase runs in a separate process (every size). secp256k1, Managed HSM and HSM-protected keys were not tried against the real service; the stand-in service covers the error outcomes and throttling.
