# RecursiveAI.OneCrypto.AzureKeyVault

Azure Key Vault and Managed HSM keys for OneCrypto, the cryptography (not cryptocurrency) library for .NET: RSA and EC keys that stay in the vault, used through the same signing and decryption interfaces as in-memory keys. CMS, X.509 issuance (a CA key in the vault), PAdES and OpenPGP signing take them directly, and a prepared signature can be signed with one as the second phase of a two-phase signature, in another process. It is unaffiliated with other products named OneCrypto.

The package references the core library and one SDK, `Azure.Security.KeyVault.Keys`; you supply the `TokenCredential`. Every signature the vault returns is checked against the key's public key before it is released. Key Vault offers no key agreement and no post-quantum key types today, so this package has neither.

This is an early preview, not independently audited. It was tested against the SDK's pipeline with a stand-in service, a recorded session and a live vault holding an RSA 2048 and a P-256 key.

- Guide: <https://github.com/recursive-ai-oss/onecrypto-csharp/blob/v{VERSION}/docs/keys-azure.md>
- Source, issues and the full package list: <https://github.com/recursive-ai-oss/onecrypto-csharp>
- Changelog: <https://github.com/recursive-ai-oss/onecrypto-csharp/blob/v{VERSION}/CHANGELOG.md>
- Licence: MIT OR Apache-2.0, <https://github.com/recursive-ai-oss/onecrypto-csharp/blob/v{VERSION}/LICENSE-MIT> and <https://github.com/recursive-ai-oss/onecrypto-csharp/blob/v{VERSION}/LICENSE-APACHE>
