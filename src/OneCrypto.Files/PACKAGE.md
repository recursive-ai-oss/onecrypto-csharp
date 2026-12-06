# RecursiveAI.OneCrypto.Files

File formats for OneCrypto, the cryptography (not cryptocurrency) library for .NET: age v1 (X25519, scrypt, SSH and the post-quantum hybrid recipient, armor, constant-memory streaming), minisign and signify, SSH signatures (SSHSIG with `allowed_signers`) and offline Sigstore bundle verification against a trusted root you supply. One call each: `Age`, `Minisign`, `Ssh` and `Sigstore`, with every layer underneath public. It is unaffiliated with other products named OneCrypto.

The package makes no network calls. Age files and minisign, signify and SSH signatures made by the reference tools open here and the reverse; age decrypting to an `ssh-rsa` identity is not supported (the platform's RSA has no OAEP label). New age identities are post-quantum hybrid by default; `Age.GenerateClassicalIdentity()` makes one for older readers.

- Guide: <https://github.com/recursive-ai-oss/onecrypto-csharp/blob/v{VERSION}/docs/files.md>
- Source, issues and the full package list: <https://github.com/recursive-ai-oss/onecrypto-csharp>
- Changelog: <https://github.com/recursive-ai-oss/onecrypto-csharp/blob/v{VERSION}/CHANGELOG.md>
- Licence: MIT OR Apache-2.0, <https://github.com/recursive-ai-oss/onecrypto-csharp/blob/v{VERSION}/LICENSE-MIT> and <https://github.com/recursive-ai-oss/onecrypto-csharp/blob/v{VERSION}/LICENSE-APACHE>

## Security

OneCrypto has not been independently audited.
