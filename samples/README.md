# Samples

Each file is a complete program: `dotnet run samples/<file>.cs -- <arguments>`.

| File | Task |
|---|---|
| `09-load-any-file.cs` | Load any key or certificate file (PEM, DER, PKCS#8, PKCS#12, OpenSSH, ...) in one call: `Crypto.Load(path, _ => password)` |
| `02b-detached-ssh-minisign.cs` | Task 2, SSHSIG and minisign lines: `Ssh.Sign`/`Ssh.Verify` against an `allowed_signers` file, `Minisign.Verify` |
| `07-age.cs` | Task 7: age to a recipient (post-quantum hybrid by default) or with a passphrase: `Age.Encrypt`, `Age.EncryptWithPassphrase` |
| `08-sigstore-verify.cs` | Task 8: verify a Sigstore bundle against an identity and issuer, offline: `Sigstore.Verify` |
