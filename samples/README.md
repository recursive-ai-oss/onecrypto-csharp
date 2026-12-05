# Samples

Each file is a complete program: `dotnet run samples/<file>.cs -- <arguments>`. The two or three lines that do the work are marked "The two lines"; the rest is setup so that each sample runs on its own with no arguments, offline.
Add `--cnsa2` where a sample accepts it to run the same code under the CNSA 2.0 policy: the keys and signatures become ML-DSA-87 and ML-KEM-1024.

| File | Task |
|---|---|
| `01-openpgp-encrypt-file.cs` | Encrypt and decrypt a file with OpenPGP: `Pgp.Encrypt(file, certificate)`, `Pgp.Decrypt(message, certificate)` |
| `02-detached-signature.cs` | Sign and verify a detached signature (OpenPGP): `Pgp.SignDetached`, `Pgp.VerifyDetached` |
| `03-cms-sign-with-pfx.cs` | CMS sign and verify with a PFX: `Cms.SignDetached(data, pfxPath, password)`, `Cms.VerifyDetached(signature, data, trusted)` |
| `04-dev-ca.cs` | Make a dev CA and a TLS server certificate: `Pki.CreateCa`, `Pki.IssueTlsServer` |
| `05-timestamp.cs` | Time-stamp a file with an RFC 3161 authority and verify the token: `Tsa.StampAsync`, `Tsa.Verify` |
| `06-pdf-lta.cs` | Sign a PDF at PAdES B-LTA and validate it: `document.SignLta(...)`, `document.Validate(trusted)` |
| `04-lets-encrypt.cs` | Get a certificate from Let's Encrypt (staging by default): `Acme.GetCertificateAsync(ca, [name], AcmeChallengeResponder.Http01(...))` |
| `09-load-any-file.cs` | Load any key or certificate file (PEM, DER, PKCS#8, PKCS#12, OpenSSH, ...) in one call: `Crypto.Load(path, _ => password)` |

Samples for the other tasks arrive with the packages they need:

| Task | Waits on |
|---|---|
| 2 (SSHSIG and minisign lines), 7 age with a passphrase or recipients, 8 verify a Sigstore bundle | the `.Files` package (`Ssh`, `Minisign`, `Age`, `Sigstore`) |
| 4 (the Let's Encrypt line) | the enrollment clients (`Acme`) |
| `02b-detached-ssh-minisign.cs` | Task 2, SSHSIG and minisign lines: `Ssh.Sign`/`Ssh.Verify` against an `allowed_signers` file, `Minisign.Verify` |
| `07-age.cs` | Task 7: age to a recipient (post-quantum hybrid by default) or with a passphrase: `Age.Encrypt`, `Age.EncryptWithPassphrase` |
| `08-sigstore-verify.cs` | Task 8: verify a Sigstore bundle against an identity and issuer, offline: `Sigstore.Verify` |
