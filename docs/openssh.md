# OpenSSH keys, certificates and revocation lists

The types are in `RecursiveAI.OneCrypto.Wire.Ssh`, in the core package.

Specifications: RFC 4251 §5 and RFC 4253 §6.6, and the OpenSSH documents `PROTOCOL.certkeys`, `PROTOCOL.krl`, `PROTOCOL.u2f` and `PROTOCOL.key`. Where they are silent, behaviour was observed by running OpenSSH 10.6.

## Signatures

`SshPublicKey.VerifySignature(data, signatureBlob, allowedAlgorithms, policy)` checks a signature blob in wire form.

- The algorithm named in the blob must be in `allowedAlgorithms` and be one the key can make; anything else is `UnsupportedAlgorithm`. Certificate type names are not signature algorithm names.
- Algorithms: `ssh-ed25519`, `rsa-sha2-256`, `rsa-sha2-512`, `ssh-rsa`, `ecdsa-sha2-nistp256`/`384`/`521`, `ssh-dss`, `sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com` and `webauthn-sk-ecdsa-sha2-nistp256@openssh.com`.
- `ssh-rsa` signs with SHA-1. It is accepted only when named.
- `ssh-dss` needs to be named **and** `CryptoPolicy.AllowSshDss`.
- RSA keys over 16384 bits, or under the policy's minimum, are refused. An RSA signature shorter than the modulus is padded, as some senders drop leading zeros.

### Security keys and WebAuthn

The result carries the authenticator's flags and counter. **Touch (`UserPresent`) and user verification (`UserVerified`) are not required by the check**: the caller applies its rule, for example requiring touch unless the key or certificate says `no-touch-required`.

For WebAuthn the client data must start with `"type":"webauthn.get"`, the signed data as an unpadded base64url `challenge`, and the signature's `origin`, in that order (WebAuthn §5.8.1.2, and what OpenSSH compares). It must also be one JSON object with no repeated member, which is stricter than OpenSSH. The extension-data flag must be set exactly when extension data is present. The attested-credential-data flag must be clear, as an assertion carries none (WebAuthn §6.1). The origin is returned in `Origin`; **the caller decides which origins to accept**.

## `authorized_keys` options

`SshPublicKey.ParseAuthorizedKey` returns the options as written. In a quoted value `\"` is a quote and does not end the value (sshd(8) AUTHORIZED_KEYS FILE FORMAT); an unterminated quote is a parse error.

## `ssh-dss`

For old network equipment only: 1024-bit p and 160-bit q, SHA-1, on the platform's DSA. Other sizes are `Unsupported`; keys are not generated. Public and private key files are read and written; `SshDsa.Sign` signs. `CryptoPolicy.Standard` and `Strict` refuse signatures either way; `AllowSshDss` opts in (`Permissive` has it). A platform without DSA gives `AlgorithmNotSupportedException` when the key is used. OpenSSH 10 has removed DSA, so the key files are checked against PuTTY's `puttygen` instead.

## Certificates

`SshCertificateBuilder` issues user and host certificates with any `ISigningKey` as the CA: Ed25519, ECDSA, or RSA with SHA-2. The subject may be any key type that is read here.

- No principals (valid for every name) needs `ValidForAnyPrincipal`; no expiry needs `NeverExpires`.
- Nothing is permitted unless asked for. `SshCertificateOption.StandardUserExtensions` is the set `ssh-keygen` adds by default.
- The signature is verified before the certificate is returned, so a faulty remote signer is caught.
- A `source-address` entry is an IPv4 or IPv6 address with an optional prefix length and no address bit set after the prefix, in the forms `ssh-keygen` takes. Anything else (a pattern, `*`, a host name, a zone) is refused when issuing, and in a certificate that holds such an entry `SshCertificateOption.TryReadText` returns false, so it matches no address.

`SshCertificate.VerifySignature` follows the same size limits and algorithm rules under `CryptoPolicy.Standard`, security-key CAs included. A valid signature alone does not make a certificate acceptable: the XML documentation of that method lists what else to check.

`SshCertificate.Parse` refuses a certificate over 256 KiB, more than 256 principals (the most `ssh-keygen` issues), a principal that is not UTF-8, a key id or principal that holds a NUL, and options that are repeated or out of order. Parsing does not check the signature, the validity, the principals or the critical options, or whether the CA is trusted: those are the verifier's.

A key id, in a certificate or a revocation list, need not be UTF-8 (some are Latin-1). Each byte `b` that is not reads as the lone surrogate U+DC00 + `b`, so it equals no id written in UTF-8, and `SshKrlBuilder.RevokeKeyId` takes such a string back as the original bytes.

## Key revocation lists

`SshKrl.Parse` reads, `SshKrlBuilder` builds and updates (`SshKrlBuilder.From`), and `SshKrl.Check` answers for a plain key or a certificate. Verdicts are compared with `ssh-keygen -Q`.

A certificate is revoked when its certified key or its CA's key is revoked (in full or by fingerprint), or its serial number or key id is listed for its CA or for any CA. Serial 0 means unnumbered and cannot be revoked by number. A listed certificate blob (rather than a key) revokes nothing.

**A list that cannot be read in full is an error, never a partial answer.** Unknown sections, unknown certificate subsections, unknown critical extensions, ranges holding serial 0, reversed ranges and wrong fingerprint lengths all fail the parse. Callers must treat a failed parse as "may be revoked".

The format is not authenticated. OpenSSH no longer writes signature sections; they are skipped **unverified** (`HasUnverifiedSignature`), as `ssh-keygen` 10.6 does. Get lists over a trusted channel, or sign the file with SSHSIG.

A list is refused whole when it holds an entry that would wrongly revoke nothing: a CA key or listed key of a known type that is malformed or goes by another name (`rsa-sha2-256`, `rsa-sha2-512`, the WebAuthn name, a certificate type name), or a key id with a NUL. OpenSSH loads some of these. A key or CA key of a type that is not read here at all (a newer algorithm) is kept, and written again by `SshKrlBuilder.From`: no login or certificate with such a key is accepted here, so the entry loses nothing. The builder refuses a NUL in any text it writes.

Limits (`SshKrlLimits`): 32 MiB and 4,000,000 records. A serial bitmap has at most 16384 bits, the most OpenSSH reads.

## Checks

Tests run `ssh-keygen` from `PATH` and `puttygen` when present. With `ONECRYPTO_OPENSSH` set to an OpenSSH installation prefix, a loopback `sshd` and `ssh` also accept an issued user and host certificate and honour a list built here. The fuzz target for lists and signature blobs is `sshkrl`.
