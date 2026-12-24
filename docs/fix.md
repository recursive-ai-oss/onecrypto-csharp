# `onecrypto fix`: moving assets to post-quantum cryptography

`onecrypto scan` finds the quantum-vulnerable assets and prints a command for each; `onecrypto fix` runs it.

```
onecrypto fix <verb> <file> [--to TARGET] [options]
onecrypto fix --from scan.json [options]       # every finding of 'scan --json'
```

An option without its value is a usage error (exit status 2); an argument that starts with `--` is not taken for a value.

**Dry run by default.** Without `--apply` the command checks everything it can without writing (keys load, recipients suit, the original verifies) and reports what it would do. With `--apply` the results go beside the input as `<name>.pq.<ext>` (or to `--out`, a directory or the principal file name). An existing file is never overwritten, a private key (including a new signer key) is created with mode 0600, never widened and narrowed afterwards (on Windows it takes the permissions of the directory it is written to), and the original is never touched. A fix that fails writes nothing: streamed output goes to `<name>.partial` and is deleted on any error.

**Targets.** `ml-dsa-44|65|87`, `ml-dsa-65-ed25519` (composite), `ml-kem-512|768|1024`, `x25519-ml-kem-768`, `x448-ml-kem-1024`, `ed25519` (the names the scan prints). Without `--to` the crypto policy decides (`CryptoPolicy.NewSignatureSuite` and `NewKemSuite`): `--policy standard` (default) composite ML-DSA-65 with Ed25519 for signatures and ML-KEM-768 with X25519 for encryption; `--policy cnsa2` ML-DSA-87 and ML-KEM-1024. In OpenPGP the same choice means the RFC 9980 profiles (ML-DSA-65 with Ed25519 and ML-KEM-768 with X25519; ML-DSA-87 with Ed448 and ML-KEM-1024 with X448 under `cnsa2`). A signature target for an encryption certificate (or the reverse) is refused. New keys are generated on OneCrypto's own implementations (PKCS #8 in the seed form of RFC 9881 and RFC 9935).

**Protection of new private keys.** It holds for every private key `fix` writes: PKCS #8 (reissue, a new signer's key, ACME), OpenSSH and OpenPGP.

1. `--new-passphrase-file` (`NewPassphrase`): the key is written under that passphrase. For an OpenPGP key that gains a subkey, the whole key file is put under it.
2. Otherwise, when the file being fixed held a protected key and `--password-file` opened it, the new key takes the same passphrase.
3. Otherwise, when the file held a protected key, the fix is refused and nothing is written, in a dry run too, unless `--unencrypted-key` (`AllowUnencryptedKey`) asks for a key in the clear.
4. Otherwise (the file held no protected key: a clear key, a certificate or request alone, a public key, a signed message) the new key is written in the clear and the report says so in one line that names `--new-passphrase-file`.

An encrypted PKCS #8 key is an `ENCRYPTED PRIVATE KEY` block (RFC 5958 §3, PBES2). The files are still created owner-only.

## reissue

For a certificate, a certification request or a bare private key.

| Input | With `--ca` and `--ca-key` | Without |
|---|---|---|
| Certificate | New certificate for a new key, issued by the CA | Self-issued: a new self-signed certificate. Otherwise a PKCS #10 request (RFC 2986) for the same subject and extensions |
| Encryption certificate (key usage keyEncipherment only) | Issued by the CA | Only the key: a KEM key cannot sign a request, so there is no proof of possession to put in one. Enrol the public key with a protocol that proves possession another way |
| Request | New request, new key | the same |
| Private key | New key | the same |

**Carried over** (RFC 5280 §4.1–4.2): subject, subject alternative names, basic constraints (CA flag and path length), extended key usage, certificate policies, name constraints, policy mappings and constraints, inhibit anyPolicy, subject information access, and any extension this library does not know. Key usage is narrowed to what the new algorithm may carry (signing and certificate signing for ML-DSA; keyEncipherment for ML-KEM). **Renewed:** serial, validity (the new one starts at `--at`, default now, and keeps the old length, shortened if the CA certificate ends sooner, and says so), subject and authority key identifiers, and authority information access and CRL distribution points, which the issuing CA writes. Embedded SCTs are dropped. The old certificate stays valid until it expires or is revoked.

**From an ACME CA.** `--acme <directory-url>` replaces the CA you hold: the certificate is ordered from an ACME CA (Let's Encrypt, Pebble, step-ca, any RFC 8555 server) for the same DNS names and addresses, `http-01` is answered by writing the token file under `--acme-webroot` (needed with `--apply`), and the chain and the new private key are written beside the input. `--acme-email` gives the CA a contact address and `--agree-tos` says a person has read its terms of service. The key follows `--policy`; when the CA refuses the post-quantum key the order is made again with ECDSA P-256 and the report says so. Without `--apply` the command names the order and sends nothing. The account key is not kept. See [enrollment.md](enrollment.md). Without `--acme` or `--ca`, use the request this command writes.

## re-sign

CMS and S/MIME SignedData (attached or detached, DER or PEM), OpenPGP signatures and signed PDFs.

**The original is verified first.** A new signature says that the caller stands behind the content, so re-signing is refused (`InvalidOriginal`, naming the file and the signer) unless every signature on the original is good **and** was made by the caller or by somebody the caller vouches for. A good signature alone shows only that somebody holds a key (RFC 5652 §5.6, RFC 9580 §5.2).

The caller is what the caller supplies; nothing read from the file counts, neither a name, an identifier nor a certificate inside it. For each signature, the key it verifies with has to be one of these:

| | CMS and PDF | OpenPGP |
|---|---|---|
| The new signer's own key | the public key of `--signer-cert` (a renewed certificate on the same key counts) | the key in `--signer-key` |
| A certificate or key named with `--verify-cert` (repeatable) | the same public key | the signing key or a subkey of that certificate |
| Issued by a CA named with `--verify-cert` | issued **directly** by it (basic constraints CA, key usage keyCertSign if present) **and for signing content** (see below); the CA's signature is judged by the policy at the certificate's start date | no CA concept |

- **What a CA vouches for:** of the certificates it issued, those for signing documents or messages. The key usage, when present, has digitalSignature or nonRepudiation (RFC 5280 §4.2.1.3); the extended key usage, when present, has emailProtection, anyExtendedKeyUsage or documentSigning (RFC 5280 §4.2.1.12, RFC 9336). Server, client, device, code-signing and time-stamping certificates, and certificates with only a vendor's signing purpose, are vouched for by naming them with `--verify-cert` themselves.
- **Binary files:** a DER file is read as DER, whatever text stands in one of its fields.
- **Signatures that cannot be read:** an OpenPGP signature of a version this library does not read is one nobody vouches for.
- **Countersignatures:** `--replace` removes the old signers, and a countersignature (RFC 5652 §11.4) with them, so it is refused while there is one.
- **Chain and PKCS #12 files:** a `--verify-cert` file that holds an end-entity certificate vouches with its end-entity certificates only, so naming the old certificate as `fullchain.pem` or a PFX does not vouch for everything its CA issued. A file of CA certificates only vouches as above.
- **A key being replaced** (the usual reason to run a fix): name the old certificate with `--verify-cert`. With no `--signer-cert` a new key is made, which signed nothing, so `--verify-cert` is then always needed.
- **A renewed certificate:** on the same key, nothing to add beyond `--signer-cert`. On a new key, name the old certificate or its CA.
- `--ca` only issues the new certificate; it vouches for nobody unless it is also given as `--verify-cert`.
- Public roots and chain anchors vouch for nobody. Revocation of the old signer's certificate is not checked: do not name a CA whose revoked certificates may still be in use.
- **PDF, forbidden additions:** a file whose certification (no changes) or field lock forbids another signature is not signed again, whatever the options (ISO 32000-2 §12.8.2.2).
- **PDF:** every signature must pass as above (document time-stamps are not signatures on the content), and one of them must cover the document as it is now, apart from validation data and later signatures or time-stamps. A file that carries only time-stamps, or a signature that cannot be checked, is refused.

**Content you give is what gets signed.** A CMS message that carries its own content is signed again with `--content` (`DetachedContent`) only when the two are the same octets. An OpenPGP cleartext or inline-signed message and a PDF are signed over what they hold, so they are refused when content is given. `--force` does not change this. In a batch (`--from`), `--content` reaches every re-sign finding: run the detached signatures on their own.

**`--force REASON`** signs anyway, a stranger's content included; the report records the reason and names each signer nobody vouched for. In a batch (`--from`), a refused file does not stop the others and the exit status is 1. CMS is checked at `--at`; PDF by its byte-range, digest and signature checks (trust in the signer's chain is reported but does not block, because the fix has no anchors). The content is always the original octets, never a re-encoding.

**A mixed batch.** One list of `--verify-cert` options serves CMS, PDF and OpenPGP files together: the CMS and PDF fixes use the X.509 files and pass over OpenPGP keys, the OpenPGP fix does the reverse, and a file that is neither is refused by name. The signer options are not shared (`--signer-key` is an OpenPGP secret key for one kind and goes with `--signer-cert` for the other), so run the same list twice:

```
# CMS and PDF (OpenPGP signatures are refused: no --signer-key)
onecrypto fix --from scan.json --apply --verify-cert old-cert.pem --verify-cert old-release-key.asc
# OpenPGP (CMS and PDF are refused: --signer-key without --signer-cert)
onecrypto fix --from scan.json --apply --verify-cert old-cert.pem --verify-cert old-release-key.asc --signer-key new-release-key.asc
```

Both runs exit 1 because of the refused files.

| Format | What happens to the old signature |
|---|---|
| CMS | **Kept**: the new SignerInfo, its digest algorithm and its certificates are added (RFC 5652 §5.1, §5.3); the old SignerInfos are copied byte for byte. `--replace` writes the new signer only |
| OpenPGP detached | **Kept**: the old signature packets then the new (a signature file may hold several, RFC 9580 §10.3.2.1). `--replace` writes the new one only |
| OpenPGP cleartext and inline-signed | Replaced: those formats carry one set of signatures |
| PDF | **Kept**: a new signature is appended as an incremental update (ISO 32000-2 §12.8); the old bytes do not change, so the old signatures still verify. `--replace` does not apply |

The new signer is `--signer-cert` with `--signer-key` (OpenPGP: `--signer-key`, a secret key file). With neither, a CMS or PDF fix makes a new key for the old signer's subject, issued by `--ca` when given (see below) and **self-signed otherwise**; it says which, because whoever verifies has to trust a self-signed signer directly. `--tsa URL` time-stamps the new signature (RFC 3161): the only network access of the command.

**What your CA certifies.** When `--ca` would issue the new signer's certificate (CMS and PDF), its names come only from the certificate of a signature that is accepted without force: the signature is good, and that end-entity certificate is one you named with `--verify-cert` (that certificate itself, not only another on the same key) or was issued directly by a CA you named. With several signers, the names are those of the first such signature, whatever order the certificates are in. A signer certificate marked as a CA (basic constraints, as `openssl req -x509` writes by default) does not count, even when you name it, because the new certificate would carry its basic constraints and usages over; the way out is to give the new signer with `--signer-cert` and `--signer-key` (and keep `--verify-cert` naming the old certificate). If there is none, the fix is refused (`InvalidOriginal`) and nothing is issued or written, a dry run included. `--force` does not change this: give the new signer with `--signer-cert` and `--signer-key`.

## What stays in a file that is written again

The new file is the old one with the part being replaced exchanged; what stands around it is copied byte for byte.

| Input | Replaced | Kept |
|---|---|---|
| Armored OpenPGP message, signature or key | the armor block | everything before and after it |
| Cleartext signed message | the `Hash` header and the signature block | the text with its line endings and empty lines, and what follows the signature |
| Inline-signed message | the signed message (file name and date of the literal packet are carried over) | what follows an armor block |
| PEM CMS message | the CMS block | what follows it |
| OpenSSH private key file | the private key block | text before and after it (white space alone in front of the block is dropped: OpenSSH does not read it) |
| `authorized_keys` line or `.pub` file | the key type and key of the first line | its options and comment, and every other line |

The fix is refused, and nothing written, when keeping the rest is not possible: a second OpenPGP armor block, a second CMS block or a private key block beside the one replaced; an OpenPGP key file that holds more than one key, or packets the rewrite would lose (`rotate` adding a subkey).

## re-encrypt

CMS EnvelopedData and AuthEnvelopedData (DER or PEM) and OpenPGP messages. `--key` opens the old message, each `--recipient` is a new recipient's certificate. The output is encrypted to the new recipients only.

- **CMS:** ML-KEM and composite ML-KEM recipients get a KEMRecipientInfo (RFC 9629, RFC 9936); X25519/ECDH recipients a key agreement; RSA recipients key transport. At least one recipient must be post-quantum, or the new message is no safer and the fix refuses. The kind stays (EnvelopedData stays AES-CBC, AuthEnvelopedData stays AES-GCM); the encapsulated content type is carried over unchanged, so a signed-then-enveloped message stays signed inside.
- **OpenPGP:** the recipient certificates decide the packets (PKESK v3/v6, SEIPD v1/v2, RFC 9980 for post-quantum subkeys). Only the encryption layer changes: the packets inside it (one-pass signatures, literal data, signatures, compression) are carried over as they were, so a signed-and-encrypted message stays signed. A signature that names intended recipients (RFC 9580 §5.2.3.36) holds only for those it names: a new recipient it does not name sees it as made for someone else. The preview says so before anything is decrypted, and the run says how many of the new recipients are not named. Verify before re-encrypting, and keep the original.
- **Streaming:** decryption feeds encryption through a 1 MiB buffer on a second thread, so memory is flat whatever the size, and the plaintext exists nowhere else. Decryption writes to a stream and encryption reads from one, so one side must run apart from the other; a dedicated thread is used rather than a pooled one because it blocks for the whole message, and the buffer is cleared when the fix ends (a pipe from `System.IO.Pipelines` would keep the plaintext in pooled arrays that are not cleared).
- **Fail closed:** a wrong key (`WrongKey`), a failed authentication tag or padding check (`IntegrityFailure`) or any other failure to open the original stops the fix with a typed error and **no output file**. An authenticated original (AuthEnvelopedData, SEIPD) releases no plaintext before its checks; a CBC-only original cannot be checked before its last block (RFC 5652 §6.3), which is why the output is a temporary file that is deleted on failure.

## rotate

- **OpenSSH keys:** RSA, DSA and ECDSA keys move to Ed25519 (`PROTOCOL.key` format), keeping the comment; **OpenSSH has no post-quantum host or user key type**, so this is as far as an SSH key can go, and the report says so. The session key exchange (`mlkem768x25519-sha256`) is the part that already protects against a recording. Files: `<name>.pq` and `<name>.pq.pub`.
- **OpenPGP keys** (secret key file; `--password-file` for a protected one):
  - `x25519-ml-kem-768` (the default; `x448-ml-kem-1024` under `--policy cnsa2`) **adds a post-quantum encryption subkey to the existing key** (RFC 9980 appendix A.2): the identity, certifications and signing key stay. Files: `<name>.pq<ext>` (the secret key with the subkey) and `<name>.pq.pub<ext>` (the certificate to publish). A key that already has one is reported and left alone.
  - `ml-dsa-65` or `ml-dsa-87` **makes a new key** (RFC 9980 profiles) with the same User IDs, certified by the old key, and writes the old key's revocation certificate **without applying it** (`<name>.pq.revocation<ext>`): revoking is yours to decide once everyone has the new key.

## Whole fix lists

`onecrypto scan --json > scan.json`, then `onecrypto fix --from scan.json --ca ca.pem --ca-key ca.key ...` runs each finding with the keys and options given. A finding the supplied keys cannot serve (a re-encryption without `--key`, a location inside an archive or a mail store, a line of a key list) comes back **refused with the missing input named**; the rest still run. `reconfigure` (TLS endpoints) has nothing to run.

## Exit status

0 everything ran, 1 something was refused, 2 bad usage.

## Library

`CertificateFix.Reissue`, `CmsFix.ReSign` (vouch with `ReSignOptions.VerifyCertificates`) and `CmsFix.ReEncrypt`, `SshFix.Rotate` take objects and return a `FixResult` (files by role, and report lines: written, kept, skipped with a reason). `Fix.Run(request, handlers)` (which applies the passphrase rule above; `CertificateFix.Reissue` and `IFixHandler.TryFix` called directly return PKCS #8 keys in the clear) and `Fix.ApplyList(findings, template, handlers)` work on files; `PgpFixHandler` (`.OpenPgp`) and `PdfFixHandler` (`.Pdf`) are the handlers for their packages. Nothing reads the clock: every request carries `Now`.

## Checked against

`tools/fix/interop.sh` runs each verb through the tool and reads the results with OpenSSL (`x509`, `verify`, `req -verify`, `cms -verify`, `cms -decrypt`), `ssh-keygen` and `pdfsig`; `tests/OneCrypto.Fix.Tests` round-trips every finding class of the scan corpus (scan, fix, scan again).
