# OpenPGP packet layer

`RecursiveAI.OneCrypto.OpenPgp` reads and writes the OpenPGP wire format: RFC 9580 (versions 4 and 6), RFC 9980 post-quantum key and PKESK formats, version 3 keys and signatures (read), and the LibrePGP version 5 packets (read). The packet layer only turns bytes into typed, immutable packets and back; messages (sign, verify, encrypt, decrypt) are built on it and described under [Messages](#messages).

Namespace: `RecursiveAI.OneCrypto.OpenPgp.Packets`. Spec: RFC 9580 §4 (packet syntax), §5 (packet types), §6 (armor), §10 (transferable keys); draft-koch-librepgp §5 for version 5.

## What is read

- **Headers** (§4.2): old and new format, every length form. Partial body lengths are read on any packet type, and the final chunk must be a definite length. Indeterminate length (old format) reads to the end of the input.
- **Packet types**: every tag of §5 plus the LibrePGP OCB-encrypted-data packet (tag 20). Typed: public and secret keys and subkeys (versions 2 to 6, fingerprint and key ID per §5.5.4, secret-key protection per §5.5.3, including the GnuPG "GNU dummy" S2K), signatures (3, 4, 5, 6) with every subpacket of §5.2.3.7, one-pass signatures, PKESK (3, 6), SKESK (4, 5, 6), SEIPD (1, 2), symmetrically encrypted data, literal, compressed, user ID and attribute, trust, marker, padding. An unknown tag, version or algorithm becomes an `UnrecognizedPacket` (or an unknown subpacket) carrying its bytes.
- **Signature counts**: the subpacket-area counts are two octets in versions 4 and 5 and four octets in version 6 (RFC 9580 §5.2.3, LibrePGP §5.2.3).
- **Critical bit**: a critical subpacket that is not understood is listed by `SubpacketArea.UnrecognizedCritical()`; the parser never discards it, and a verifier decides what to do with it (RFC 9580 §5.2.3.7 says to treat the signature as invalid).
- **Armor** (§6): `Armor.Decode`/`TryDecode`, `ArmorReadStream`, `ArmorWriteStream`. The CRC-24 is optional; when present it is checked. Headers are kept in order. `ArmorReadOptions.Strict` (used by `sop`) refuses leading and trailing text and over-long lines; `Lenient` is the default.
- **Transferable keys** (§10): `TransferableKey` groups a key's packets into primary key, direct and revocation signatures, user IDs and attributes with their certifications, and subkeys with their binding signatures. Anything that does not fit stays in order as trailing packets; `ToPublic()` derives the certificate from a secret key.

## Lossless

Every packet keeps the exact bytes it was read from (`OriginalEncoding`, including the header form and length encoding). Writing a parsed stream with `PacketParser.Write` reproduces the input byte for byte; `canonical: true` writes new-format headers with definite lengths instead. Hashing is always over the retained bytes (a signature's hashed region is a slice of the input, not a re-encoding).

## Limits (`OpenPgpLimits.Default`)

| Limit | Default |
|---|---|
| packet body | 16 MiB (stream readers expose larger bodies as a `Stream` and never buffer them) |
| packets per stream | 1,048,576 |
| subpackets per area | 4,096 |
| multiprecision integer | 65,535 bits |
| armor line | 8,192 bytes; 256 header lines |
| armored input | 64 GiB |

Violations raise `OpenPgpParseException` with an `OpenPgpError` code and the byte offset; every parse entry point has a `Try` form returning an `OpenPgpFailure`.

### Signature checks of one certificate

The number of keys and signatures is the sender's choice, so judging a certificate is limited to 8,192 units of signature checks, and 256 failed checks over one key. A check is one unit; with an RSA key over 4096 bits or with a long exponent it is more, in proportion to the square of the modulus length and to the exponent length. One judgement is the primary key and the key asked about (`StateAt`, verification), or, when a signing or encryption key is chosen, the primary key and all subkeys in file order. The result never depends on what was asked before.

- Read first are the revocations by the primary key, then its self-signatures, then, for each subkey, revocations before bindings. Only self-signatures count against the limit: a certification that names only other keys is not checked.
- A revocation, direct key signature or subkey binding that names only other keys is still tried, after all the others and at most 32 of each list; running out on these leaves the key as its own signatures say.
- Signatures on User IDs that do not check have an allowance of their own of the same size.
- A key whose judgement does not fit is not valid and `PgpKeyState.Reason` says that the limit was reached (a revocation checked before that is still reported). Encrypting then fails with `PgpFailure.LimitExceeded` when no other key is usable; keys judged in full stay usable.
- With several certificates of one primary key, the revocations from the others count against the same limit.
- `PgpUserIds.IsCertified` is limited the same way, and `Merge` keeps signatures past the limit unchecked, for the judgement to check.

## Streaming

`PacketReader` walks a `Stream` frame by frame. `PacketFrame.Body` is a forward-only `Stream` over the body (partial chunks joined); a frame that is never turned into a typed packet costs no allocation. A synthetic 1 GiB literal-data packet in 64 KiB partial chunks is read with working-set growth far under 100 MiB (see the test `ALargeStreamedLiteralPassesInConstantMemory`, which measures the process working set while reading; set `ONECRYPTO_STREAM_CHUNKS=16384` for 1 GiB).

## Checked against

- RFC 9580 Appendix A samples (all parse and write back identically; fingerprints are the published ones).
- A generated corpus: keys, certificates, signatures and messages from GnuPG 2.4 and 2.5, Sequoia `sq` 1.5 (v4, v6, post-quantum), RNP 0.17, OpenPGP.js 6.3 and GopenPGP 3 (through gosop). Every file parses and writes back identically; fingerprints equal `gpg --with-colons` and the other tools' listings. Counts are in [sop.md](sop.md#corpus).
- A hand-built version 3 RSA key (MD5 fingerprint computed independently).
- A fuzz target (`pgppacket`) over packets and armor.

## Messages

Namespace `RecursiveAI.OneCrypto.OpenPgp`: `PgpMessageReader` (`Read`, `ReadSigned`, `VerifyDetached`, `VerifyCleartext`), `PgpMessageWriter` (`Write`, `SignDetached`, `SignCleartext`), each with an `...Async` twin, over `PgpCertificate` (a transferable key with its binding, expiry, revocation and usage evaluated at a given time), `PgpKey` and `PgpSecretKey` (an unlocked secret key; S2K-protected keys are opened with CFB-254/255, AEAD-253 and Argon2). Every call takes the reference time (`Now`) and a `CryptoPolicy`; results are `PgpReadResult` with one `PgpSignatureResult` per signature (signer, fingerprint, creation time, hash, policy verdict and reasons).

**Reading** (`PgpMessageReader.Read`)

- Signatures v3, v4 and v6 (binary, text, standalone, detached, one-pass, cleartext) over RSA, DSA, ECDSA (NIST and Brainpool), EdDSA (legacy and Ed25519/Ed448), and the RFC 9980 ML-DSA+Ed25519 / ML-DSA+Ed448 composites (both parts must verify; version 6 and a 256-bit digest or larger only). Bytes are hashed as received.
- Public-key encrypted session keys v3 and v6: RSA, ECDH (NIST, Brainpool, legacy Curve25519), X25519, X448, ML-KEM-768+X25519 and ML-KEM-1024+X448. Passwords: SKESK v4 (CFB), v5 (LibrePGP, OCB) and v6 (AEAD, Argon2 or iterated S2K). A session key can be supplied directly.
- Encrypted data: SEIPD v2 (EAX, OCB, GCM; chunked), SEIPD v1 with MDC, LibrePGP OCB Encrypted Data, and old Symmetrically Encrypted Data only with `AllowUnauthenticatedEncryption` (default refused with `PgpFailure.UnauthenticatedEncryption`). Ciphers: AES, Camellia, Twofish and the decrypt-only IDEA, TripleDES, CAST5 and Blowfish.
- Compression: ZIP and ZLIB, with an expansion ceiling of 1 MiB plus 1032 times the compressed octets read, and `MaxNesting` (8) layers. BZip2 (algorithm 3, read only) is our own decompressor of the published format: it checks every block CRC and the stream CRC, refuses the obsolete randomised block form, holds one block (at most 900,000 entries) in memory and produces its output on demand; because one block of a repeated byte shrinks to a few dozen octets and expands to about 46 MB, its ceiling is 128 MiB plus 1032 times the compressed octets read (a larger output is `PgpFailure.LimitExceeded` before it is written). Writing BZip2 is not offered.
- LibrePGP, read: version 5 keys (certificates are evaluated and bound with version 5 signatures; secret keys unprotected, with CFB protection, or with OCB protection (usage 253: the string-to-key output is the OCB key, the first 15 octets of the 16-octet IV field are the nonce, the additional data is the tag, cipher, mode 2 and the public key packet from its version octet)), version 5 signatures (the trailer counts the hashed header in eight octets and a document signature also hashes the literal packet's format, name and date, six zero octets when detached, `t` and five zeros when cleartext), SKESK version 5, OCB Encrypted Data (OCB and EAX), and the Kyber composite (algorithm 8, X25519 + ML-KEM-768 and X448 + ML-KEM-1024: KMAC256 combiner, SHA3 key shares, a 32-octet version 5 fingerprint in the fixed information). GnuPG 2.5 exports a Kyber secret key as its own S-expression behind a private-use string-to-key (mode 3); that form and the draft's own layout are both read. Kyber over NIST and Brainpool curves is reported as unsupported: messages GnuPG 2.5.24 wrote for those did not open with the construction the draft describes (the key share and the combiner were varied: hash width, input order, compressed points), so nothing is written for them either. Without ML-KEM on the platform a Kyber message is `PgpFailure.Unsupported`.
- Not yet: SLH-DSA.
- SHA-224 and RIPEMD-160 are verify-only: the platform has neither, so they are computed here (`PgpHash`) to check old signatures and to read keys and messages whose string-to-key uses them. New signatures with them are refused (`PgpFailure.PolicyViolation`). `CryptoPolicy.Standard` treats RIPEMD-160 like SHA-1 (flagged from 2011, rejected from 2031); `Strict` rejects it; SHA-224 has no rule. RSA signatures over them verify through the verify-only PKCS#1 verifier with the DigestInfo for SHA-224 (2.16.840.1.101.3.4.2.4) and RIPEMD-160 (1.3.36.3.2.1).

**Writing** (`PgpMessageWriter.Write`): `PgpWriteOptions.HiddenRecipients` writes every public-key encrypted session key packet without naming its recipient (RFC 9580 section 5.1.1: version 3 with an all-zero key ID; section 5.1.2: version 6 with a zero-length key field), for blind copies. The reader tries each secret key it holds for such a packet. GnuPG 2.4.4 and 2.5.24 and Sequoia `sqop` 0.38.0 open these messages.

**Known oracle behaviour:** GnuPG 2.5.24 (libgcrypt 1.12.4) imports the secret half of an *unprotected* version 4 Curve25519 encryption subkey under a key grip that does not match the public subkey, so `gpg -K` shows `ssb#` and decryption says "No secret key". Of 20 freshly generated unprotected `Rfc4880Curve25519` keys of ours, GnuPG 2.5.24 decrypted with none, while GnuPG 2.4.4 and `sqop` 0.38.0 imported and decrypted all 20. An unprotected key that GnuPG 2.4.4 generated and exported itself fails in 2.5.24 the same way. A key generated inside a 2.5.24 home works there. Password-protected keys import and decrypt in 2.5.24 (two-way results below). Public-key use (importing the certificate, verifying, encrypting to it) is not affected.

**Certificates at a point in time** (`PgpKey.StateAt`)

- A subkey that appears more than once in a certificate (the same fingerprint) is one key, judged with the signatures of all copies, revocations included, whichever stands first; its secret part is that of any copy that has one. Repeated User IDs are judged the same way. A subkey with the same key material and another creation time is another key. The packets are kept as read.
- A call that is given several certificates with the same primary key, in any of its lists (verification certificates, recipients, signers and secret keys, external keys, revokers, the `sop` arguments, the trust network), judges them as one certificate that holds the packets of all of them, as a merge would: the newest valid self-signature decides expiry, key flags and preferences, and a revocation counts, whichever certificate holds it. In a certificate joined this way, signatures that do not check have an allowance of their own, so a certificate full of them changes nothing. The joined certificate is only judged: the certificates a call returns, and the secret keys it uses, are the ones passed in, and a signature result's signer comes from the certificates to verify with. A signer whose key is revoked among the certificates of the call, its own included, is refused. A single `PgpCertificate` judges only what it holds: `StateAt` and `FindSigningKey` cannot know of a revocation held elsewhere (merge the certificates first). `ParseAll` returns each certificate as it stands. `Parse` returns one certificate: the first, merged with every later certificate or armored block that has its primary key (certificates with other primary keys are not returned).
- `PgpCertificate.ParseAll` reads every armored block of its input. A block that does not decode, or does not hold transferable keys, refuses the whole input.
- A designated revoker's revocation whose key is of a size that is not supported is reported as not checked.

- A key is valid at time T when it exists, a binding signature in force at T covers it (newest first; a binding that has itself expired, or whose user ID was revoked since, is out; a signing subkey also needs an unexpired primary key binding signature), it has not expired and it is not revoked.
- Signing: a signing key that is revoked, or whose primary key is revoked (RFC 9580 §5.2.1.11), in any certificate of the call does not sign, whatever else holds for the two keys (an expired or unbound primary key hides neither revocation). The signers are judged before anything is written. `PgpPreparedSignature.PrepareDetached` judges the certificate its key comes from.
- Keys without a fingerprint: a version 4 key with more than 65,535 octets of public body has none (the hash carries a two-octet length, §5.5.4.2), nor has a version 3 key of an unknown algorithm. Such a subkey is skipped like one that does not decode (kept in the packets, never judged, looked up or used); such a primary key is a parse error.
- Revocations: "no reason", "compromised" and unknown reason codes are hard and invalidate the key at every time; "superseded", "retired" and "user ID no longer valid" count only from their creation. An expired revocation signature is ignored.
- Designated revokers (RFC 9580 §5.2.3.23): a Revocation Key subpacket in the hashed area of a verified self-signature lets that key revoke the primary key or a subkey. Signature verification and the web of trust check such a revocation with the revoker's certificate when it is among those supplied; one the named key did not sign is ignored. When the revoker's certificate is not supplied, the revocation cannot be checked: the key's validity does not change (anyone can add such a packet to a copy of the key), and `PgpKeyState.Reason` and the signature result's reasons say that a revocation by a designated revoker is present and name the revoker's key. An application that must not accept a possibly revoked key supplies the revoker's certificate or treats that note as a failure. To supply it: `PgpKey.StateAt(at, revokers)`, `PgpCertificate.FindSigningKey(at, revokers)`, `PgpWriteOptions.RevokerCertificates` for encryption, and `PgpReadOptions.Certificates` when verifying. A revocation from a key the owner did not name in a valid self-signature is ignored. Designated revocations are accepted with any hash. Where the self-signature that names a revoker cannot itself be checked (an unsupported hash algorithm, or a critical subpacket that is not understood), the key is not taken as revoked by it, and a revocation by that key is reported in `PgpKeyState.Reason` as not checked.
- Revocations that cannot be checked: a key or subkey revocation, by the key itself or by a designated revoker whose certificate is supplied, whose signature check cannot be carried out (a hash or signature algorithm that is not available, say) does not change the key's validity, because anyone can add such a packet. `PgpKeyState.Reason` and the signature result's reasons say that it is present and why it was not checked. An application that must not accept a possibly revoked key treats that note as a failure. A revocation of the key itself is noted when it names the primary key as its issuer or names no issuer. A revocation that is checked and fails is ignored without a note, and so is one with a critical subpacket that is not understood (RFC 9580 §5.2.3.7: the signature is in error).
- A subkey binding over a post-quantum algorithm made with MD5, SHA-1 or RIPEMD-160 does not bind (RFC 9980 §7.2).
- An unknown critical packet (an unassigned type below 40) refuses the whole detached signature, signature block or message (RFC 9580 §4.3). The packet reader lists it as an unrecognized packet, and reading certificates and keyrings keeps it with the key.
- When a user ID is marked primary, the other user IDs do not decide flags or expiry. An empty Key Flags subpacket means the key may do nothing.
- Issuer subpackets are hints: a signature is tried against every key the hints name, then against every key of its algorithm, and only a key that verifies it counts. A binding is judged by the primary key's verification, not by what it claims about its issuer. A critical subpacket or notation we do not understand voids a signature (RFC 9580 §5.2.3.7).
- A secret key decrypts only when its flags allow encryption; keys that name a PKESK but are certify-, sign- or authenticate-only are skipped.

**Message grammar** (RFC 9580 §10.3): session key packets must be followed by encrypted data, a one-pass header must be closed by its signature, and a signature after the literal data needs its one-pass header; anything else is `PgpFailure.MalformedMessage`. Unknown packet versions, session keys with unknown string-to-key types, and signatures with unknown hash algorithms are skipped, not fatal. The first partial chunk of a packet must hold at least 512 octets. Armor headers may be UTF-8.

**Fail closed**

- SEIPD v1 (no chunking) is decrypted into a spool (memory up to a few MiB, then a temporary file that exists with owner-only permissions from the moment it is created, mode 0600 on Unix, opened exclusively, deleted when closed and on every failure path; on Windows it lives in the per-user temporary directory) and released only after the MDC matches. The spool can hold plaintext that has not passed its check, so the temporary directory should not be shared; a crash can leave the file behind, still owner-only. SEIPD v2 and OCB Encrypted Data release a chunk only after its tag verifies; a bad final tag or chunk count throws after earlier chunks were delivered, so a streaming caller that must not act on partial data uses the `...Async` forms, which write to the caller's stream only after the whole operation has succeeded.
- **One failure for every reason a session key cannot be used** (RFC 9580 §13.5). A public-key session-key packet addressed to one of the supplied keys that cannot be unwrapped (bad RSA padding, a wrong length, a bad checksum, a failed key unwrap) is not reported as such: it is replaced by a substitute key of the size the encrypted data asks for, derived from the private key and the value of the session-key packet's fields (the same on every attempt; an RSA ciphertext written with fewer or more leading zero octets is the same value), which goes through the same check as a key that unwrapped but is wrong. Both end in `PgpFailure.CannotDecrypt` with one message, after the same steps. `NoDecryptionKey` stays for a message whose session-key packets do not address any supplied key (a public fact), `KeyIsProtected` when a locked key that could open the message was seen and the data did not open (whatever happened to the other session-key packets), and `LimitExceeded` when only a key-derivation limit stopped it. The padding and checksum validation accumulates its verdict in a mask and tests it once, and it has a timing test, as does the failure path of an RSA packet (bad padding against bad checksum). The platform's RSA decryption throws on bad padding and the reader catches it; that costs about 1.5% more than a decryption whose padding was valid and whose checksum was wrong (x64, indicative, docs/timing.md). It is a residual of the platform call, with no constant-time claim for RSA session-key packets.
- **Which session-key packet may open which data** (RFC 9580 §10.3.2.1). A v1 SEIPD (and SED) is opened by v3 PKESK and v4 SKESK packets, a v2 SEIPD by v6 packets only. A session-key packet whose version does not align with the encrypted data is discarded; when that leaves none, the read fails with `MalformedMessage`. LibrePGP's OCB Encrypted Data is not constrained.
- **Signatures are bounded.** At most 256 signatures hash the content of one message, detached signature file or cleartext block; more is `LimitExceeded`, since each one hashes all of it again.
- **Session-key packets are bounded.** At most `OpenPgpLimits.MaxSessionKeyPackets` (64) precede one encrypted layer (`LimitExceeded` before any is tried), and `OpenPgpLimits.MaxS2kWork` (8,388,608 units: one KiB hashed for iterated-and-salted S2K, one KiB of memory per pass for Argon2) caps the string-to-key work one read spends on password packets. A packet over the remaining budget, or over the Argon2 limits, is skipped, so one hostile packet in front of a good one costs a skip, not the message; `LimitExceeded` is reported only when nothing else opened it.
- **What protected the plaintext.** `PgpReadResult.Protection` says `Aead` (SEIPD v2), `OcbEncryptedData` (LibrePGP), `Mdc` (SEIPD v1), `None` (SED, decrypted only with `AllowUnauthenticatedEncryption`; the content may have been altered) or `NotEncrypted`; with nested layers it is the weakest. An empty `Signatures` list means the message carried no signature, not that the content is authentic: decryption is not verification.
- **SEIPD v1 candidates.** The two-octet quick check only narrows the candidate session keys (RFC 9580 §13.4); every key that passes it is carried through the whole body and judged by the MDC, so a false positive on a wrong key cannot hide the right one.
- Unauthenticated old SED output is released as it decrypts, which is why it needs the opt-in.

**Writing** (`PgpMessageWriter.Write`)

- The format is chosen from the recipients: SEIPD v2 when every recipient key is version 6 or advertises the AEAD feature, otherwise SEIPD v1; AES-256 with OCB (or the recipients' AEAD preferences; with SEIPD v1, the first of AES-256, AES-192, AES-128 that every recipient listing preferences accepts); ECDH recipients whose key names a key-wrap cipher other than AES or a KDF hash below SHA2-256 are refused; a version 6 padding packet of 16 to 255 random octets in v2 messages. `ForceSeipd1` overrides.
- PKESK v3/v6 for RSA, ECDH, X25519, X448, ML-KEM composites; SKESK v4 (iterated-salted SHA-256) or v6 (Argon2id, 3 passes, 4 lanes, 64 MiB) for passwords. A password message is never written with a legacy cipher.
- Signatures v4 and v6 through `ISigningKey`: default hash SHA-512 (the digest that matches the curve for ECDSA), salted for v6. Literal data keeps filename and date; text mode canonicalises line endings. Compression ZIP or ZLIB on request, none by default. Cleartext signing follows RFC 9580 §7 (dash-escaping, `Hash:` header).
- Armor is written with the CRC-24 line: GnuPG 2.4 and 2.5 refuse armor with neither padding nor CRC (data lengths that are multiples of 3). Readers keep the CRC optional.

**Choosing the container when writing** (`PgpWriteResult.Format` and `Reason` report what was chosen). The recipients' keys decide, as their Features octet and key version announce what they read:

| Recipients | Container |
|---|---|
| every key is version 6 or announces SEIPD v2 (0x08), none is version 5 | SEIPD v2 (RFC 9580), PKESK v6, SKESK v6 |
| every key is version 5 or announces OCB Encrypted Data (0x02) | LibrePGP OCB Encrypted Data (tag 20, AES with OCB, 256 KiB chunks), PKESK v3, SKESK v5 for passwords |
| anything else, including a mix of the two | SEIPD v1 (the one container all of them read) |
| passwords only | SEIPD v2; `ForceLibrePgp` selects OCB Encrypted Data, `ForceSeipd1` SEIPD v1 |

A version 5 key signs with version 5 signatures (the only case in which they are written); version 5 keys are never generated. ECDH to a version 5 key names the leftmost 20 octets of its fingerprint in the KDF (draft-koch-librepgp §13.5). Encrypting to a Kyber key (X25519 or X448) writes the LibrePGP PKESK.

**Limits**: `OpenPgpLimits` for packets; the expansion ceiling above; S2K cost from untrusted input is bounded by `CryptoPolicy.KdfLimits` (Argon2 memory 2 GiB by default); password and key passwords are tried against every candidate in turn.

**Async twins** spool their input (memory up to 4 MiB, then a temporary file) and run the synchronous pipeline: I/O does not block, memory is constant, the CPU work is not parallelised.

**Checked against**: RFC 9580 Appendix A (inline, cleartext, detached, X25519/OCB, password EAX/OCB/GCM, Argon2 SKESK, locked key), RFC 9980 Appendix A.1–A.4 (v6 and v4 ML-KEM-768+X25519 with SEIPD v1 and v2, ML-DSA-65+Ed25519, ML-DSA-87+Ed448/ML-KEM-1024+X448 messages and detached signatures), GnuPG-written messages in every legacy cipher, old SED and LibrePGP OCBED (`testdata/openpgp/legacy`, regenerated by `tools/oracles/legacy-ciphers-fixtures.sh`), two-way runs with GnuPG 2.4.4, 2.4.8 and 2.5.24, Sequoia sqop 0.38, gosop 1.1 and OpenPGP.js 6.3 (`tools/oracles/sop-matrix.sh`, `tools/oracles/gpg-messages.sh`), and the interoperability suite ([sop.md](sop.md)).

Intended recipients (RFC 9580 §5.2.3.36): a signature that names them is `Rejected` unless it is read inside encryption that one of the caller's keys for a named primary key opened. Detached and cleartext signatures, unencrypted messages, and messages opened with a password or a supplied session key do not qualify. Such a signature, one that otherwise verifies, has `NotIntendedRecipient` set, which tells it apart from a bad one; a hidden recipient the sender did not name is in the same position as anyone else not named. `PgpReadOptions.AcceptUnintendedRecipient` (default false) reports it as valid instead, with the flag still set. Signatures without the subpacket are unaffected.

A signature packet that stands before its data (§10.3) is verified like a one-pass signature. In a detached signature file (§10.4) every `PGP SIGNATURE` block is read, with any text before, between and after them; the 256-signature limit and the armor size limit cover the whole file. A `PGP PUBLIC KEY BLOCK` after a signature block is ignored: nothing in it is imported, used to verify or trusted, `PgpReadResult.IgnoredPublicKeyBlocks` counts it, and `sop verify` says so on standard error. Its text counts toward the size limit. It must hold only the packets of public keys, since other tools go by the packets and not by the label. A block of any other `PGP` kind beside the signatures, or a public key block before them, refuses the file. Its header line is recognised at the start of a line with trailing white space of any length removed, ignoring what follows a NUL octet.

## Key management

Namespace `RecursiveAI.OneCrypto.OpenPgp`: `PgpKeyGenerator`, `PgpKeyEditor`, `PgpUserIds` and `PgpPreparedSignature`; the happy path is `Pgp.GenerateKey`, `Pgp.ChangePassword`, `Pgp.Revoke` and `Pgp.Certify` (RFC 9580 §5.2, §5.5, §10; RFC 9980 for the post-quantum composites). Every edit returns a new `PgpCertificate`; the packets an edit does not touch are kept byte for byte and in order (trust packets and unknown packets too). Reference times are always arguments: only the `Pgp.*` calls and the `sop` tool read the clock, through a `TimeProvider`.

**Generation** (`PgpKeyGenerator.Generate`). A primary key that may certify and sign, an encryption subkey unless `SigningOnly`, a direct-key signature (always for version 6, and for version 4 when there is no User ID) and one positive certification per User ID, each carrying key flags, the expiry if asked for, features and algorithm preferences. Only version 4 and 6 keys are written; a version 5 key is never generated.

| Profile | Version | Primary / subkey |
|---|---|---|
| `Rfc9580` | 6 | Ed25519 / X25519 |
| `Rfc9580V4` | 4 | Ed25519 / X25519 (native algorithms) |
| `Rfc9580Ed448` | 6 | Ed448 / X448 |
| `Rfc9580Rsa`, `Rfc4880Rsa` | 6, 4 | RSA-3072 both |
| `Rfc4880Curve25519` (default of `PgpKeyGenerationOptions`, `Pgp.GenerateKey` and `sop generate-key`) | 4 | EdDSA legacy / ECDH Curve25519 |
| `NistP256`, `NistP384`, `NistP521` | 4 | ECDSA / ECDH |
| `Rfc9980Pqc`, `Rfc9980PqcHigh` | 6 | ML-DSA-65+Ed25519 / ML-KEM-768+X25519, ML-DSA-87+Ed448 / ML-KEM-1024+X448 |
| `Rfc9980SlhDsa128s`, `Rfc9980SlhDsa128f`, `Rfc9980SlhDsa256s` | 6 | SLH-DSA-SHAKE-128s / 128f with ML-KEM-768+X25519, SLH-DSA-SHAKE-256s with ML-KEM-1024+X448. Signing is hedged and slow (128s takes seconds); two-phase signing is not offered for them |

**Which profile is the default.** `PgpKeyGenerationOptions.Profile`, `Pgp.GenerateKey(userId, password)` and `sop generate-key` make version 4 EdDSA/ECDH Curve25519 keys (`Rfc4880Curve25519`, sop name `draft-koch-eddsa-for-openpgp-00`, alias `default`, the name and default Sequoia's `sqop` also uses), because every implementation we test reads them; ask for `Pgp.GenerateKey(userId, PgpKeyProfile.Rfc9580)` (`--profile=rfc9580`) for a version 6 key. Evidence, `tools/oracles/profile-interop.sh` (a certificate and a detached signature of ours imported or verified, a message encrypted to it and decrypted by us):

| Oracle | v6 Ed25519/X25519 | v4 native Ed25519/X25519 | v4 EdDSA legacy / Cv25519 |
|---|---|---|---|
| GnuPG 2.4.4, 2.4.8 | not read | imported, signature not checkable | import, verify, encrypt all work |
| GnuPG 2.5.24 | cannot use it | cannot use it | all work (certificate use; an unprotected secret key does not import, see "Known oracle behaviour") |
| RNP 0.17.0 | not read | not read | all work |
| sqop 0.38.0 (Sequoia), gosop 1.1.0, OpenPGP.js 6.3.2 | all work | all work | all work |

Preferences written: AES-256, AES-192, AES-128; SHA-512, SHA-256, SHA-384; zlib, zip, none; for the profiles that read SEIPD v2 also the AEAD suites AES-256/OCB and AES-128/OCB and the features octet `0x09`, otherwise `0x01`. RSA keys keep `p < q` (RFC 9580 §5.5.5.1): the platform's key is regenerated when its primes come out the other way round.

**Secret-key protection** (`PgpKeyEditor.SetPassword`, `PgpKeyGenerationOptions.Password`). Version 6: S2K usage 253, AES-256 with OCB, Argon2id (t = 3, p = 4, 64 MiB, the second recommendation of RFC 9580 §3.7.1.4), key from HKDF-SHA-256 with the packet tag, version, cipher and AEAD as info and the public part as associated data. Version 4: usage 254, AES-256 in CFB with a SHA-1 check and an iterated and salted SHA-256 S2K (count octet `0xF3`). The exception is a version 4 key with a legacy Curve25519 ECDH subkey, which carries the protection GnuPG itself writes (AES-128 and a SHA-1 S2K hash): observed with GnuPG 2.4.8, whose agent rejects the unlocked scalar of such a subkey as a bad secret key under any other protection. Passwords are UTF-8 octets; a key is unprotected only when the caller gives no password. Reading checks every S2K parameter against `KdfLimits` before it allocates.

**Edits** (`PgpKeyEditor`): `AddUserId`, `RemoveUserId`, `SetPrimaryUserId`, `SetExpiry` (primary or one subkey), `SetKeyFlags`, `SetPreferences`, `AddSubkey` (encryption, signing with its embedded primary key binding signature, authentication), `RemoveSubkey`, `Refresh` (re-issue the self-signatures, drop MD5, SHA-1, RIPEMD-160 and the old ciphers from the preferences, add an encryption subkey if there is none). A re-issued self-signature starts from the newest valid one and keeps every hashed subpacket it does not replace, unknown ones included; a new signature supersedes the old one by its creation time (of two in the same second, the later in the file wins), and the old ones stay.

**Revocation** (`RevokeKey`, `RevokeSubkey`, `RevokeUserId`, `CreateRevocationCertificate`, `AddRevocationSignature`): reasons are the RFC 9580 §5.2.3.31 codes; none and compromised are hard (the key is invalid at every time), superseded, retired and "user ID no longer valid" only count from their creation. A revocation certificate is the public primary key and one key revocation signature; `AddRevocationSignature` applies the bare signature form that GnuPG writes to the certificate it belongs to.

**Certification** (`Certify`, `RevokeCertification`, `PgpUserIds.IsCertified`): levels generic, persona, casual and positive (0x10 to 0x13), trust signatures with level, amount and regular expression, non-exportable and non-revocable marks, an expiry. `IsCertified` answers "does an authority vouch for this User ID at this time": the certification must verify against the authority's primary key, exist and be unexpired at that time, the authority key must be valid then and able to certify, and neither a later revocation by the authority nor a revocation of the User ID by the certificate's own key may have ended it. `Merge` unions two copies of a certificate without dropping anything (a signature of the primary key that does not verify is left out).

**Two-phase signing** (`PgpPreparedSignature`). `PrepareDetached(publicKey, data, now)` fixes the signature header (creation time, issuer fingerprint, the version 6 salt) and hashes the data; `ToSign` and `Spec` say what any `ISigningKey`, token or remote service has to sign; `Complete(rawSignature)` verifies the result against the signer's public key and returns the signature packet, so a signature by the wrong key or over other data never leaves the call. `Encode`/`Decode`/`TryDecode` serialise the state as DER, version 1: `SEQUENCE { version INTEGER, purpose UTF8String "openpgp.signature", signerKey OCTET STRING (the public key packet), type INTEGER, hash INTEGER, signedHeader OCTET STRING, unhashed OCTET STRING, salt OCTET STRING, digest OCTET STRING }`. It holds the digest and the public key, never the data or a private key. The ML-DSA composites sign with two components and are not offered.

**Checked against**: `KeyManagementTests` and `SopKeyTests` (every profile with and without a password through signing, encryption, revocation, certification and password changes; edits shown lossless on RFC 9580 Appendix A.4), the two-way scripts `tools/oracles/gpg-keys.sh`, `rnp-keys.sh` and `sop-keys-matrix.sh`, the interoperability suite ([sop.md](sop.md)), the `pgpkey` fuzz target and the `OpenPgpSecretKeyUnlock` timing target.

**Fuzzing** (`pgpkey`): the first three runs each found a defect, all fixed and kept as regression tests (`testdata/fuzz-repros/pgpkey-*`): a secret that unlocked but did not fit its public EC point escaped as a platform exception; a completed signature or key with too few fields was indexed; an Argon2 specifier with zero lanes escaped as an `ArgumentOutOfRangeException`. The run after the fixes: 900 s, 572,828 executions, 7,586 coverage features, 0 crashes.

**Interop results** (keys we generate, edit, revoke and certify, checked by other implementations; throwaway keys):

| Oracle | Result |
|---|---|
| GnuPG 2.4.8 (`gpg-keys.sh`) | 121 pass, 0 fail, 8 n/a (version 6 keys and the native Ed25519 algorithms are not readable by GnuPG 2.4) |
| GnuPG 2.5.24 | 113 pass, 0 fail, 16 n/a (the reasons below, plus 6 revocation cells), 0 unexplained |
| RNP 0.17 (`rnp-keys.sh`) | 93 pass, 0 fail, 4 n/a (version 6 profiles) |
| sqop 0.38 / Sequoia 2.4.1 (`sop-keys-matrix.sh`, every non-post-quantum profile, with and without a password) | 302 pass, 0 fail, 6 unsupported (release-gate run) |
| gosop 1.1 / GopenPGP 3.0 (same profiles) | 237 pass, 0 fail, 83 unsupported (release-gate run; gosop has no `update-key`, `merge-certs` or `validate-userid`) |
| OpenPGP.js 6.3 (our driver, same profiles) | 272 pass, 0 fail, 48 unsupported (same subcommands; release-gate run) |
| Post-quantum profiles (`pqc`, `pqc-high`) on OpenSSL 3.5.9, same matrices | sqop 50 pass / 0 fail / 6 unsupported, gosop 48 / 0 / 20, OpenPGP.js 56 / 0 / 12 (cells the other side cannot run are unsupported; our own round trips run in all) |
| Three-process two-phase signing, verified by our `verify`, sqop 0.38 and GnuPG 2.5.24 | 46 pass, 0 fail; GnuPG 2.4.8: 36 pass, 0 fail |

Differences that are the oracle's, not ours:

- GnuPG 2.5.24 does not import an unprotected Curve25519 ECDH subkey: `gpg -K` lists it as `ssb#` and decryption says "No secret key" (0 of 20 fresh keys; see "Known oracle behaviour" above). An unprotected key exported by GnuPG 2.4.4 fails the same way. Password-protected keys import and decrypt in 2.5.24. GnuPG 2.4.4 and 2.4.8 import both kinds. The cells that need an unprotected secret key in 2.5.24 report n/a.
- GnuPG 2.5.24 as built for the oracle cache asks the terminal for `--gen-revoke` even with `--command-fd`; the six cells that use its revocation certificate run with 2.4.8 (pass).
- Sequoia's `sqop` is built on nettle, which has no ML-DSA or ML-KEM: it cannot generate or use `rfc9980` keys. The post-quantum profiles are checked against our own sign/verify/encrypt/decrypt round trip, and Sequoia's `sq` parses their certificates without complaint.
- A third-party certification is hashed with the key framed by the version of the *signature* (version 4: `0x99` and a two-octet length; version 6: `0x9B` and a four-octet length), not by the version of the certified key (RFC 9580 §5.2.4). Certifications between keys of different versions failed in both directions against Sequoia until the framing followed the signature.

Certifications marked not exportable (§5.2.3.19) made by other keys are left out by `ExportPublic`, `sop extract-cert`, `revoke-key` and `certify-userid`; `Export` keeps them, and so does the certificate directory (`CertDirectory.Insert`), which is a local store: hand out `ExportPublic`, not the stored octets. Under a post-quantum-only policy key generation makes only ML-DSA-87 + Ed448 with ML-KEM-1024 + X448.

## Key discovery and Autocrypt

**`KeyDiscovery`** (no I/O) turns the bytes a Web Key Directory (`WkdClient`), keyserver (`HkpClient`) or `VksClient` returned into the certificates that answer the query. The response may be binary packets, armored public key blocks, or armor inside other text (HKP: "silently ignore any content preceding or following a returned armored key block"); a block that does not decode or parse is skipped and reported in `Dropped`, never an exception.

- `ForAddress(response, address)`: keeps a certificate only if one of its User IDs has the address (a bare address or the `<addr-spec>` of a name-addr, compared ignoring case, domains through IDNA), **drops every other User ID and User Attribute** with their signatures (WKD draft §5: "MUST check that the received key has the requested User-Id and MUST drop all other User-Ids"), and removes **third-party certifications** (signatures on the kept User ID whose issuer is not the primary key; a signature that names no issuer counts as third-party). Key revocations by any issuer stay (a designated revoker's is genuine) and so do subkey bindings. `DiscoveryOptions.KeepThirdPartyCertifications` turns the stripping off. Revoked and expired keys are returned as they are: that judgement is the caller's, at its own reference time.
- `ForKey(response, fingerprintOrKeyId)`: keeps only certificates containing that fingerprint (16, 20 or 32 octets) or key ID (8) as primary key or subkey, whole.
- `ReadAll(response)`: every public certificate, unfiltered.
- **Never accepted:** certificates with secret key material; more than `MaxCertificates` (32) per response; a stream that stops parsing at a malformed packet (the rest of that chunk is lost, since the packet layer cannot resynchronise). Trust packets are dropped.

**Autocrypt Level 1** is in [autocrypt.md](autocrypt.md).

## Post-quantum (RFC 9980) and LibrePGP Kyber

All post-quantum algorithms run on the library's own ML-KEM, ML-DSA and SLH-DSA, so they work on every platform, the browser included, and the result does not depend on the platform's OpenSSL.

- **Encryption.** ML-KEM-768+X25519 (algorithm 35) and ML-KEM-1024+X448 (36). The key combiner is RFC 9980 section 4.2.1: SHA3-256 over the ML-KEM share, the ECDH share, the ephemeral point, the recipient's point, the algorithm identifier and the domain separator, then AES key wrap (RFC 3394). The ML-KEM secret is stored as the 64-octet seed. A version 4 Ed25519 key may carry an ML-KEM subkey (RFC 9980 appendix A.2); a PKESK v3 then carries the cipher octet in the clear, a PKESK v6 does not.
- **Signatures.** ML-DSA-65+Ed25519 (30) and ML-DSA-87+Ed448 (31) need both signatures to verify; SLH-DSA-SHAKE-128s, 128f and 256s (32 to 34) are standalone, hedged and pure with an empty context, signing the message digest. All of them are version 6 only and refuse digests under 256 bits (sections 5.3.1 and 6.2.1).
- **LibrePGP Kyber** (draft-koch-librepgp, GnuPG 2.5): read in full (ky768/Curve25519, ky1024/Curve448, with GnuPG's expanded decapsulation key); written only when a recipient's key is a version 5 Kyber key, never generated.
- **Verified against**: RFC 9980 appendix A.1 to A.7 (keys, messages and detached signatures), GnuPG 2.5.24 Kyber messages, and our own round trips for every profile. Nothing in this path says preview.

### Post-quantum subkeys and who can read them

A key made with no profile (`Pgp.GenerateKey`, `PgpKeyGenerationOptions.Profile`, `sop generate-key` with the `default` profile) is a plain version 4 Ed25519 key with a Curve25519 encryption subkey, under `CryptoPolicy.Standard` and `Strict` alike. That is the default because the tools in the table below cannot take a certificate with an ML-KEM subkey, or cannot decrypt to it. The one place to change it is `PgpKeyGenerator.StandardProfile`; switch it when RNP, and the Thunderbird versions built on it, import such certificates.

Other ways to get post-quantum keys: `PgpKeyProfile.Rfc4880Curve25519PqSubkey` (sop profile `pq-subkey`) makes a v4 key with an added ML-KEM-768 + X25519 subkey; `PgpKeyEditor.AddSubkey` with `PgpSubkeyKind.PostQuantumEncryption` adds one to an existing v4 or v6 key; `CryptoPolicy.Cnsa2` asks for `Rfc9980PqcHigh` (`PgpKeyGenerator.ProfileFor`); `PostQuantumMode.Off` for the plain profile. The `classical` sop profile is an alias of `default`.

When a message is written to a certificate that has a post-quantum encryption subkey, that subkey is used and the classical one is not, whatever their creation times; a message is never encrypted to both. `PgpWriteOptions.ClassicalOnlyRecipients` names recipients that get their classical subkey instead. Under `PostQuantumMode.PostQuantumOnly` a recipient without a post-quantum key is refused.

What other tools do with such a key and with a message encrypted to its ML-KEM subkey (each run black-box on our keys; `tools/oracles/pqc-interop.sh`):

| Tool, as it reports itself | Reads the certificate | Opens a message encrypted to the ML-KEM subkey |
|---|---|---|
| GnuPG 2.4.8 | yes, the subkey is listed as `unknown_35` (a version 6 certificate is not read) | no |
| GnuPG 2.5.24 | yes, the subkey is listed as `mlk768` (a version 6 certificate is not imported) | no: "No secret key" after importing the secret key. Its algorithm list names Kyber, which is LibrePGP's own, not RFC 9980's ML-KEM |
| gosop 1.1.0 (GopenPGP 3.0.0) | yes, the subkey is ignored | no |
| OpenPGP.js 6.3.2 | yes, the subkey is ignored | no |
| RNP 0.17.0-3 | **no**: "unknown key algorithm: 35 ... failed to import key(s)"; the whole certificate is refused (a version 6 certificate is refused too) | no |
| sq 1.5.0 (sequoia-openpgp 2.4.1, RustCrypto backend) | yes | yes; also verifies our ML-DSA-65 + Ed25519 and SLH-DSA-SHAKE-128f signatures and encrypts messages we open |
| sqop 0.38.0 (nettle build) | has no ML-KEM or ML-DSA | no |

With a certificate that has only the post-quantum primary key of an RFC 9980 profile (`pqc`, `pqc-high`, `pqc-slh-*`), gosop, OpenPGP.js, RNP and both GnuPG versions refuse the certificate. Senders using those tools can still encrypt to the classical subkey of a key that has both; the owner can open such a message with this library.
