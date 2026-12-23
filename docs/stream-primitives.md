# ChaCha20, Poly1305, AES-CTR and UMAC

Four building blocks for protocols that the platform has no API for, in `RecursiveAI.OneCrypto.Primitives`. They are the parts of
an SSH transport's ciphers and MACs; the packet layout belongs to the protocol and is not in this library.

| Type | What it is | Specification |
|---|---|---|
| `ChaCha20` | the stream cipher alone: 8-byte nonce with a 64-bit block counter, or 12-byte nonce with a 32-bit counter | Bernstein, "ChaCha, a variant of Salsa20"; RFC 8439 sections 2.3 and 2.4 |
| `Poly1305` | one-time authenticator: 32-byte key, 16-byte tag | RFC 8439 section 2.5 |
| `AesCtr` | AES-128/192/256 in counter mode, the 16-byte counter incremented as one big-endian number | NIST SP 800-38A section 6.5; RFC 4344 section 4 |
| `Umac` | UMAC with AES-128: 4, 8, 12 or 16-byte tags, nonce of 1 to 16 bytes | RFC 4418, with erratum 3507 |

**None of the ciphers authenticates**, and **neither authenticator may see a repeated key or nonce**: a Poly1305 key is used for
one message, and a UMAC nonce is used for one message under its key. For general-purpose encryption use
`System.Security.Cryptography.AesGcm` or `ChaCha20Poly1305`.

## Use

Each object takes its key once and then allocates nothing: `ChaCha20.SetNonce` and `Transform`, `AesCtr.Transform` (and
`SetCounter` to seek), `Poly1305.SetKey`, `AppendData` and `GetTagAndReset` or `VerifyTagAndReset`, `Umac.AppendData` and the
same two. The ciphers continue their keystream across calls, and the authenticators accept a message in parts. `Dispose` zeroes
keys and buffered keystream. The browser has no AES, so `AesCtr` and `Umac` throw `AlgorithmNotSupportedException` there;
`ChaCha20` and `Poly1305` run everywhere.

As an example of composing them, `chacha20-poly1305@openssh.com` (draft-ietf-sshm-chacha20-poly1305) uses two `ChaCha20`
objects and one `Poly1305`: the packet sequence number as an 8-byte nonce, block 0 of the first key for the one-time Poly1305 key,
block 1 onwards for the packet body, and block 0 of the second key for the length field.

`umac-64@openssh.com` and `umac-128@openssh.com` (draft-miller-secsh-umac, `PROTOCOL` section 1) use a 16-byte key, the packet
sequence number as an 8-byte big-endian nonce and the full 8 or 16-byte tag; the authenticated data is the unencrypted packet, or
for the `-etm` forms the packet length followed by the ciphertext. Observed against OpenSSH 10.6p2.

## Checks

- Known answers: RFC 8439 block and Poly1305 vectors; draft-agl-tls-chacha20poly1305-04 section 7 (8-byte nonce); SP 800-38A
  F.5.1, F.5.3 and F.5.5; RFC 4418 appendix (32, 64 and 96-bit tags, messages up to 32 MiB, which reaches the 128-bit polynomial).
  UMAC-128 has no published vectors: its first 12 bytes are checked to equal UMAC-96, and it is checked against OpenSSH.
- OpenSSL 3.5.9, black box: ChaCha20 in both layouts, Poly1305 and AES-CTR. OpenSSL has no UMAC.
- OpenSSH 10.6p2, black box, both directions: real packets for `chacha20-poly1305@openssh.com` and for AES-CTR with every UMAC
  MAC (`umac-64`, `umac-128` and their `-etm` forms).
- Every vector path against the one-block code, `BigInteger` references for the Poly1305 and UMAC polynomial arithmetic, and no
  allocation per call.

## Construction and speed

ChaCha20 is additions, rotations and XORs on fixed positions; Poly1305 and UMAC use fixed-width arithmetic with explicit carries
and masked selections, and tags are compared with `CryptographicOperations.FixedTimeEquals`. No branch or index is written to
depend on a key or on data; lengths, nonces and counters are public. Our timing tests found no difference on arm64 (Apple M2, two
passes of 200,000 measurements per target, secret keys and secret messages); x64 was not measured, and the UMAC polynomial-step
targets have no identical-input control ([timing.md](timing.md)). This is test evidence, not a proof. AES is the platform's.

ChaCha20 has AVX2 (eight blocks), SSE2 and AdvSimd (four blocks) paths, and UMAC's first layer has AVX2, SSE2 and AdvSimd paths.
