# Enrollment: ACME, EST, SCEP and CMP clients

`RecursiveAI.OneCrypto.Online.Enrollment` holds the clients that get a certificate from a certificate authority. They sit on the guarded transport of [online.md](online.md): nothing is sent unless a call is made, URLs a server supplies are checked before they are followed, and every answer is limited in size. The `Acme` entry point in the root namespace wraps the ACME client for the common case.

All four clients throw `EnrollmentException` for anything the server does that the client cannot use. `EnrollmentException.Failure` says which kind: `Transport` (no answer), `Rejected` (the server refused, with the HTTP status and, for ACME, the problem type), `MalformedResponse`, `LimitExceeded`, `NotSupported` or `VerificationFailed` (the answer arrived but does not prove what it claims, for example a certificate for a different key). A certificate is never returned unless its public key is the key that was asked for.

## ACME (RFC 8555)

```csharp
using AcmeIssuedCertificate cert = await Acme.GetCertificateAsync(
    Acme.LetsEncrypt, ["example.org", "www.example.org"],
    AcmeChallengeResponder.Http01((s, ct) => PublishAsync(s.HttpPath, s.HttpBody, ct)),
    contactEmail: "ops@example.org", agreeToTerms: true);
File.WriteAllText("chain.pem", cert.CertificatePem);
File.WriteAllText("key.pem", cert.PrivateKeyPem);
```

`Acme.GetCertificateAsync`, `RenewAsync` and `RevokeAsync` make the keys, find or create the account, run the order and download the chain. The account key is ECDSA P-256. The certificate key is ECDSA P-256 unless a `CryptoPolicy` is passed: then the CA is first asked for the key the policy chooses for new signatures (composite ML-DSA-65 with Ed25519 under `Standard`, ML-DSA-87 under `Cnsa2`), and if the CA answers `badCSR`, `malformed` or `badPublicKey` the same names are ordered again with ECDSA P-256 and `AcmeIssuedCertificate.KeyFallbackReason` says what the CA answered. No public CA issues post-quantum certificates today, so the fallback is the normal outcome; Pebble, for example, answers `badCSR` ("Bad signature on CSR"). Without a policy argument the first attempt is not made, so a client that wants only what every CA takes pays no failed order.

`AcmeClient` is the full protocol:

| Part | Behaviour |
|---|---|
| Account | create (with terms agreement and contacts), look up by key, update contacts, deactivate, key rollover (RFC 8555 §7.3.5), external account binding with an HMAC key (§7.3.4) |
| Order | identifiers of type `dns` and `ip` (RFC 8738), `notBefore`/`notAfter`, finalize with a CSR from the library's builder, chain download with the alternate chains the server links (`Link: rel="alternate"`) |
| Challenges | `http-01`, `dns-01` and `tls-alpn-01` (RFC 8555 §8, RFC 8737). The library computes the material (`AcmeChallengeSolution`: file path and body, TXT record name and value, ALPN digest) and hands it to a callback; it never opens a socket to answer. A wildcard name is only ever answered with `dns-01` |
| Authorizations | an authorization must be for an identifier the caller ordered (a wildcard authorization for the base domain of a `*.` name); otherwise the order stops with `VerificationFailed` before the responder is called |
| Renewal | the order names the replaced certificate (RFC 9773 §5); `GetRenewalInfoAsync` reads the suggested window |
| Revocation | signed by the account or by the certificate's own key (§7.6), with a reason code |
| Nonces | taken from the previous answer; `badNonce` is retried (up to `MaxBadNonceRetries`) as §6.5 says |
| Signing | an internal JWS layer (RS256, ES256/384/512, EdDSA, HS256 for binding); JOSE itself is not a public API |

Server-supplied URLs (order, authorization, finalize, certificate) are accepted when they have the host of the directory URL, so a private CA on an intranet works; any other host goes through the address guard and is refused when it names a loopback, link-local or private address.

Challenge files written by `fix reissue --acme` use a token that is checked to be base64url text before it becomes a file name, so a hostile server cannot place a file outside the web root.

## EST (RFC 7030)

`EstClient` offers `GetCaCertificatesAsync` (`/cacerts`), `EnrollAsync` (`/simpleenroll`), `ReenrollAsync` (`/simplereenroll`), `GenerateServerKeyAsync` (`/serverkeygen`, the multipart answer, with the CMS-wrapped key opened by a `CmsDecryptionKey` when the server encrypts it) and `GetCsrAttributesAsync` (`/csrattrs`). A 202 with `Retry-After` is reported as pending. TLS client authentication is the transport's business: `HttpTransportOptions.ClientCertificates` and `ServerCertificateValidation` are the hooks; `EstOptions.Authorization` carries an HTTP `Authorization` header. The base URL must be `https` (RFC 7030 §3.3) unless `EstOptions.AllowInsecureHttp` is set for a test server. The certificate in an answer must carry the key of the request. The TLS channel-binding value (`tls-unique`) is not offered; the library has no access to the TLS session.

The signature on a server-generated key's CMS wrapper is not checked: the key arrives inside the TLS session the caller already trusts, and the certificate that comes with it is checked against the key.

## SCEP (RFC 8894)

`ScepClient` offers `GetCapabilitiesAsync`, `GetCaCertificatesAsync` (optionally pinned by a SHA-256 fingerprint), `EnrollAsync` (PKCSReq), `RenewAsync` (RenewalReq signed by the current certificate), `PollAsync` (CertPoll), `GetCertificateAsync` and `GetCrlAsync`, over POST when the server advertises it and GET otherwise. Messages are CMS built by the library's own CMS layer: AES-CBC content encryption (3DES only with `AllowTripleDes`), SHA-256 or stronger signatures (SHA-1 only with `AllowSha1`), RSA PKCS #1 v1.5 key transport. An answer is accepted only when it is signed by the pinned CA or recipient certificate and echoes the transaction id and the request's sender nonce as `recipientNonce`; anything else is `VerificationFailed`. A success answer to an enrolment or renewal must hold a certificate for the requested key. The challenge password is a CSR attribute the caller adds.

SCEP needs RSA on the server side for key transport, so the client is RSA-only; an ML-DSA CSR cannot be sent through it.

## CMP (RFC 4210, RFC 9480, RFC 9483, CRMF RFC 4211)

`CmpClient` sends `ir`, `cr`, `kur` and `p10cr`, polls (`pollReq`), confirms (`certConf`/`pkiconf`, or the `implicitConfirm` extension when the server grants it) and revokes (`rr`). Protection is a `CmpProtection`:

- `PasswordBasedMac` (RFC 4210 §5.1.3.1, HMAC-SHA-256 over SHA-256, the server's iteration count read from its answer and bounded);
- `Pbmac1` (RFC 9483 §3.1, PBKDF2 with HMAC-SHA-256 and HMAC-SHA-256);
- `Signature` with the sender's certificate and key (any key the library can sign with, post-quantum and composite keys included).

Proof of possession is a signature over the CRMF `CertRequest` (RFC 4211 §4.1). A response is checked for the transaction id, the nonce echo, the protection (MAC, or a signature by a pinned server certificate or a certificate one level below a pinned issuer, which must then be inside its validity period) and that the certificate carries the requested key. HMAC-SHA-1 protection is accepted on responses because OpenSSL's server uses it by default. An unprotected error message is surfaced as an error and never as success.

Not implemented: the KEM proof of possession of RFC 9810 (an ML-KEM or other KEM key enrolled with a `KEMRecipientInfo` challenge). No server or reference implementation supports it yet, so there is nothing to test it against. A KEM key cannot sign a request, so an encryption-only key cannot be enrolled through CMP yet.

## Post-quantum keys

| Protocol | ML-DSA / composite keys | Evidence |
|---|---|---|
| ACME | The CSR carries the policy's key. | Pebble v2.10.3 refuses it with `badCSR`; the client falls back and reports why. Let's Encrypt staging could not be tried end to end: that needs a public name to answer a challenge for. |
| CMP | `ir` with a MAC and the proof-of-possession signature, `kur` with the key's own signature: both work with ML-DSA-65. | OpenSSL 3.6.2's `cmp` mock server accepted both. |
| EST | A PKCS #10 request with any key the CSR builder supports. | Not exercised: the EST test server's CA is classical only. |
| SCEP | Not possible (RSA key transport). | — |

## Limits

Each client takes `MaxResponseBytes` (default 4 MiB); the fetcher also bounds time and redirects, and JSON documents are read with a depth limit of 16 and bounded array sizes. Polling is bounded (`MaxWait`, `MaxPollTime`, a server's `Retry-After` is capped). Certificate lists are bounded (`MaxCertificates`).

## Checked against

| Client | Server (black box) and what ran |
|---|---|
| ACME | Pebble v2.10.3 (Go): issue, renew (replaces), revoke by account and by certificate key, ARI, external account binding, key rollover and deactivation, 40% random `badNonce`, real `http-01` and `dns-01` (wildcard) validations, the `Acme` entry point, `fix reissue --acme` |
| ACME | Let's Encrypt staging, opt-in (`ONECRYPTO_ONLINE_LIVE=1`): one throwaway account, one order for a name nobody here controls, the authorization with its `http-01` and `dns-01` challenges, the account deactivated. Issuance itself needs a public name and was not run |
| EST | the globalsign EST test server 1.0.7: `cacerts`, `simpleenroll`, `simplereenroll` with TLS client authentication, `serverkeygen`, `csrattrs` |
| SCEP | step-ca 0.30.2 (SCEP provisioner, RSA decrypter, AES-256-CBC, challenge password): `GetCACaps`, `GetCACert`, PKCSReq, RenewalReq, a wrong challenge answered as FAILURE |
| CMP | OpenSSL's `cmp -port` mock server: `ir` with PBM, `p10cr`, `kur` and `rr` with signatures, `rr` with a MAC, a wrong secret, a wrong key, ML-DSA-65 keys |

Every client also runs offline: the ACME, EST and SCEP sessions above were recorded through the replay transport and are replayed in the test suite (`testdata/online/enrollment/`). SCEP and CMP answers echo a random nonce from the request, so only the capabilities and CA certificate calls of SCEP replay; the rest runs against an in-process SCEP server built on the library's own CMS and CA, and the CMP tests run the OpenSSL mock as a local process.

Observed server differences:

- step-ca answers SCEP `GetCert` with HTTP 500 (it implements PKCSReq and RenewalReq only); the client reports a `Rejected` error. It also wants the challenge password again in a renewal request.
- OpenSSL's CMP mock treats a PBMAC1-protected request as signature-protected and refuses it. PBMAC1 has no server to test against; the MAC is recomputed independently from the message with the platform's PBKDF2 and HMAC in the tests, and that is the whole evidence.
- Pebble's `termsOfService` is a `data:` URI; the client reads the directory's `meta` leniently.
- The OpenSSL mock always returns one fixed certificate, so a test enrols the key of that certificate.

## `onecrypto fix reissue --acme`

`onecrypto fix reissue cert.pem --acme https://acme-staging-v02.api.letsencrypt.org/directory --acme-webroot /var/www/html --acme-email ops@example.org --agree-tos --apply` orders the same DNS names and addresses from an ACME CA, answers `http-01` by writing the token file under the web root, and writes the chain and a new private key beside the input. The key follows `--policy`: a CA that refuses the post-quantum key gets an ECDSA P-256 request and the report says so. The account key is not kept, so a certificate issued this way is revoked with its own key. Output files keep the fix naming (`name.pq.pem`, `name.pq.key.pem`) even when the CA only took a classical key; read the report line, or use `--out`. A dry run (no `--apply`) names the order and sends nothing.
