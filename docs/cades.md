# CAdES: baseline signatures B-B to B-LTA

`RecursiveAI.OneCrypto.AdES.Cades` writes, reads, augments and verifies CAdES baseline signatures (ETSI EN 319 122-1 V1.3.1, EN 319 122-2) on core's CMS (RFC 5652), RFC 3161 time-stamps and path validator. It holds no network code: time-stamp authorities and revocation sources are a function and interfaces the caller passes in (the `.Online` package's clients fit them).

Normative references: EN 319 122-1 §4 (attributes), §5 (levels, archive time-stamps), §6 (validation data); RFC 5035 (ESS signing-certificate-v2); RFC 5652 §5; RFC 3161.

An unsigned attribute that is not read, the older archive time-stamps (RFC 5126 §6.4) among them, and a time-stamp on a countersignature are each named in a `not-checked` warning; the verdict does not depend on them.

## Levels

| `CadesLevel` | Name | What the signature carries |
|---|---|---|
| `Basic` | B-B | `content-type`, `message-digest`, `signing-certificate-v2` (RFC 5035), `signing-time`, and by default `content-hints`, `mime-type` and `commitment-type-indication` when the options ask for them |
| `Timestamped` | B-T | B-B plus a `signature-time-stamp` unsigned attribute over the signature value |
| `LongTerm` | B-LT | B-T plus the validation data: the certificates and the revocation values the signature and its time-stamps need |
| `LongTermArchive` | B-LTA | B-LT plus an `archive-time-stamp-v3` (OID `0.4.0.1733.2.4`) with an `ats-hash-index-v3` attribute (OID `0.4.0.19122.1.5`) |

`CadesReader.LevelOf` reports the level a signature already has, whoever made it. The level a validation result reports counts only the revocation data the signature itself carries, not data supplied to the validation. A signature with no `signing-certificate-v2` is `None`: OpenSSL's `cms -sign` makes one unless `-cades` is given.

The signature-policy-identifier is read when present; a signature without one is read as implied policy.

## Signing

```csharp
var spec = new CmsSignerSpec { Certificate = cert, Key = key };            // any ISigningKey
var options = new CadesSignOptions { Level = CadesLevel.Timestamped, SigningTime = now, Certificates = chain, Timestamp = tsa.GetTimestampAsync };
SignedData cms = await CadesSigner.SignAsync(content, spec, options);
```

- `Detached` leaves the content out of the message; the verifier then needs `DetachedContent`.
- **Supplied content is what gets checked** (RFC 5652 §5.2). Every call that takes the content (`DetachedContent`, the stream calls, `CadesReader.ToValidationInputs`, the augmenters) uses it even when the message carries content of its own, which then has to be the same: otherwise no signer is valid, and augmenting throws `CadesException`. An empty `DetachedContent` counts as not supplied; the stream calls take an empty file. A PDF signature is detached (ISO 32000-2 §12.8.3.3): one that carries content is not valid in ETSI validation, even when the content is the byte range.
- `CadesSigner.Prepare` is the two-phase form: it returns the signed attributes to sign and the state to finish with, so the signature can be made by another process or a remote service.
- Keys: RSA PKCS#1 and PSS, ECDSA, Ed25519, Ed448 and ML-DSA work wherever core's CMS signs with them. Policy (`CadesSignOptions.Policy`, default `Standard`) refuses algorithms it rejects for new data.
- B-T and above need a `CadesTimestampFunction`; without one `CadesException` reports `NoTimestampFunction`.
- The time-stamp's hash is `TimestampHash` (SHA-256 by default). A token the authority refuses, or that does not match the request, reports `TimestampRefused`.
- B-LT and B-LTA take `ValidationData`: trust anchors, intermediates, a reference time and revocation data supplied (`Revocation`) or fetched through the caller's `IRevocationSource` and `ICertificateSource`. Signing at B-LT or higher makes the validation data after the time-stamp is in place, since the time-stamp authority's own chain belongs in it.
- B-LT and B-LTA need revocation data for every certificate below the trust anchor, the time-stamp authorities included (EN 319 122-1 §6.3). When some is missing, signing and augmentation throw `CadesException` (`NoChain`) and return no lower level in its place. An indirect CRL is not collected under its signer's name.

### The form of the validation data

`CadesValidationData.Form` selects where B-LT validation data goes, and the library reports the form it wrote:

- `SignedDataFields` (default): the certificates go in SignedData's `certificates` field and the CRLs and OCSP responses in its `crls` field, as EN 319 122-1 §6.3 allows. OCSP responses are written as `[1]` other revocation info with `id-ri-ocsp-response` carrying the full `OCSPResponse` (RFC 6960 §4.2.1, RFC 5940), which makes the SignedData `version` 5 (RFC 5652 §5.1).
- `Attributes`: `certificate-values` and `revocation-values` unsigned attributes inside the signer. The module is EXPLICIT TAGS, so the `[0]` and `[1]` choices of `revocation-values` wrap a `SEQUENCE OF`; an OCSP response in the CRL field is also accepted on reading (`OCSP-in-crls`).

## Archive time-stamps

The imprint of an `archive-time-stamp-v3` is (EN 319 122-1 §5.5.3):

    eContentType (TLV)
    ‖ hash(content)                                   ; the signed data object
    ‖ SignerInfo: version, sid, digestAlgorithm, signedAttrs ([0] as sent), signatureAlgorithm, signature
    ‖ ATSHashIndexV3 (DER)

`ats-hash-index-v3` lists the hash of every certificate, every revocation value and every unsigned attribute (attribute type TLV ‖ value TLV) that existed when the stamp was made, in the order they appear. The index is added as an unsigned attribute of the signer next to the time-stamp token. Every hash covers the original bytes as received; nothing is re-encoded. A detached signature whose content is not supplied falls back to the `message-digest` attribute only when its algorithm equals the one the stamp uses.

`CadesReader.ToValidationInputs` returns the imprint input for each archive time-stamp. When it cannot be rebuilt (content missing, the index names a value that is gone, or a different hash algorithm) the input carries no imprint and the verifier reports the time-stamp as failed, never as valid.

## Streaming and hostile input

`CadesSigner.SignDetachedAsync`, `CadesVerifier.VerifyDetachedAsync` and `CadesAugmenter.AugmentDetachedAsync` take the content as a `Stream`. The content is read once for each hash (the signer digest and the time-stamp hash are computed in the same pass) and never held, so memory does not grow with its size; `tools/ades-stream-1gib.sh` measures the peak resident set of sign, verify and augment at 1 GiB. A missing, shorter or changed stream is never `Valid`.

The signature is checked over the signed attributes exactly as sent: a BER long-form encoding signed as sent is valid, one signed in DER form but sent in BER form is invalid. A signed attribute that must occur once (content type, signing time, signing-certificate and -v2, signature policy identifier, content hints, mime type) and occurs twice is a fatal `cms.duplicate-attribute` finding, because a verifier and a signer could pick different ones. An issuer name in the signer identifier that cannot be read is a fatal finding, not an exception. The signer is identified through the signing certificate attribute, so a changed unsigned identifier does not alter the result.

## Augmentation and renewal

`CadesAugmenter.AugmentAsync` raises an existing signature, including one made by another product, step by step B-B → B-T → B-LT → B-LTA with the original signed attributes and signature bytes untouched (the test suite checks both are equal after augmentation, and `openssl cms -verify` still accepts the result). `RenewArchiveTimeStamp` adds one more archive time-stamp over the existing ones, with a new hash index, before the algorithm or the authority's certificate weakens (EN 319 122-1 §5.5.3, ETSI TS 119 511 clause on preservation). Detached signatures take `DetachedContent`.

## Verification

`CadesVerifier.Verify` returns a `CadesReport`: a verdict (`Valid`, `Indeterminate`, `Invalid`) per signer with named checks, each with a reason and a section reference, plus a report per time-stamp. It checks the message digest against the original bytes, the signature, the signing-certificate-v2 binding, the signature time-stamp, the chain to the supplied anchors at the right time, and the archive time-stamps. With a valid signature time-stamp the chain is judged at the time-stamp's time (the past-time model of EN 319 102-1). Revocation that cannot be established gives `Indeterminate`, never `Valid`, unless `RequireRevocation` is false. The report of the full EN 319 102-1 process with TS 119 102-2 output is `RecursiveAI.OneCrypto.AdES.Validation`; this verifier is the CAdES-level check and the format adapter for it (`CadesReader.ToValidationInputs`).

A CAdES signer has signed attributes, with exactly one `content-type` and a `message-digest` (RFC 5652 §5.3, EN 319 122-1 §6.3); a signer without them is `Invalid` (checks `signed-attributes`, `content-type`) even where plain CMS would allow it, and the augmenter refuses it (`UnsupportedSignature`).

A countersignature has no `content-type` attribute (RFC 5652 §11.4). Without signed attributes it is refused when the countersigned value is itself an encoded attribute set (§5.4). It is `TOTAL-PASSED` only when the signature it counters has passed cryptographic verification; otherwise it is at best `INDETERMINATE`. Countersignature results are listed in `Validation.CounterSignatures` and do not change the verdict of the signature they counter. One that cannot be read is listed as a format failure, and one nested deeper than 4 levels as `INDETERMINATE`, not checked.

Malformed input raises `CadesException` or CMS parse exceptions on the constructing entry points, and the verifier turns parse problems on received data into an `Invalid` or `Indeterminate` report instead of throwing.

## Interoperability evidence

- OpenSSL 3.5.9: `cms -verify` accepts our B-B and B-T; an OpenSSL-made CMS (with and without `-cades`) is raised to B-LTA and `cms -verify` still accepts it; our verifier accepts it with the detached content.
- EU DSS (black box): see `docs/conformance.md`.
