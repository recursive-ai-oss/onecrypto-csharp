# AdES signature validation (EN 319 102-1) and reports (TS 119 102-2)

`RecursiveAI.OneCrypto.AdES.Validation` validates one signature of any format against an explicit policy at an explicit time and says why. It reads no clock and fetches nothing.

## Input

A format adapter (CAdES, XAdES, PAdES, ASiC) fills `SignatureValidationInput`, the same shape for every format: the signed data references (declared and computed digests), the signature (the exact bytes the signature value covers, the algorithm, the value), the signer identifier and the signing certificate reference, candidate certificates, signed and unsigned properties, time-stamps with a function that computes their imprint, validation data (certificates, CRLs, OCSP responses), external proofs of existence and counter-signatures.

Adapter rules the process relies on:
- The hash belongs in `SignatureCrypto.Algorithm`: map `rsaEncryption` plus the signer's digest to `sha256WithRSAEncryption` and so on.
- Always list a `SignedContent` (or manifest) reference. A signature with none is `FORMAT_FAILURE`.
- When a digest cannot be computed (detached content not supplied), leave `ComputedDigest` empty and set `UnresolvedReason`; the process answers `SIGNED_DATA_NOT_FOUND`, never a guessed digest.
- Hash the bytes as received. Never re-serialise.

## Process

`SignatureValidator.Validate(input, policy, validationTime, process)`:

| Process | Clause | What it does |
|---|---|---|
| `Basic` | §5.3 | format check, signing certificate identification, validation context, certificate chain validation at the validation time, cryptographic verification, acceptance. No time-stamps. |
| `WithTime` | §5.5 | as `Basic`, and signature and content time-stamps are proofs of existence (POE) of the signature. Archive time-stamps are ignored. |
| `LongTerm` | §5.6 | every time-stamp counts. The control time slides back to the earliest valid POE; each time-stamp is validated latest-first so a later archive time-stamp sets the control time of the earlier tokens it covers, and of no others: in XAdES the unsigned properties before it in the document (EN 319 132-1), in CAdES the unsigned attribute values its `ats-hash-index-v3` lists (EN 319 122-1 §5.5.2; their order in the SET says nothing). A time-stamp it does not cover is judged at the validation time. Algorithm expiry and revocation are judged at the control time. |
| `Auto` | | `LongTerm` when the signature carries archive time-stamps, `WithTime` for other time-stamps, else `Basic`. |

Verdicts are `TOTAL-PASSED`, `TOTAL-FAILED` and `INDETERMINATE` with the sub-indications of §5.1.3 Tables 6 and 7. The result lists every building block (`BuildingBlocks`), each applied constraint with its clause (`Constraints`), each time-stamp's own verdict (`TimeStamps`), the validated chain from core's RFC 5280 validator (`Chain`), the control time and the best POE of the signature, the baseline level reached (`Level`: B, T, LT, LTA) and warnings.

Behaviour the standard leaves open, and what we do:
- A certificate that states its key usage signs with `digitalSignature` or `nonRepudiation` (RFC 5280 §4.2.1.3). Otherwise the answer is `INDETERMINATE/CHAIN_CONSTRAINTS_FAILURE`. `ValidationPolicy.RequireSigningKeyUsage` (on by default) waives this for document signers, never for time-stamp authorities. A certificate without the extension may sign.
- **Missing revocation data is `INDETERMINATE/TRY_LATER`**, never a pass. Offline validation cannot reach `TOTAL-PASSED` for a chain that needs revocation checks (`ValidationPolicy.Revocation` defaults to all certificates).
- A revoked signing certificate is `INDETERMINATE/REVOKED_NO_POE` even when a signature time-stamp is dated after the revocation: a time-stamp bounds the signing time from above only. It becomes `TOTAL-FAILED/REVOKED` when a valid content time-stamp is dated after the revocation (EN 319 102-1 §5.2.6 and §5.3.4 step 2). DSS 6.5.1 answers the same way for the signature time-stamp case.
- Revocation after a POE: a certificate revoked after the signature's POE does not fail it, except `keyCompromise`, which never relies on an earlier POE (§5.2.5, core's past-time model).
- Expired signer certificate and no POE: `OUT_OF_BOUNDS_NO_POE`, or `OUT_OF_BOUNDS_NOT_REVOKED` only when revocation data issued after the expiry shows it good (§5.2.6.4 step 7, NOTE 8).
- Validation material that no time-stamp covers is accepted as of the validation time (a simplification of §5.6.2.2, documented here).
- A time-stamp authority revoked or held after genTime is refused (`REVOKED_NO_POE`) as `docs/tsp.md` describes, unless the token's control time is earlier than the revocation.
- What is carried and not checked (unsigned attributes, older time-stamp kinds, a PDF document time-stamp that cannot be read) is named in the result's warnings.
- Expired certificates: a list or OCSP answer issued after a certificate expired shows it good only if the issuer says it keeps expired certificates (the `expiredCertsOnCRL` extension, the OCSP archive cutoff; §5.6.2.2.4 step 2a). When a time-stamp proves that the signature existed while the signing certificate was valid, the certificate is judged with a list or response, embedded or supplied, issued from that time up to its expiry, as of the issue date (§5.6.2.2.4 step 2); no archive time-stamp is needed. A revocation or hold reported by any supplied data, newer data included, is judged first. The CA certificates are judged as at any past time: with data issued from the control time on.
- The chain validity model is the shell model only; the "chain" and "hybrid" models are not implemented.
- Clock skew defaults to five minutes; weak algorithms are decided by the policy's `CryptoPolicy` with its dated cutoffs.

The entries of a signed `ds:Manifest` are signed data objects too. One that could not be checked is `SIGNED_DATA_NOT_FOUND`; one that changed is `HASH_FAILURE`, also when others could not be checked ([xmldsig.md](xmldsig.md#manifests)).

## Qualification

`Qualifier.Determine(certificate, trustedLists, at)` decides whether the certificate was qualified (for e-signatures, e-seals or web authentication) and whether its key is in a QSCD, per TS 119 615 §4: the QcStatements (EN 319 412-5) plus the status and qualifiers of the issuing service in the Trusted Lists at the instant, history included. `Qualifier.Conclude(result, lists)` combines it with a validation result into QES, AdES-QC, AdES or the seal equivalents; a result that is not `TOTAL-PASSED` claims nothing. See `trusted-lists.md`.

A QSCD is confirmed only for a certificate qualified for e-signatures or e-seals, not for website authentication alone (PRO-4.5.4-05). The answer comes from the list's qualifiers; when the lists say nothing the certificate's `QcSSCD` statement is used and a warning says so. An issuer name that differs from the service provider name makes the answer `Indeterminate` (PRO-4.4.4-06); loosen that only on evidence from real certificates. The pre-2016 directive path is the same tables.

## TS 119 102-2 report

`ValidationReportWriter.Build(results, qualifications)` returns the report document (`http://uri.etsi.org/19102/v1.4.1#`), `Write(result, qualification)` its UTF-8 octets. One `SignatureValidationReport` per signature with the identifier, the building blocks and constraints applied, the validation time and best signature time with the type of proof, the signer and its certificate (listed once under `SignatureValidationObjects`), the qualification as `SignatureQualityInformation`, the process URI and the main indication and sub-indication URIs (`urn:etsi:019102:mainindication:*`, `urn:etsi:019102:subindication:*`). The report is unsigned. The signature quality URIs (`urn:onecrypto:signature-qualification:*`) are ours because the TS leaves that list to the policy.

The test validates the output against the published XSD (`tools/fetch-ades-schemas.sh`, then `ONECRYPTO_SCHEMAS=<dir>`); without the schemas the test is skipped and the structural tests still run. The ETSI schemas are fetched, never committed.

## Differential against EU DSS

`tools/oracles/eu-dss.sh` prepares the DSS 6.5.1 release libraries and a small driver (`tools/dss`) and runs DSS as a black box: `--run validate --in FILE --anchor ROOT.cer [--time ISO] [--offline | --crl A.crl] [--etsi OUT.xml]`. `tools/oracles/dss-diff` generates a PAdES corpus, runs both sides and lists every difference (`dotnet run --project tools/oracles/dss-diff -- --work DIR`). Results and the one documented deviation are in `conformance.md`.
