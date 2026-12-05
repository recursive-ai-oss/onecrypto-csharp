# XAdES (`RecursiveAI.OneCrypto.AdES.Xades`)

XAdES baseline signatures (ETSI EN 319 132-1 and -2) from B-B to B-LTA over the XML signature layer ([xmldsig.md](xmldsig.md)): sign, augment, verify. Enveloped, enveloping and detached forms.

## Signing

`XadesSigner.Sign(request, options, key)` (or `Prepare` → `Complete` for two-phase signing; the prepared state serialises) writes `SignedProperties` with `SigningTime`, `SigningCertificateV2`, `DataObjectFormat`, and optionally `CommitmentTypeIndication`, `SignerRoleV2`, `SignaturePolicyIdentifier` (explicit, or implied by default), and puts the chain in `KeyInfo`. The request is `XadesSignRequest.Enveloped(tree, parent?)`, `EnvelopingXml(string)`, `Enveloping(bytes, mime)` or `Detached(uri, bytes, mime)`.

## Augmentation

`XadesAugmenter.AugmentAsync(document, level, options)` takes a signature to B-T (`SignatureTimeStamp`), B-LT (`CertificateValues`, `RevocationValues`, and `TimeStampValidationData` for the time-stamp authorities) and B-LTA (`ArchiveTimeStamp`); `AddArchiveTimeStampAsync` renews. Validation data is collected from sources the caller names in `XadesValidationData` (trust anchors, certificates, a `RevocationData`); nothing is fetched. The time-stamp function is a delegate (`XadesTimestampFunction`), so any `.Online` TSA client or a local authority plugs in.

- **Versions.** Qualifying properties are written in the 1.3.2 namespace; `TimeStampValidationData` and `ArchiveTimeStamp` use 1.4.1. 1.3.2 `ArchiveTimeStamp` is read too.
- **Archive time-stamp input** is the "not distributed" form (EN 319 132-1 §5.5.2.3). The distributed `Include` form is counted, not evaluated. DSS accepts our archive stamps as intact (below), which checks the input construction.
- **`CertificateValues`** lists the path certificates that are neither in `KeyInfo` nor trust anchors; when there are none the element is written empty (schema-valid).
- **`EncapsulatedOCSPValue`** holds a full OCSPResponse (§5.4.3), wrapped on write.
- **Time-stamp canonicalisation:** the time-stamp names its own method; a legacy one without a name uses `SignedInfo`'s.

## Verification

`XadesVerifier.Verify`/`VerifyAll` → `XadesReport`: the XML-DSig report, the parsed properties, signer certificate, chain (`ValidationReport` from our RFC 5280 validator), per-time-stamp reports, `Level`, and `Status` (`Valid`, `Invalid`, `Indeterminate`). Path time is the earliest trusted signature time-stamp (past-time model), the data time the earliest trusted archive stamp, else the reference time. No anchors or no revocation data gives `Indeterminate`, never `Valid`. A certificate substituted for the signing certificate fails the `SigningCertificateV2` digest. `XadesValidationInput.Create` turns one signature into the format-neutral view of the EN 319 102-1 process (`RecursiveAI.OneCrypto.AdES.Validation`).

## Checked against EU DSS 6.5.1 (black box)

DSS demonstration bundle 6.5.1 (sha256 `f0e10bb2…cb37`, Temurin JRE 21.0.13.1_2), REST validation and signature services, installed by `tools/oracles/eu-dss.sh`, driven by `dss-validate.py` and `dss-sign.py`. Our corpus is exported by the `ExportOracleCorpus` test (`ONECRYPTO_ADES_EXPORT=<dir>`).

| Ours, verified by DSS | DSS detects | Signature, references, time-stamps |
|---|---|---|
| enveloped B-B (P-256 and RSA), enveloping B-B, detached B-B | XAdES-BASELINE-B | intact; references 2/2 |
| enveloped B-T | XAdES-BASELINE-T | signature time-stamp intact |
| enveloped B-LT | XAdES-BASELINE-LT | as above, plus certificate and revocation values read |
| enveloped B-LTA, B-LTA renewed | XAdES-BASELINE-LTA | one and two archive time-stamps intact |

The overall indication is INDETERMINATE / NO_CERTIFICATE_CHAIN_FOUND for all of them: the demonstration webapp trusts only the EU Trusted Lists, and our test root is not on them, so DSS cannot take the verdict further; the comparison is of the cryptographic and structural findings (and of the level it assigns). For B-LT DSS finds the chain only when the root is present in `CertificateValues`, so the exported corpus puts it there; our augmenter omits trust anchors.

| DSS-made, verified by ours | Result |
|---|---|
| enveloped B-B (XPath Filter 2.0 subtract), enveloping B-B, detached B-B | signature valid, 3/3 |
| enveloped B-T (DSS's configured time-stamp source) | signature valid; the time-stamp's path is not anchored in our test, so the report says so |

One DSS-made signature is committed as a fixture (`testdata/xades/eu-dss-6.5.1/`). Not run: DSS B-LT and B-LTA producers (they need revocation sources reachable from the webapp); the full differential batch and plugtest sets belong to the 1.0 gate.

## Limits and known gaps

- Counter-signatures, `SigAndRefsTimeStamp` families of XAdES 1.1.1 (`RefsOnlyTimeStamp`, `CompleteCertificateRefs`) are read as present/absent only.
- The distributed archive-stamp `Include` form is not evaluated.
- `Signature` elements inside `ds:Object` of another signature are found by `VerifyAll` and counted against the 64-signature limit.
