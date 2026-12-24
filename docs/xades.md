# XAdES (`RecursiveAI.OneCrypto.AdES.Xades`)

XAdES baseline signatures (ETSI EN 319 132-1 and -2) from B-B to B-LTA over the XML signature layer ([xmldsig.md](xmldsig.md)): sign, augment, verify. Enveloped, enveloping and detached forms.

## Signing

`XadesSigner.Sign(request, options, key)` (or `Prepare` → `Complete` for two-phase signing; the prepared state serialises) writes `SignedProperties` with `SigningTime`, `SigningCertificateV2`, `DataObjectFormat`, and optionally `CommitmentTypeIndication`, `SignerRoleV2`, `SignaturePolicyIdentifier` (explicit, or implied by default), and puts the chain in `KeyInfo`. The request is `XadesSignRequest.Enveloped(tree, parent?)`, `EnvelopingXml(string)`, `Enveloping(bytes, mime)` or `Detached(uri, bytes, mime)`.

## In ASiC-E

`AsicXadesSigner` writes ASiC-S and ASiC-E containers with XAdES signatures (EN 319 162-2): `SignSimpleAsync`, `SignExtendedAsync` (one signature that references every data file by percent-encoded name), `AddSignatureAsync`, and `AugmentAsync`, which raises the signatures in place to B-T, B-LT or B-LTA and leaves the data files byte-identical. An ASiC-E carries `META-INF/manifest.xml` (ODF manifest) listing the files. The container is read through the same validator as a loose XAdES signature ([asic.md](asic.md)).

## Augmentation

`XadesAugmenter.AugmentAsync(document, level, options)` takes a signature to B-T (`SignatureTimeStamp`), B-LT (`CertificateValues`, `RevocationValues`, and `TimeStampValidationData` for the time-stamp authorities) and B-LTA (`ArchiveTimeStamp`); `AddArchiveTimeStampAsync` renews. Validation data is collected from sources the caller names in `XadesValidationData` (trust anchors, certificates, a `RevocationData`); nothing is fetched. B-LT and B-LTA need revocation data for every certificate below the trust anchor (EN 319 132-1 §6.3); when some is missing the call throws `InvalidOperationException`. SHA-1 is not used to sign under `Standard` (`PolicyViolationException`). The time-stamp function is a delegate (`XadesTimestampFunction`), so any `.Online` TSA client or a local authority plugs in.

- **Versions.** Qualifying properties are written in the 1.3.2 namespace; `TimeStampValidationData` and `ArchiveTimeStamp` use 1.4.1. 1.3.2 `ArchiveTimeStamp` is read too.
- **Archive time-stamp input** is the "not distributed" form (EN 319 132-1 §5.5.2.3). The distributed `Include` form is counted, not evaluated. DSS accepts our archive stamps as intact (below), which checks the input construction.
- **`CertificateValues`** lists the path certificates that are neither in `KeyInfo` nor trust anchors; when there are none the element is written empty (schema-valid).
- **`EncapsulatedOCSPValue`** holds a full OCSPResponse (§5.4.3), wrapped on write.
- **Time-stamp canonicalisation:** the time-stamp names its own method; a legacy one without a name uses `SignedInfo`'s.

## Verification

`XadesVerifier.Verify`/`VerifyAll` → `XadesReport`: the XML-DSig report, the parsed properties, signer certificate, chain (`ValidationReport` from our RFC 5280 validator), per-time-stamp reports (an `EncapsulatedTimeStamp` that is not base64 is listed as not verified), `Level`, and `Status` (`Valid`, `Invalid`, `Indeterminate`). Path time is the earliest trusted signature time-stamp (past-time model), the data time the earliest trusted archive stamp, else the reference time. No anchors or no revocation data gives `Indeterminate`, never `Valid`. A certificate substituted for the signing certificate fails the `SigningCertificateV2` digest. A signing certificate whose key usage has neither `digitalSignature` nor `nonRepudiation` fails the `key-usage` check and the signature is `Invalid` (RFC 5280 §4.2.1.3); one without the extension is accepted. The parts listed in a signed `ds:Manifest` are checked too: a changed part gives `Invalid`, one that cannot be checked `Indeterminate` ([xmldsig.md](xmldsig.md#manifests)). For the parts of an Office signature, and what such a signature leaves unsigned, see [xmldsig.md](xmldsig.md#office-signatures-ecma-376-2). `XadesValidationInput.Create` turns one signature into the format-neutral view of the EN 319 102-1 process (`RecursiveAI.OneCrypto.AdES.Validation`).

A signature or archive time-stamp whose authority was revoked after the token's time (`docs/tsp.md`) is set aside: its check is a `Warning`, it proves nothing and gives no level, and the signature is judged without it (EN 319 102-1 §5.5.4). Archive time-stamps are checked latest first, so that a good one protects the tokens it covers.

`SigAndRefsTimeStamp`, `RefsOnlyTimeStamp` (and their `V2` forms), `AllDataObjectsTimeStamp` and `IndividualDataObjectsTimeStamp` are not checked. A signature that carries one says so in the `time-stamp-not-checked` warning; the status does not depend on it.

## Checked against EU DSS 6.5.1 (black box)

The DSS 6.5.1 release libraries (Maven Central, run through the public API by our driver, `tools/dss`, entry `tools/oracles/eu-dss.sh`), with our throwaway test root given to DSS as its trust anchor, so verdicts reach `TOTAL_PASSED` instead of stopping at no trusted chain. Every XAdES level, ours verified by DSS and DSS-made verified by ours, plus a tampered and a revoked-signer case, are compared by indication (`DssInteropTests`, see `docs/ades.md` for the counts).

One DSS-made signature made by an earlier run (the DSS demonstration webapp, 6.5.1) is kept as a fixture in `testdata/xades/eu-dss-6.5.1/`; its README gives its provenance. DSS writes the enveloped form with an XPath Filter 2.0 `subtract` of the signature where our signer writes the enveloped-signature transform; the verifier reads both.

## Limits and known gaps

- Counter-signatures, `SigAndRefsTimeStamp` families of XAdES 1.1.1 (`RefsOnlyTimeStamp`, `CompleteCertificateRefs`) are read as present/absent only.
- The distributed archive-stamp `Include` form is not evaluated.
- `Signature` elements inside `ds:Object` of another signature are found by `VerifyAll` and counted against the 64-signature limit (`XmlLimits.MaxSignatures`); past it `VerifyAll` adds one Invalid report that says the rest were not verified.
