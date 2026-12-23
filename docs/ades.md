# Advanced electronic signatures (`RecursiveAI.OneCrypto.AdES`)

One package for XML, CMS and container signatures, where every format is judged by the same EN 319 102-1 validation process. The package references core and OneArchive only; anything that fetches (time-stamps, revocation data, Trusted Lists) is passed in by the caller.

## Formats

| Format | Signing and augmentation | Reading and verification | Details |
|---|---|---|---|
| XML-DSig | enveloped, enveloping, detached; C14N 1.0/1.1 and exclusive C14N | hardened parser (limits, no DTDs or entities, references by `Id` only), reports which nodes were signed | [xmldsig.md](xmldsig.md) |
| XAdES | B-B, B-T, B-LT, B-LTA, archive time-stamp renewal, two-phase signing | `XadesVerifier` (signature level), `XadesValidator` (the process, `ValidateAll` for every signature) | [xades.md](xades.md) |
| CAdES | B-B to B-LTA, attached and detached, other producers' signatures can be augmented | `CadesVerifier` takes its verdict from the process | [cades.md](cades.md) |
| ASiC-S / ASiC-E | CAdES or XAdES signatures, time-stamp tokens and archive manifests (long-term chains, EN 319 162-1 §A.7) over OneArchive's zip | XAdES references resolve against the container's own entries; ASiC-E with XAdES needs `META-INF/manifest.xml`; archive chains are checked and feed the process as archive evidence | [asic.md](asic.md) |
| PAdES | signing and augmentation in `.Pdf` | `PadesMapper` and `PadesValidator` here take a PDF-neutral `PadesSignatureView` per signature and run the same process; `.Pdf` fills the views from OnePDF (`PdfDocument.ValidateEtsi`); whether later changes to the file are permitted is the PDF parser's answer, asked with the trust anchors of the policy `PadesValidator` is given, so views you fill yourself leave that check to you | [pdf.md](pdf.md) |

## One validation process

Each format fills the same format-neutral input (signed data references, signing certificate, signed and unsigned time-stamps, validation data). `SignatureValidator` then runs basic validation, validation with time and long-term validation with proof-of-existence sliding, using core's RFC 5280 validator in its past-time model, and answers `TOTAL-PASSED`, `TOTAL-FAILED` or `INDETERMINATE` with the sub-indication and a TS 119 102-2 report. See [ades-validation.md](ades-validation.md).

Rules worth knowing:
- A good chain without settled revocation is never "valid" (`INDETERMINATE`, revocation unknown).
- A signer revoked before the proof of existence stays `REVOKED_NO_POE`; it fails only when a content time-stamp is later than the revocation.
- A signature that cannot resolve every signed reference over the original bytes is never valid.

## Trusted Lists and qualification

`TrustedListXmlSignatureVerifier` checks the XML signature of a Trusted List or the list of lists (whole-document enveloped reference, optional XAdES signed-properties reference; the key comes only from certificates the caller trusts; anything else fails closed). A list whose signature does not verify is not used. Qualification (TS 119 615: QES, AdES-QC, AdES and the seal variants) is computed from the verified lists at the signing instant. See [trusted-lists.md](trusted-lists.md).

## What was checked

- **Tests:** `OneCrypto.AdES.Tests` 281 run (with the EU DSS differential), 0 failed, 3 skipped (two W3C C14N examples that need non-UTF-8 input or an internal DTD, one gated on the DSS harness).
- **Trusted Lists:** the recorded list of lists and five member-state lists verify for real with their published signing certificates; tampered lists are refused.
- **Real qualified certificate:** the list of lists is signed by a certificate that the recorded Portuguese list names as a service. The list's own qualifiers contradict each other (QCForESig and QCForESeal together), so the specification's answer is `Indeterminate`; with the eSig qualifier removed, the certificate is a qualified seal certificate (`RealCertificateTests`).
- **EU DSS 6.5.1 differential, our test roots anchored on both sides:** 61 test cases, 46 recorded verdict comparisons (CAdES and XAdES B-B to B-LTA, ours and DSS-made, ASiC-S and ASiC-E with both signature kinds, ASiC-E CAdES with one and two archive manifests, ASiC-XAdES raised in place and with a second signature file, tampered data files, revoked signers): 46 identical, 0 different. A changed data file in an ASiC-E CAdES container is `TOTAL-FAILED` here as in DSS (the first run showed `TOTAL-PASSED` for the signature while the container was already `Invalid`; the process now sees the manifest findings, EN 319 102-1 §5.2.4). PAdES (`dss-diff`, run for the earlier unit): 5 files, 4 identical, 1 documented sub-indication difference (`OUT_OF_BOUNDS_NO_POE` here against DSS's not-revoked, per EN 319 102-1 §5.2.6.4 note 8), 0 unexplained.
- **Wrapping and hostile input:** signature-wrapping shapes XSW1–8, comment injection, key and algorithm substitution, XXE, entity, depth, width and size bombs: all refused.
- **Fuzz (60 s mutation smoke each):** `xades` 186,359 runs, `asic` 2,204,605 runs (seeds include a container with two archive manifests), `tl` (with the signature check) 196,931 runs; no crashes.

## Not covered

JAdES, Evidence Records and the ETSI plugtest sets. ASiC-S and ASiC-E archive chains are checked on their own evidence (token, digests and linkage); the signatures a chain covers are judged by the process with the archive tokens as archive evidence.

## Running the oracle

`tools/oracles/eu-dss.sh` is the only entry to the EU DSS libraries (run as a black box through our driver; JDK 17 or newer). `tools/oracles/dss-diff` compares verdicts. See [conformance.md](conformance.md).
