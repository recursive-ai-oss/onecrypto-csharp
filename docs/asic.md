# ASiC: associated signature containers

`RecursiveAI.OneCrypto.AdES.Asic` reads, writes, augments and verifies ASiC-S and ASiC-E containers (ETSI EN 319 162-1 V1.1.1, EN 319 162-2) with CAdES signatures and RFC 3161 time-stamp tokens. The ZIP layer is the OneArchive package only; this package has no zip code of its own except the stored `mimetype` entry and its CRC-32, which OneArchive's writer cannot produce because it applies one method to every entry. XAdES signatures inside a container go through a seam (`AsicVerifyOptions.XadesReader`) that the XAdES layer fills.

## Shapes

| Container | Data | Evidence | Written by |
|---|---|---|---|
| ASiC-S, CAdES | one data file at the root | `META-INF/signature.p7s` | `AsicSigner.SignSimpleAsync` |
| ASiC-S, time-stamp | one data file at the root | `META-INF/timestamp.tst` (an RFC 3161 token over the data file) | `AsicSigner.TimestampSimpleAsync` |
| ASiC-E, CAdES | any number of files | `META-INF/ASiCManifest*.xml` listing digests, each signed by `META-INF/signature*.p7s` | `AsicSigner.SignExtendedAsync`, `AddSignatureAsync` |
| ASiC-E, time-stamp | any number of files | an ASiCManifest signed by a time-stamp token (`META-INF/timestamp*.tst`) | `AsicSigner.TimestampExtendedAsync` |

`AsicSigner.AugmentAsync` raises the contained CAdES signatures with `CadesAugmenter` (B-T, B-LT, B-LTA), keeping the data objects and manifests byte-identical. Long-term chains are in the next section.

## Archive manifests (long-term chains)

`AsicArchive.AddAsync(container, options)` writes the first `META-INF/ASiCArchiveManifest.xml` and its time-stamp token (`META-INF/timestamp001.tst`, numbered on) and renews an existing chain (EN 319 162-1 §A.7):

- The manifest digests every `META-INF` entry and every data file that no earlier manifest digests, and names the previous manifest and token, so each token covers everything before it. Renewing renames the current manifest to `ASiCArchiveManifestNNN.xml` and its token to `timestampNNN.tst`; files an earlier manifest already digests are not written again.
- The `Rootfile` attribute of a data object is read and written.
- The time-stamp token is built over the manifest octets, and the revocation data of its authority is collected into the token (CMS certificates, CRLs, OCSP responses) the way `CadesAugmenter` does for a signature time-stamp.
- The same rules apply to ASiC-S and ASiC-E, whatever the evidence kind.

Verification (`AsicReport.ArchiveTimeStamps`): every manifest is read like any ASiCManifest, each digest is recomputed over the entry as stored, the chain is followed from the current manifest back through the renamed ones, and each token is checked over its manifest. A digest that differs, a missing entry, a link that does not lead to the previous manifest or a token that does not verify gives `BadArchiveManifest` or `ArchiveChainBroken` and the container `Invalid`. A good token whose authority cannot be trusted or whose revocation is not settled leaves the container `Indeterminate`. Removing the whole chain removes the evidence; it is not detectable by itself, and the report then lists no archive time-stamps. The signatures a chain covers are judged by the EN 319 102-1 process with the tokens as archive evidence (`ToValidationInputsAsync`); an ASiC-S time-stamp chain is judged by its tokens alone.

## The ZIP rules

Reading (EN 319 162-1 §4.2, §A.1):

- The `mimetype` entry should be the first entry, stored (not compressed), with no extra field. A breach of any of these is a non-fatal finding (`MimeTypeNotFirst`, `MimeTypeCompressed`, `MimeTypeHasExtraField`).
- A wrong media type is fatal (`WrongMimeType`): `application/vnd.etsi.asic-s+zip` for ASiC-S, `application/vnd.etsi.asic-e+zip` for ASiC-E. A CAdES ASiC-E with the ASiC-S type, or an ASiC-S shape with the ASiC-E type, is wrong. A missing `mimetype` entry is `MissingMimeType`; the kind is then taken from the shape and reported.
- Entry names are untrusted: absolute names, `..` segments, backslashes, drive letters and control characters are `UnsafeEntryName`; two entries with one name are `DuplicateEntry`; encrypted entries are `EncryptedEntry`. Nothing is extracted to disk by the library.
- ASiC-S allows one data file at the root and at most one evidence file in `META-INF` (`SimpleStructure` otherwise).

So that other ZIP readers see the same files with the same content, a container is also refused when (PKWARE APPNOTE 4.3, 4.4):

- an entry is marked as a folder (the DOS directory attribute or the Unix directory type) but its stored name does not end in `/`, a folder entry has content, or an entry is a link or a special file (`UnsafeEntryName`);
- two entries have the same stored name (`DuplicateEntry`);
- the Info-ZIP Unicode path field (0x7075), in either header, gives a name that differs from a pure ASCII stored name, or that changes what the entry is: data file, `META-INF`, `mimetype` or folder (`UnsafeEntryName`). A non-ASCII stored name in an older code page with its Unicode name is read;
- the end records disagree: the plain one has to repeat the zip64 one or hold all ones, the locator has to point at the zip64 record, the directory offset has to be where the directory is, and the entry counts have to be those of the directory (`NotAZipFile`);
- a listed entry, a folder or an empty file included, has no local file header where the directory says (`NotAZipFile`);
- a stored `mimetype` or `META-INF` entry with a data descriptor holds a data descriptor signature in its data (`NotAZipFile`);
- something that reads as a ZIP header lies outside the listed entries, the central directory and the end records: in front of the first entry, between entries, after the end record or in the archive comment (`NotAZipFile`). Other bytes there, data descriptors among them, are accepted.

Writing: `mimetype` first, stored, no extra field, then the data objects and `META-INF` in entry order, other entries deflated.

## Limits (all on, `AsicLimits`)

| Limit | Default |
|---|---|
| entries | 10,000 |
| uncompressed size of one entry | 256 MiB |
| uncompressed size of all entries | 512 MiB |
| expansion ratio (uncompressed to compressed, applied above `RatioFreeBytes` = 4 MiB) | 200 |
| entry name length | 1,024 |
| one manifest or signature file | 16 MiB |

The whole container is held in memory. Crossing a limit is `LimitExceeded`. The ZIP reader (OneArchive) enforces the entry count, name length, total size and expansion ratio while it inflates, on the bytes actually produced, so a header that lies about its sizes does not get past it; the per-entry size is checked on what was read.

## Manifests

`ASiCManifest` files are read with `XmlReader` with DTD processing prohibited and no resolver (§A.4). Every `DataObjectReference` has a URI that is a relative path inside the container, percent-decoded once (§A.6); a reference outside the container or to a missing entry is `ManifestReferenceMissing`, a digest that does not match the object's bytes is `DigestMismatch` for that object. Digests are computed over the stored bytes of the entry, never over re-serialised content.

## Verification

`AsicVerifier.Verify` returns an `AsicReport`: container findings, one `AsicSignatureReport` per signature or time-stamp file (verdict, covered data objects, the CAdES or time-stamp report, findings) and the list of data objects no signature or manifest covers.

- A tampered data object (its digest or signed content differs) makes the covering signature `Invalid`.
- A data object that is not covered is listed in `UncoveredDataObjects` and the container's verdict is `Indeterminate`, unless `AllowUncoveredDataObjects` is set. `META-INF` and `mimetype` are not data objects. What covers a file is the next section.
- A wrong mimetype or a limit breach stops verification with a typed finding before any signature is judged.
- The verdict of the container is the worst verdict of its signatures and findings.
- A CAdES signature file follows the CAdES rules ([cades.md](cades.md)): a signer without signed attributes is `Invalid`.
- The algorithm policy judges the digest algorithm of an `ASiCManifest` reference: a rejected one is a fatal `BadManifest` finding, a flagged one a finding that is not fatal.
- `ToValidationInputsAsync` produces the format-neutral inputs for the EN 319 102-1 process, one per signature, with the covered data objects as signed data object references.

## What is signed (EN 319 162-1 §4.3, §4.4)

A signature signs files; a time-stamp only proves that they existed. The same rules apply to ASiC-S and ASiC-E, to CAdES and XAdES.

- **A container with a signature file** (`*signature*.p7s` or `signatures*.xml` in `META-INF`): a data file is covered only by a signature. A file that only a time-stamp covers is uncovered. Archive time-stamps protect signatures and cover nothing.
- **Each signature covers at least one data file itself**, judged per `ds:Signature` in a XAdES file. One that certainly covers none (it signs its own content, `mimetype` or `META-INF` entries only) is `Invalid`, whatever the options, and the process does not pass it: the finding is a fatal `NoSignatureFile`.
- **CAdES content inside the `.p7s`** is what the signature signs (RFC 5652 §5.2). It covers a file, or a manifest, only when it is byte for byte that file or manifest; otherwise the signature covers nothing. ASiC signatures are normally detached.
- **A XAdES countersignature** (EN 319 132-1 §5.2.7) signs another signature's value. It is accepted when the signature it countersigns is in the same file and covers a data file; its finding, not fatal, says it covers none itself.
- **When it cannot be told** what a XAdES signature covers, it and the container are `Indeterminate` at best (`SIGNED_DATA_NOT_FOUND` from the process), whatever the options: a signature that reaches the data files only through a signed `ds:Manifest`, and every signature read by an `AsicVerifyOptions.XadesReader` other than `AsicXades.ReadAsync`.
- **A signature file that no manifest names** is not verified and covers nothing (a finding, not fatal). It is still a signature file: beside time-stamps the files are uncovered, and a container whose signature files are all like this is not `Valid`.
- **Time-stamps only.** EN 319 162-1 allows a container without any signature. It is read and checked, but its verdict is `Indeterminate` with a `NoSignatureFile` finding: nobody has signed these files. `AsicVerifyOptions.AllowTimeStampOnly` accepts it; `Valid` then means only that the time-stamps hold and cover every file (or that `AllowUncoveredDataObjects` is set too), not that anyone signed anything. `AllowUncoveredDataObjects` alone does not accept it.

## XAdES inside a container

`AsicVerifier` reads every `META-INF/signatures*.xml` with `AsicXades.ReadAsync` (the default; `AsicVerifyOptions.XadesReader` replaces it). Each `ds:Signature` becomes a validation input whose references resolve against the container's own entries, by percent-decoded name, and against nothing else. A referenced file the container does not hold is signed data not found (`INDETERMINATE`/`SIGNED_DATA_NOT_FOUND`, §5.2.7.4), whatever its size was: it is never read as an empty file. The EN 319 102-1 process then judges it, so the report carries one `SignatureValidationResult` per signature (`AsicSignatureReport.Validations`) and the container verdict is the weakest. A data file counts as covered only when a reference of `SignedInfo` to it resolved and its digest matched. A signatures file that is not acceptable XML (a DTD, a limit broken) or holds no signature is a fatal finding. In ASiC-E one XAdES signature references every data file it signs (EN 319 162-1 §4.4.3.2). B-LT and above need revocation data for every certificate below the anchor, as in CAdES and XAdES.

ASiC-E with XAdES needs `META-INF/manifest.xml` (EN 319 162-1 §4.4.3.2); a container without it is refused, as DSS refuses it. An ASiC-E container whose only evidence is XAdES is recognised by its media type even with one data file.
