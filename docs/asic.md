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

Neither `AugmentAsync` (CAdES or XAdES) nor `AsicArchive.AddAsync` raises or protects a container over content that has changed: a signed or listed file that is missing, differs from its digest, or has a digest that cannot be checked is refused (`CadesException` with `InvalidArgument` from the CAdES augmentation, `ArgumentException` from the other two), as is an ASiCManifest that cannot be read (EN 319 162-1 §4.4, §A.4).

An ASiC-S container takes one signature or time-stamp file, so `AddSignatureAsync` and `TimestampExtendedAsync` refuse one that already has its evidence. No two entries of a container share a name, ignoring case and trailing dots and spaces; building an `AsicContainer` that would is an `ArgumentException`.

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
- Entry names are untrusted: absolute names, `..` segments, backslashes, drive letters and control characters are `UnsafeEntryName`; two entries with one name, ignoring case and trailing dots and spaces, are `DuplicateEntry`; encrypted entries are `EncryptedEntry`. Nothing is extracted to disk by the library.
- ASiC-S allows one data file at the root and at most one evidence file in `META-INF` (`SimpleStructure` otherwise).

A container is also refused when other programs could unpack something else from it (PKWARE APPNOTE 4.3, 4.4). These rules narrow what is read; they do not promise that all ZIP readers agree.

Layout (`NotAZipFile`):

- the first local header is at offset 0; each entry, with its data descriptor where it has one, is followed at once by the next, then by the central directory, the end records and the archive comment. Nothing else lies before, between or behind them, except the zero padding with which libarchive (`bsdtar`), writing to a pipe, fills its last block of 10 240 octets. The comment and that padding together are at most 65 535 octets, so that the end record stays where readers look for it;
- the archive comment holds no ZIP record signature;
- the end records agree with each other and with the directory; a zip64 end record has no extensible data; the archive is on one disk;
- local header and directory differ in flags, method, CRC-32 or sizes (with a data descriptor the local values may be zero; all ones with a zip64 field is accepted), or the data descriptor differs from the directory;
- a stored entry with a data descriptor has a descriptor without its signature, or its content holds the signature `PK\x07\x08`;
- a deflated entry does not end where its packed size says;
- the file also starts as another archive: the first 512 octets carry a valid tar header checksum, or octets 32769 to 32773 are `CD001` or `BEA01` (ISO 9660, UDF).

Entries:

- marked as a folder (DOS directory attribute or Unix directory type) without a name ending in `/`, a folder with content, a link or special file, a volume label, or an extra field 0x6c78, 0x756e or 0x000d in either header (`UnsafeEntryName`);
- a name part ending in `;` followed by digits or nothing, an empty part (`//`), `.` or `..`; a folder keeps its one closing `/` (`UnsafeEntryName`);
- two names that are equal once case, and the trailing dots and spaces of each name part, are ignored (a part of nothing but dots and spaces is compared as it is), or an entry under a file's name as if it were a folder, compared the same way (`DuplicateEntry`; also an `ArgumentException` from the `AsicContainer` constructor and `With`). A single name that ends in a dot or a space is read;
- the Info-ZIP Unicode path field (0x7075), in either header, gives a name that differs from a pure ASCII stored name, or that changes what the entry is: data file, `META-INF`, `mimetype` or folder; or, outside ASCII, the two headers give different fields (`UnsafeEntryName`). A non-ASCII stored name in an older code page with its Unicode name is read.

Times, the version needed and other extra fields are not compared.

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
- A time-stamp token file is judged with the revocation data the caller supplies as it stands at the token's time and at the validation time (EN 319 102-1 §5.6.2.1), as an archive time-stamp is.

## What is signed (EN 319 162-1 §4.3, §4.4)

A signature signs files; a time-stamp only proves that they existed. The same rules apply to ASiC-S and ASiC-E, to CAdES and XAdES.

- **A container with a signature file** (`*signature*.p7s` or `signatures*.xml` in `META-INF`): a data file is covered only by a signature. A file that only a time-stamp covers is uncovered. Archive time-stamps protect signatures and cover nothing.
- **Each signature covers at least one data file itself**, judged per `ds:Signature` in a XAdES file. One that certainly covers none (it signs its own content, `mimetype` or `META-INF` entries only) is `Invalid`, whatever the options, and the process does not pass it: the finding is a fatal `NoSignatureFile`.
- **CAdES content inside the `.p7s`** is what the signature signs (RFC 5652 §5.2). It covers a file, or a manifest, only when it is byte for byte that file or manifest; otherwise the signature covers nothing. ASiC signatures are normally detached.
- **A XAdES reference covers a data file** only when what it digests is the stored file: no transform, or, for a file that is XML by its name (`.xml`, `.xhtml`, `.svg`, `.xsd`, `.xsl`, `.xslt`), canonicalisation alone (XML Signature §4.4.3.4). After any other transform, base64 included, the file is uncovered. A signature with no other data file is then `Indeterminate` at best.
- **A XAdES countersignature** (EN 319 132-1 §5.2.7) signs another signature's value. It is accepted when the signature it countersigns is in the same file and covers a data file; its finding, not fatal, says it covers none itself.
- **When it cannot be told** what a XAdES signature covers, it and the container are `Indeterminate` at best (`SIGNED_DATA_NOT_FOUND` from the process), whatever the options: a signature that reaches the data files only through a signed `ds:Manifest`, and every signature read by an `AsicVerifyOptions.XadesReader` other than `AsicXades.ReadAsync`.
- **A signature file that no manifest names** is not verified and covers nothing (a finding, not fatal). It is still a signature file: beside time-stamps the files are uncovered, and a container whose signature files are all like this is not `Valid`.
- **Time-stamps only.** EN 319 162-1 allows a container without any signature. It is read and checked, but its verdict is `Indeterminate` with a `NoSignatureFile` finding, and every data file is in `UncoveredDataObjects`: nobody has signed these files. With `AllowTimeStampOnly` the list holds only the files that no valid time-stamp covers. `AsicVerifyOptions.AllowTimeStampOnly` accepts it; `Valid` then means only that the time-stamps hold and cover every file (or that `AllowUncoveredDataObjects` is set too), not that anyone signed anything. `AllowUncoveredDataObjects` alone does not accept it.

## XAdES inside a container

`AsicVerifier` reads every `META-INF/signatures*.xml` with `AsicXades.ReadAsync` (the default; `AsicVerifyOptions.XadesReader` replaces it). Each `ds:Signature` becomes a validation input whose references resolve against the container's own entries, by percent-decoded name, and against nothing else. A referenced file the container does not hold is signed data not found (`INDETERMINATE`/`SIGNED_DATA_NOT_FOUND`, §5.2.7.4), whatever its size was: it is never read as an empty file. The EN 319 102-1 process then judges it, so the report carries one `SignatureValidationResult` per signature (`AsicSignatureReport.Validations`) and the container verdict is the weakest. A data file counts as covered only when a reference of `SignedInfo` to it resolved and its digest matched. A signatures file that is not acceptable XML (a DTD, a limit broken) or holds no signature is a fatal finding. In ASiC-E one XAdES signature references every data file it signs (EN 319 162-1 §4.4.3.2). B-LT and above need revocation data for every certificate below the anchor, as in CAdES and XAdES.

ASiC-E with XAdES needs `META-INF/manifest.xml` (EN 319 162-1 §4.4.3.2); a container without it is refused, as DSS refuses it. An ASiC-E container whose only evidence is XAdES is recognised by its media type even with one data file.
