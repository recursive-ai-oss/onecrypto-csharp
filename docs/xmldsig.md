# XML signatures (`RecursiveAI.OneCrypto.AdES`, namespace `RecursiveAI.OneCrypto.Wire.Xml`)

A hardened, public XML-DSig layer: a parser with limits, Canonical XML 1.0, 1.1 and Exclusive 1.0 (with and without comments), a signature verifier that reports which nodes were signed, and a signer with two-phase signing. It knows nothing of XAdES ([xades.md](xades.md) sits on top). Specs: W3C XML Signature 1.1 (§3–§6), Canonical XML 1.0 and 1.1, Exclusive XML Canonicalization 1.0, RFC 9231 (algorithm identifiers), RFC 4051.

## Parsing and limits

`XmlTree.Parse` / `TryParse` read the original octets once into a node tree that keeps what the canonicaliser needs (prefixes, namespace declarations, attribute order, text exactly). The parser is ours over `XmlReader` with DTD processing prohibited and no resolver. Refused with `XmlSignatureParseException` (never another type): any DTD, any entity declaration or reference, a duplicate `ID` value (an `Id`, `ID` or `xml:id` attribute), two ID attributes on one element, and anything over a limit. `XmlLimits` defaults: depth 256, nodes 2,000,000, 256 attributes per element, 10,000 namespace declarations, values 32 Mi characters, 64 references in `SignedInfo`, 4096 entries in the signed manifests of one signature (`MaxManifestEntries`), 8 transforms per reference, 64 signatures per document, 64 `InclusiveNamespaces` prefixes. Input is UTF-8 or UTF-16 as the XML declaration says; other encodings are refused by `XmlReader`.

Whatever `XmlLimits` says, at most 256 namespace prefixes are in scope at one element and a namespace name has at most 4096 characters; the canonical form of a node-set is at most 128 Mi characters. Each is refused with `XmlSignatureParseException`.

## Canonicalisation

`XmlCanonicalizer.Canonicalize` over a node set that can exclude subtrees (what the enveloped transform needs). Checked against the W3C examples (Canonical XML 1.0 §3.1–3.5, Exclusive §3), hand-written 1.1 and exclusive cases (`xml:` attribute inheritance, relative namespace URIs, `InclusiveNamespaces`, `xml:space`). Two W3C examples are skipped by design: §3.6 (needs non-UTF-8 input octets) and §3.7 (its document declares an internal DTD, which we refuse). XPath-based node-set selection is not implemented.

## Verification

`XmlSignatureVerifier.Verify`/`VerifyAll` return an `XmlSignatureReport` per signature: ordered `Checks` (rule, status, reason), per-reference `XmlReferenceReport` (resolved node, octets digested, computed digest, whether it matches), the canonical `SignedInfo`, the signing key or certificate that checked, and `SignedNodes`. A signature is valid only when every reference resolved to exactly one node (or to caller-supplied detached data) and its digest over the original bytes matches, and the signature value verifies under a key the caller named.

- **Keys.** `KeyInfo` is never trusted. The caller passes `Keys`/`Certificates`; `UseKeyInfoCertificates` (default false) lets the certificates in `KeyInfo` be candidates, which says nothing about whether to trust them.
- **References.** Same-document by `Id` only (`#id`), `""` (the document, comments excluded), `#xpointer(/)` and `#xpointer(id('x'))`. Anything else (`file:`, `http:`, other XPointer) is unresolved and fails the signature. Detached references go through `XmlReferenceResolver`; without a resolver they fail. No URL is ever dereferenced.
- **Transforms.** Enveloped signature, base64, the canonicalisations, and exactly one form of XPath Filter 2.0 (below). XSLT, XPath 1.0 and anything else are refused.
- **Wrapping defence.** `SignedNodes` / `IsCovered(node)` say which element each reference digested; `RequiredSignedNodes` makes the verifier fail unless every named node is covered. A caller reads the data it uses from a covered node, never by searching the document again. The corpus (`WrappingTests`) covers XSW1–8 shapes, comment injection into signed text, a duplicate ID, a reference repointed at an evil copy, the enveloped transform removed, an unsigned sibling appended, KeyInfo substitution, `SignatureMethod` swapped for an HMAC, transforms beyond the allowed set, `file:` and `http:` URIs, XXE and entity bombs (refused before expansion), depth and width bombs, and a 400-case mutation smoke. Every case is refused or reports that the signed node is not the one used.
- **Algorithms.** RSA PKCS#1 v1.5 and RSA-PSS, ECDSA (raw `r||s`, converted to DER for the platform), Ed25519, Ed448 (RFC 9231 identifiers), digests SHA-224/256/384/512 and SHA3 (platform or our fallback). HMAC signatures and SHA-1/MD5 are judged by `CryptoPolicy` (SHA-1 refused for new signatures, flagged with its dated cutoff on old ones). There is no registered XML-DSig identifier for ML-DSA, so none is invented.

### Manifests

XML Signature 1.1 §5.1 leaves the references of a `ds:Manifest` to the application. This library checks them. When a reference of `SignedInfo` verifies and its target is a `ds:Manifest`, or a `ds:Object` holding one (the shape of an Office signature, ECMA-376-2), every `ds:Reference` the manifest lists is dereferenced, transformed and digested under the same rules as the references of `SignedInfo`, and an entry that names a further manifest is followed. A manifest no signed reference names is left alone.

| A listed part | `XmlSignatureReport` | `XadesVerifier` | Validation process (`XadesValidator`, ASiC) |
|---|---|---|---|
| matches | `manifest-digest` passed | no effect | no effect |
| has changed | `manifest-digest` failed, not valid | `Invalid` | `TOTAL-FAILED` / `HASH_FAILURE` |
| cannot be checked | `manifest-resolved` failed, not valid | `Indeterminate` | `INDETERMINATE` / `SIGNED_DATA_NOT_FOUND` |

A part cannot be checked when the resolver has no octets for it, when it needs a transform or digest that is not supported, when the manifest cannot be read, when a reference has the `#Manifest` type but no manifest is there, or when a limit is reached. The reason of the check, or of the unresolved data object, names the part. A changed part is reported as changed even when other parts cannot be checked.

The resolver is asked for the URIs that manifests list as well as for those of `SignedInfo`. It returns null for a part it does not have. In C#, a null `byte[]` converts to an empty `ReadOnlyMemory<byte>`, not to null, so write `(ReadOnlyMemory<byte>?)null`.

An application that checks the listed parts itself can tell this case apart: the report's only failed checks are `manifest-resolved` (no `manifest-digest`, `reference-digest`, `signature-value` or other rule), and `XadesVerifier` says `Indeterminate`, not `Invalid`. Supplying the parts through the resolver is preferable.

### Office signatures (ECMA-376-2)

An Office file is a package (a ZIP archive) whose signatures are the XML parts under `_xmlsignatures/`; their manifest lists the signed parts. This library does not open the package. The resolver gets each URI as the signature writes it, a part name with its media type as a query (`/word/document.xml?ContentType=application/…`): drop the query, undo the percent-encoding, and return the octets of the part with that name, which packages compare ignoring ASCII case. The names of the ZIP entries keep their percent-encoding too (§7.3.4), so undo it on both sides.

```csharp
// parts: a dictionary with StringComparer.OrdinalIgnoreCase, filled with parts[Uri.UnescapeDataString(entry.FullName)] = octets
XmlReferenceResolver resolver = uri =>
{
    string name = Uri.UnescapeDataString(uri.Split('?')[0]).TrimStart('/');
    return parts.TryGetValue(name, out byte[]? octets) ? octets : (ReadOnlyMemory<byte>?)null;
};
```

ECMA-376-2 §10.9 also makes a reference invalid when the part's media type in the package's `[Content_Types].xml` differs, ignoring case, from the `ContentType` in the URI. This library does not see that file and does not compare them: the resolver is the place to do it, returning null when they differ (the part is then reported as not checked).

`KeyInfo` carries the signer's certificate, so verifying takes `UseKeyInfoCertificates` or the certificate itself; then decide separately whether to trust `SignerCertificate`. Signatures of Office 2007 have no XAdES properties, so they are for `XmlSignatureVerifier`, not `XadesVerifier`, which also refuses a time-stamp whose message imprint is SHA-1. Many Office signatures use SHA-1, for which `CryptoPolicy.Standard` gives a warning until its cutoff date and a failure after it.

**The relationships transform** (§10.6) is supported, for verifying only and only in a manifest reference. It reads the Relationships part, keeps the relationships whose `Id` a `RelationshipReference` names or whose `Type` a `RelationshipsGroupReference` names (ASCII case-insensitively), orders them by `Id`, writes `TargetMode="Internal"` where it is missing, and digests the canonical form. Anything else leaves the part unchecked: another or no canonicalisation after it (only Canonical XML 1.0, with or without comments, §10.5.8.2), any other element, attribute or text in the transform, or a part that holds anything but `Relationship` elements with the attributes of §6.5.3 (Markup Compatibility content included, which is not processed).

**What an Office signature does not cover.** Only what its manifest lists is signed; `[Content_Types].xml` is not a part and cannot be listed. A part that is not listed can be changed or added, and so can a relationship that the transform does not select: it can be edited, removed or added and the signature stays valid. Office signatures commonly leave out, for example, the relationships to document properties. An application that relies on a part or a relationship has to check that the signature lists it.

### Limits on digesting

The signed manifests of one signature may list `XmlLimits.MaxManifestEntries` entries (default 4096), further manifests included; `SignedInfo` has its own limit, `MaxReferences` (64). All signatures of one document verified by `VerifyAll` or `ValidateAll` together spend at most 1 GiB on references: what each transform writes (or, if more, the number of nodes it visits), and the length of every detached part read again. The first read of each distinct part, by content, is not counted. Those signatures together may also list at most 32,768 manifest entries, after which entries are not checked. `XadesVerifier.Verify` gives each call its own budget, also when called in a loop, so use `VerifyAll` for a whole document. A reference past any of these limits is not checked.

### XPath Filter 2.0 (a narrow form)

EU DSS, a widely used XAdES producer, writes enveloped signatures with `http://www.w3.org/2002/06/xmldsig-filter2` instead of the enveloped-signature transform. We accept exactly one `XPath` child with `Filter="subtract"` whose expression is `/descendant::P:Signature` or `//P:Signature` with `P` bound to the XML-DSig namespace in scope. It removes every `ds:Signature` element (and its content) from the node-set, as the specification says. Any other filter, expression or number of `XPath` elements leaves the reference unresolved with the reason "the XPath Filter 2.0 transform is accepted only as…": an arbitrary expression is a way to hide what was signed.

## Signing

`XmlSigner.Prepare(request, publicKey, policy, time)` returns an `XmlPreparedSignature` holding the canonical `SignedInfo` to sign; `Complete(signature)` yields the document; `Encode()`/`Decode` serialise the prepared state (versioned DER) so the second phase can run in another process. `Sign`/`SignAsync` do both over an `ISigningKey`. The signer refuses a reference that covers its own signature without the enveloped transform. The result is re-serialised UTF-8 without a declaration, whose canonical forms equal what was digested.

## Checks

`tests/OneCrypto.AdES.Tests/Xml`: C14N 10 run, 2 skipped (above); signature, wrapping and hostile-input tests in the same project. Fuzz target `xades` ([../fuzz/README.md](../fuzz/README.md)). Plain XML-DSig against a second implementation was done through XAdES (see [xades.md](xades.md)): `xmlsec1` was not needed because EU DSS verifies the same signatures.
