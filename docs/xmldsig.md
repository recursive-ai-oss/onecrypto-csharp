# XML signatures (`RecursiveAI.OneCrypto.AdES`, namespace `RecursiveAI.OneCrypto.Wire.Xml`)

A hardened, public XML-DSig layer: a parser with limits, Canonical XML 1.0, 1.1 and Exclusive 1.0 (with and without comments), a signature verifier that reports which nodes were signed, and a signer with two-phase signing. It knows nothing of XAdES ([xades.md](xades.md) sits on top). Specs: W3C XML Signature 1.1 (§3–§6), Canonical XML 1.0 and 1.1, Exclusive XML Canonicalization 1.0, RFC 9231 (algorithm identifiers), RFC 4051.

## Parsing and limits

`XmlTree.Parse` / `TryParse` read the original octets once into a node tree that keeps what the canonicaliser needs (prefixes, namespace declarations, attribute order, text exactly). The parser is ours over `XmlReader` with DTD processing prohibited and no resolver. Refused with `XmlSignatureParseException` (never another type): any DTD, any entity declaration or reference, a duplicate `ID` value (an `Id`, `ID` or `xml:id` attribute), two ID attributes on one element, and anything over a limit. `XmlLimits` defaults: depth 256, nodes 2,000,000, 256 attributes per element, 10,000 namespace declarations, values 32 Mi characters, 64 references per signature, 8 transforms per reference, 64 signatures per document, 64 `InclusiveNamespaces` prefixes. Input is UTF-8 or UTF-16 as the XML declaration says; other encodings are refused by `XmlReader`.

## Canonicalisation

`XmlCanonicalizer.Canonicalize` over a node set that can exclude subtrees (what the enveloped transform needs). Checked against the W3C examples (Canonical XML 1.0 §3.1–3.5, Exclusive §3), hand-written 1.1 and exclusive cases (`xml:` attribute inheritance, relative namespace URIs, `InclusiveNamespaces`, `xml:space`). Two W3C examples are skipped by design: §3.6 (needs non-UTF-8 input octets) and §3.7 (its document declares an internal DTD, which we refuse). XPath-based node-set selection is not implemented.

## Verification

`XmlSignatureVerifier.Verify`/`VerifyAll` return an `XmlSignatureReport` per signature: ordered `Checks` (rule, status, reason), per-reference `XmlReferenceReport` (resolved node, octets digested, computed digest, whether it matches), the canonical `SignedInfo`, the signing key or certificate that checked, and `SignedNodes`. A signature is valid only when every reference resolved to exactly one node (or to caller-supplied detached data) and its digest over the original bytes matches, and the signature value verifies under a key the caller named.

- **Keys.** `KeyInfo` is never trusted. The caller passes `Keys`/`Certificates`; `UseKeyInfoCertificates` (default false) lets the certificates in `KeyInfo` be candidates, which says nothing about whether to trust them.
- **References.** Same-document by `Id` only (`#id`), `""` (the document, comments excluded), `#xpointer(/)` and `#xpointer(id('x'))`. Anything else (`file:`, `http:`, other XPointer) is unresolved and fails the signature. Detached references go through `XmlReferenceResolver`; without a resolver they fail. No URL is ever dereferenced.
- **Transforms.** Enveloped signature, base64, the canonicalisations, and exactly one form of XPath Filter 2.0 (below). XSLT, XPath 1.0 and anything else are refused.
- **Wrapping defence.** `SignedNodes` / `IsCovered(node)` say which element each reference digested; `RequiredSignedNodes` makes the verifier fail unless every named node is covered. A caller reads the data it uses from a covered node, never by searching the document again. The corpus (`WrappingTests`) covers XSW1–8 shapes, comment injection into signed text, a duplicate ID, a reference repointed at an evil copy, the enveloped transform removed, an unsigned sibling appended, KeyInfo substitution, `SignatureMethod` swapped for an HMAC, transforms beyond the allowed set, `file:` and `http:` URIs, XXE and entity bombs (refused before expansion), depth and width bombs, and a 400-case mutation smoke. Every case is refused or reports that the signed node is not the one used.
- **Algorithms.** RSA PKCS#1 v1.5 and RSA-PSS, ECDSA (raw `r||s`, converted to DER for the platform), Ed25519, Ed448 (RFC 9231 identifiers), digests SHA-224/256/384/512 and SHA3 (platform or our fallback). HMAC signatures and SHA-1/MD5 are judged by `CryptoPolicy` (SHA-1 refused for new signatures, flagged with its dated cutoff on old ones). There is no registered XML-DSig identifier for ML-DSA, so none is invented.

### XPath Filter 2.0 (a narrow form)

EU DSS, a widely used XAdES producer, writes enveloped signatures with `http://www.w3.org/2002/06/xmldsig-filter2` instead of the enveloped-signature transform. We accept exactly one `XPath` child with `Filter="subtract"` whose expression is `/descendant::P:Signature` or `//P:Signature` with `P` bound to the XML-DSig namespace in scope. It removes every `ds:Signature` element (and its content) from the node-set, as the specification says. Any other filter, expression or number of `XPath` elements leaves the reference unresolved with the reason "the XPath Filter 2.0 transform is accepted only as…": an arbitrary expression is a way to hide what was signed.

## Signing

`XmlSigner.Prepare(request, publicKey, policy, time)` returns an `XmlPreparedSignature` holding the canonical `SignedInfo` to sign; `Complete(signature)` yields the document; `Encode()`/`Decode` serialise the prepared state (versioned DER) so the second phase can run in another process. `Sign`/`SignAsync` do both over an `ISigningKey`. The signer refuses a reference that covers its own signature without the enveloped transform. The result is re-serialised UTF-8 without a declaration, whose canonical forms equal what was digested.

## Checks

`tests/OneCrypto.AdES.Tests/Xml`: C14N 10 run, 2 skipped (above); signature, wrapping and hostile-input tests in the same project. Fuzz target `xades` ([../fuzz/README.md](../fuzz/README.md)). Plain XML-DSig against a second implementation was done through XAdES (see [xades.md](xades.md)): `xmlsec1` was not needed because EU DSS verifies the same signatures.
