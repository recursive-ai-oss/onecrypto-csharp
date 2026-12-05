# EU Trusted Lists (TS 119 612) and trust sources

`RecursiveAI.OneCrypto.AdES.TrustedLists` parses the EU list of lists (LOTL) and member state Trusted Lists, keeps them as received, and turns them into a trust source and into the input of the qualification decision.

## Model

`TrustedListParser.Parse/TryParse(xml, limits)` reads scheme information (type, territory, operator, sequence number, issue and next update), pointers to other lists with their signing certificates, and each service of each provider: type, name, digital identity certificates, current status and its start, the full history of status instances, additional service information (`ForeSignatures`, `ForeSeals`, `ForWebSiteAuthentication`), qualifiers and the `Sie` extensions. Unknown elements are kept. `TrustService.StateAt(instant)` returns the state in force at a past time from the history. The parser refuses DTDs and external entities and enforces `TrustedListLimits` (depth, elements, services, certificates, size); malformed input raises `TrustedListParseException`.

## Signatures

`TrustedListSet` verifies each list's XML signature through `ITrustedListSignatureVerifier.Verify(xml, trustedSigners)` and, **by default, uses only lists whose signature verified**. The default verifier verifies nothing, so lists are reported `NotVerified` and contribute no anchors until a verifier is supplied (fail closed). The caller supplies the certificates the LOTL is signed with, as published in the Official Journal of the European Union. A list's own pointer certificates are trusted only when the LOTL's signature verified. Pivot LOTL walking is not implemented. The verifier maps directly onto the library's XML-DSig verifier (the whole document, one reference with the empty URI and the enveloped-signature transform, the signing certificate among the supplied signers).

`TrustedListXmlSignatureVerifier` is the verifier to use. It requires exactly one `ds:Signature`, a direct child of the list's root, with one reference whose URI is empty and whose transforms include the enveloped-signature transform (the whole document), and at most the XAdES SignedProperties reference besides it. The key comes only from the certificates the caller trusts for that list; the certificate in the document's own KeyInfo is never trusted, and the signature must verify with one of the trusted certificates. Anything else is `Invalid` with the reason, never a pass. Policy time is an argument to the constructor; nothing reads a clock. The recorded list of lists and six member lists verify; a changed byte, a wrong signer set and an empty signer set are refused. A list of lists is only as good as its signers: pass the certificates published in the Official Journal of the European Union (the recordings use the certificates the list of lists names for itself, because the tests have no Journal to read). Pivot lists are not walked: the recorded list of lists verifies directly with its published signer.

## Fetching

The package does no I/O. `TrustedListSet` takes a fetch function from the caller (typically `.Online`'s fetcher, which applies the transport guards); only `http` and `https` addresses are passed to it.

## Trust sources

`ITrustSource` provides trust anchors for a validation time. Implementations: `StaticTrustSource` (the caller's anchors), `FileTrustSource` (certificates from PEM or DER files, for the Microsoft, Mozilla and Adobe AATL roots the caller downloads; none is bundled or fetched, because each programme sets its own terms), `TrustedListTrustSource` (services whose status granted trust at the instant, history-aware) and `CompositeTrustSource`.

## Qualification

See `ades-validation.md`. It reads the lists through the same history: a certificate issued while the service was `granted` is qualified even if the service was later withdrawn, and one issued after the withdrawal is not.

## Recorded lists

`testdata/tl/` holds the LOTL (sequence 399) and the lists of Luxembourg, Estonia, Malta, Iceland and Liechtenstein as received on 2026-12-05, with sources and hashes in `MANIFEST.md`.
