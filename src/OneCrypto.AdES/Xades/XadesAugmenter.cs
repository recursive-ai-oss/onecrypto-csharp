using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Tsp;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.Wire.Cms;
using RecursiveAI.OneCrypto.Wire.Xml;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Xades;

/// <summary>The octets each XAdES time-stamp covers (EN 319 132-1 §5.3 and §5.5.2.3).</summary>
internal static class XadesImprints
{
    // SignatureTimeStamp: the canonicalised ds:SignatureValue element with its content.
    public static byte[] SignatureTimeStampInput(XmlSignature sig, C14nMethod method, IReadOnlyList<string> prefixes) =>
        XmlCanonicalizer.Canonicalize(sig.SignatureValueElement, method, prefixes);

    // 
    // ArchiveTimeStamp, the not-distributed form: the data objects as digested, then SignedInfo, SignatureValue and KeyInfo, then the unsigned signature
    // properties that come before the time-stamp, then every ds:Object except the one holding the qualifying properties; each XML piece canonicalised
    // with the time-stamp's own method.
    // 
    // The ArchiveTimeStamp being checked, or null to cover every unsigned property present (when making a new one).
    public static byte[] ArchiveTimeStampInput(XmlTree tree, XmlSignature sig, IReadOnlyList<XmlReferenceReport> references, XadesProperties props, XmlNode? stopBefore, C14nMethod method, IReadOnlyList<string> prefixes)
    {
        ArgumentNullException.ThrowIfNull(tree);
        using MemoryStream ms = new();
        foreach (XmlReferenceReport r in references)
        {
            ms.Write(r.DigestInput.Span);
        }

        ms.Write(XmlCanonicalizer.Canonicalize(sig.SignedInfo, method, prefixes));
        ms.Write(XmlCanonicalizer.Canonicalize(sig.SignatureValueElement, method, prefixes));
        if (sig.KeyInfo is not null)
        {
            ms.Write(XmlCanonicalizer.Canonicalize(sig.KeyInfo, method, prefixes));
        }

        if (props.UnsignedSignatureProperties is { } usp)
        {
            foreach (XmlNode e in usp.ChildElements())
            {
                if (stopBefore is not null && ReferenceEquals(e, stopBefore))
                {
                    break;
                }

                ms.Write(XmlCanonicalizer.Canonicalize(e, method, prefixes));
            }
        }

        foreach (XmlNode o in sig.Objects)
        {
            if (!ReferenceEquals(o, props.QualifyingProperties.Parent))
            {
                ms.Write(XmlCanonicalizer.Canonicalize(o, method, prefixes));
            }
        }

        return ms.ToArray();
    }
}

/// <summary>Asks a time-stamping authority for a token over a request. The library never opens a connection: the function is the caller's (typically the RFC 3161 client of the online package).</summary>
/// <param name="request">The request to send.</param>
/// <param name="cancellationToken">Cancellation.</param>
/// <returns>The authority's answer: a TimeStampResp, or a bare token.</returns>
public delegate ValueTask<byte[]> XadesTimestampFunction(TimeStampRequest request, CancellationToken cancellationToken);

/// <summary>What the augmenter needs to gather validation data: anchors to build paths to, and the places certificates and revocation data may come from.</summary>
public sealed class XadesValidationData
{
    /// <summary>Trust anchors. Required: the chain of each certificate is found from these.</summary>
    public IReadOnlyList<TrustAnchor> TrustAnchors { get; init; } = [];

    /// <summary>Untrusted intermediates to build paths with, besides those in the signature.</summary>
    public IReadOnlyList<Certificate> Intermediates { get; init; } = [];

    /// <summary>CRLs and OCSP responses the caller holds; those that apply to a certificate on a collected path are written.</summary>
    public RevocationData? Revocation { get; init; }

    /// <summary>Finds revocation data for a certificate. Null means only <see cref="Revocation"/> is used.</summary>
    public IRevocationSource? RevocationSource { get; init; }

    /// <summary>Finds issuers a path lacks. Null means only the supplied certificates are used.</summary>
    public ICertificateSource? CertificateSource { get; init; }

    /// <summary>The instant paths are validated at when no time-stamp proves an earlier one. Required: the library reads no clock.</summary>
    public required DateTimeOffset ReferenceTime { get; init; }

    /// <summary>The algorithm policy. Default <see cref="CryptoPolicy.Standard"/>.</summary>
    public CryptoPolicy Policy { get; init; } = CryptoPolicy.Standard;

    /// <summary>Write the trust anchor certificates too (default true; EN 319 132-1 §5.4.2 asks for the anchor when it is available as a certificate).</summary>
    public bool IncludeAnchors { get; init; } = true;
}

/// <summary>Choices for augmenting a XAdES signature.</summary>
public sealed class XadesAugmentOptions
{
    /// <summary>Obtains time-stamp tokens. Required for every level above B-B.</summary>
    public XadesTimestampFunction? Timestamp { get; init; }

    /// <summary>The hash for time-stamp imprints. Default SHA-256.</summary>
    public HashAlgorithmName TimestampHash { get; init; } = HashAlgorithmName.SHA256;

    /// <summary>The canonicalisation written into each new time-stamp (EN 319 132-1 §4.5 asks that it is always named). Default Exclusive XML Canonicalization.</summary>
    public C14nMethod Canonicalization { get; init; } = C14nMethod.Exclusive;

    /// <summary>Validation data collection for B-LT and above.</summary>
    public XadesValidationData? ValidationData { get; init; }

    /// <summary>Resolves detached references of the signature (their data is part of an archive time-stamp's input).</summary>
    public XmlReferenceResolver? Resolver { get; init; }

    /// <summary>The Id of the signature to augment, when the document holds more than one.</summary>
    public string? SignatureId { get; init; }
}

/// <summary>
/// Raises a XAdES signature to a higher baseline level: B-B to B-T (a signature time-stamp), to B-LT (certificate and revocation values) and to B-LTA (an
/// archive time-stamp), and renews the archive time-stamp. Each step adds properties under the signature's UnsignedSignatureProperties and leaves everything
/// the earlier time-stamps cover as it was.
/// </summary>
public static class XadesAugmenter
{
    // The revocation data the signature and its time-stamp tokens already carry counts towards what a level needs.
    private static RevocationData Held(XadesProperties props)
    {
        var crls = new List<CertificateRevocationList>(props.Crls);
        var ocsp = new List<OcspBasicResponse>(props.OcspResponses);
        foreach (byte[] bytes in props.SignatureTimeStamps.Concat(props.ArchiveTimeStamps).SelectMany(static t => t.Tokens))
        {
            if (SignedData.TryParse(bytes, out SignedData? token, null, allowTrailingZeros: true) && token is not null)
            {
                foreach (SignerInfo signer in token.Signers)
                {
                    Cades.CadesAttributes.ReadRevocation(token, signer, crls, ocsp);
                }
            }
        }

        return new RevocationData { Crls = crls, OcspResponses = ocsp };
    }

    /// <summary>Raises the signature to <paramref name="target"/>; levels already reached are kept.</summary>
    /// <exception cref="ArgumentException">The document is not a XAdES signature, or the options lack a time-stamp function or validation data for the level.</exception>
    /// <exception cref="InvalidOperationException">At B-LT and above, revocation data is missing for a certificate below the trust anchor.</exception>
    public static async ValueTask<byte[]> AugmentAsync(ReadOnlyMemory<byte> document, XadesLevel target, XadesAugmentOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        byte[] current = document.ToArray();
        (XmlTree tree, XmlSignature sig, XadesProperties props) = Open(current, options);
        if (target >= XadesLevel.Timestamped && props.SignatureTimeStamps.Count == 0)
        {
            current = await AddSignatureTimeStampAsync(current, options, cancellationToken).ConfigureAwait(false);
        }

        if (target >= XadesLevel.LongTerm)
        {
            (tree, sig, props) = Open(current, options);
            if (!props.HasCertificateValues || !props.HasRevocationValues)
            {
                current = await AddValidationDataAsync(current, options, cancellationToken).ConfigureAwait(false);
            }
        }

        if (target >= XadesLevel.LongTermArchive)
        {
            (tree, sig, props) = Open(current, options);
            if (props.ArchiveTimeStamps.Count == 0)
            {
                current = await AddArchiveTimeStampAsync(current, options, cancellationToken).ConfigureAwait(false);
            }
        }

        _ = (tree, sig);
        return current;
    }

    /// <summary>Adds a SignatureTimeStamp (B-T): a token over the canonical ds:SignatureValue element.</summary>
    public static async ValueTask<byte[]> AddSignatureTimeStampAsync(ReadOnlyMemory<byte> document, XadesAugmentOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        (XmlTree tree, XmlSignature sig, XadesProperties props) = Open(document.ToArray(), options);
        byte[] input = XadesImprints.SignatureTimeStampInput(sig, options.Canonicalization, []);
        string xml = await TimeStampElementAsync("SignatureTimeStamp", XadesNames.V132, input, options, cancellationToken).ConfigureAwait(false);
        AppendUnsigned(tree, props, xml);
        return tree.Serialize();
    }

    /// <summary>
    /// Adds CertificateValues and RevocationValues (B-LT) for the signer's path, and TimeStampValidationData for the paths of the time-stamp authorities of the
    /// time-stamps already in the signature. Nothing is looked up unless <see cref="XadesAugmentOptions.ValidationData"/> names a source.
    /// </summary>
    public static async ValueTask<byte[]> AddValidationDataAsync(ReadOnlyMemory<byte> document, XadesAugmentOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        XadesValidationData vd = options.ValidationData ?? throw new ArgumentException("Validation data needs XadesAugmentOptions.ValidationData.", nameof(options));
        if (vd.TrustAnchors.Count == 0)
        {
            throw new ArgumentException("Collecting validation data needs trust anchors: the chain of each certificate is found from them.", nameof(options));
        }

        (XmlTree tree, XmlSignature sig, XadesProperties props) = Open(document.ToArray(), options);
        List<Certificate> pool = [.. vd.Intermediates, .. sig.KeyInfoCertificates, .. props.Certificates];
        Certificate signer = props.SigningCertificates.Count > 0 ? pool.FirstOrDefault(props.SigningCertificates[0].Matches) ?? throw new ArgumentException("The signing certificate named by the signature is not available.") : throw new ArgumentException("The signature has no SigningCertificateV2.");
        List<(Certificate Cert, DateTimeOffset At)> tsas = [];
        DateTimeOffset signerAt = vd.ReferenceTime;
        foreach (XadesTimeStampProperty ts in props.SignatureTimeStamps.Concat(props.ArchiveTimeStamps))
        {
            foreach (byte[] tokenBytes in ts.Tokens)
            {
                if (SignedData.TryParse(tokenBytes, out SignedData? token, null, allowTrailingZeros: true) && token is not null && token.HasEncapsulatedContent && token.EncapsulatedContentType == CmsOids.TstInfo)
                {
                    pool.AddRange(token.Certificates);
                    TstInfo info = TstInfo.FromSignedData(token);
                    SignedDataReport r = token.Verify(new SignedDataVerifyOptions { ExtraCertificates = pool });
                    if (r.Signers.Count > 0 && r.Signers[0].Certificate is { } tsa)
                    {
                        tsas.Add((tsa, info.GenTime));
                        if (!ts.IsArchive && info.GenTime < signerAt)
                        {
                            signerAt = info.GenTime;
                        }
                    }
                }
            }
        }

        Needs signerNeeds = await XadesCollector.CollectAsync([(signer, signerAt, false)], pool, Held(props), vd, cancellationToken).ConfigureAwait(false);
        StringBuilder sb = new();
        sb.Append("<xades:CertificateValues xmlns:xades=\"").Append(XadesNames.V132).Append("\">");
        foreach (Certificate c in signerNeeds.Certificates.Where(c => !sig.KeyInfoCertificates.Contains(c)))
        {
            sb.Append("<xades:EncapsulatedX509Certificate>").Append(Convert.ToBase64String(c.Encoded.Span)).Append("</xades:EncapsulatedX509Certificate>");
        }

        sb.Append("</xades:CertificateValues>");
        sb.Append(RevocationValuesXml(signerNeeds));
        AppendUnsigned(tree, props, sb.ToString());
        if (tsas.Count > 0)
        {
            Needs tsNeeds = await XadesCollector.CollectAsync([.. tsas.Select(static t => (t.Cert, t.At, true))], pool, Held(props), vd, cancellationToken).ConfigureAwait(false);
            AppendUnsigned(tree, props, TimeStampValidationDataXml(tsNeeds, includeCertificates: true));
        }

        return tree.Serialize();
    }

    /// <summary>
    /// Adds an ArchiveTimeStamp (B-LTA), or renews the archive protection when one exists: the new token covers the signature, its validation data and every earlier
    /// time-stamp. When validation data for the previous archive time-stamp is supplied it is added first, inside the new time-stamp's cover.
    /// </summary>
    public static async ValueTask<byte[]> AddArchiveTimeStampAsync(ReadOnlyMemory<byte> document, XadesAugmentOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        byte[] current = document.ToArray();
        (XmlTree tree, XmlSignature sig, XadesProperties props) = Open(current, options);
        if (props.ArchiveTimeStamps.Count > 0 && options.ValidationData is { TrustAnchors.Count: > 0 } vd)
        {
            // EN 319 132-1 §5.5.1: a new TimeStampValidationData carries what is missing to validate the time-stamp being renewed.
            List<Certificate> pool = [.. vd.Intermediates, .. sig.KeyInfoCertificates, .. props.Certificates];
            List<(Certificate, DateTimeOffset, bool)> tsas = [];
            foreach (byte[] tokenBytes in props.ArchiveTimeStamps[^1].Tokens)
            {
                if (SignedData.TryParse(tokenBytes, out SignedData? token, null, allowTrailingZeros: true) && token is not null && token.HasEncapsulatedContent && token.EncapsulatedContentType == CmsOids.TstInfo)
                {
                    pool.AddRange(token.Certificates);
                    TstInfo info = TstInfo.FromSignedData(token);
                    if (token.Verify(new SignedDataVerifyOptions { ExtraCertificates = pool }) is { Signers.Count: > 0 } r && r.Signers[0].Certificate is { } tsa)
                    {
                        tsas.Add((tsa, info.GenTime, true));
                    }
                }
            }

            if (tsas.Count > 0)
            {
                Needs n = await XadesCollector.CollectAsync(tsas, pool, Held(props), vd, cancellationToken).ConfigureAwait(false);
                AppendUnsigned(tree, props, TimeStampValidationDataXml(n, includeCertificates: true));
                current = tree.Serialize();
                (tree, sig, props) = Open(current, options);
            }
        }

        // The archive time-stamp covers the data objects as the signature digested them: run each reference again over the original document.
        List<XmlReferenceReport> refs = [];
        for (int i = 0; i < sig.References.Count; i++)
        {
            XmlReferenceReport r = XmlReferenceProcessor.Process(tree, sig, i, sig.References[i], options.Resolver);
            refs.Add(r.Resolved ? r : throw new ArgumentException("Reference " + i + " cannot be read, so its data cannot go into the archive time-stamp: " + r.UnresolvedReason, nameof(options)));
        }

        byte[] input = XadesImprints.ArchiveTimeStampInput(tree, sig, refs, props, null, options.Canonicalization, []);
        string element = await TimeStampElementAsync("ArchiveTimeStamp", XadesNames.V141, input, options, cancellationToken).ConfigureAwait(false);
        AppendUnsigned(tree, props, element);
        return tree.Serialize();
    }

    private static (XmlTree Tree, XmlSignature Signature, XadesProperties Properties) Open(byte[] signed, XadesAugmentOptions options)
    {
        XmlTree tree = XmlTree.Parse(signed);
        List<XmlSignature> sigs = [.. XmlSignature.FindAll(tree)];
        XmlSignature sig = options.SignatureId is { } id ? sigs.FirstOrDefault(s => s.Id == id) ?? throw new ArgumentException("No signature has the Id " + id + ".", nameof(options))
            : sigs.Count == 1 ? sigs[0] : throw new ArgumentException("The document holds " + sigs.Count + " signatures; name one with XadesAugmentOptions.SignatureId.", nameof(options));
        XadesProperties props = XadesProperties.Parse(sig) ?? throw new ArgumentException("The signature has no XAdES QualifyingProperties.", nameof(options));
        return (tree, sig, props);
    }

    // Puts an element under UnsignedSignatureProperties (creating UnsignedProperties and it when absent), last, so earlier covered properties keep their place.
    private static void AppendUnsigned(XmlTree tree, XadesProperties props, string fragment)
    {
        XmlNode usp = props.UnsignedSignatureProperties ?? CreateUnsigned(props);
        XmlTree frag = XmlTree.Parse(Encoding.UTF8.GetBytes("<w>" + fragment + "</w>"), tree.Limits);
        foreach (XmlNode f in frag.Root.ChildElements().ToList())
        {
            usp.Add(f);
        }

        // Elements grafted in carry their own namespace declarations; cached in-scope maps are rebuilt on the next parse of the serialisation.
        tree.Document.ResetCaches();
    }

    private static XmlNode CreateUnsigned(XadesProperties props)
    {
        XmlTree frag = XmlTree.Parse(Encoding.UTF8.GetBytes("<xades:UnsignedProperties xmlns:xades=\"" + XadesNames.V132 + "\"><xades:UnsignedSignatureProperties/></xades:UnsignedProperties>"));
        XmlNode up = frag.Root;
        props.QualifyingProperties.Add(up);
        return up.Children[0];
    }

    private static async ValueTask<string> TimeStampElementAsync(string name, string ns, byte[] input, XadesAugmentOptions options, CancellationToken ct)
    {
        XadesTimestampFunction fn = options.Timestamp ?? throw new ArgumentException("A time-stamp function is required above B-B.", nameof(options));
        byte[] digest = XmlAlgorithms.Hash(options.TimestampHash, input) ?? throw new NotSupportedException("The time-stamp hash is not available on this platform.");
        TimeStampRequest request = TimeStampRequest.Create(new TimeStampRequestOptions { Hash = options.TimestampHash, MessageImprint = digest, Nonce = TimeStampRequest.NewNonce(), CertReq = true });
        byte[] answer = await fn(request, ct).ConfigureAwait(false);
        TimeStampReport report = TimeStampVerifier.Verify(request, answer, new TimeStampVerifyOptions { Policy = options.ValidationData?.Policy ?? CryptoPolicy.Standard });
        byte[] token;
        if (report.Response is { } resp)
        {
            token = resp.IsGranted && resp.TokenEncoded.Length > 0 ? resp.TokenEncoded.ToArray() : throw new InvalidOperationException("The time-stamping authority refused the request: " + resp.Status);
        }
        else
        {
            token = report.Token is not null ? answer : throw new InvalidOperationException("The answer is not a time-stamp token.");
        }

        if (!report.Checks.All(static c => c.Status is not (CmsCheckStatus.Failed or CmsCheckStatus.Unsupported)))
        {
            throw new InvalidOperationException("The time-stamp token does not verify: " + string.Join("; ", report.Checks.Where(static c => c.Status == CmsCheckStatus.Failed).Select(static c => c.Reason)));
        }

        string c14nUri = XmlCanonicalizer.Uri(options.Canonicalization);
        return "<xades" + (ns == XadesNames.V141 ? "141" : string.Empty) + ":" + name + " xmlns:xades=\"" + XadesNames.V132 + "\"" + (ns == XadesNames.V141 ? " xmlns:xades141=\"" + XadesNames.V141 + "\"" : string.Empty)
            + " xmlns:ds=\"" + XadesNames.Ds + "\"><ds:CanonicalizationMethod Algorithm=\"" + c14nUri + "\"/><xades:EncapsulatedTimeStamp>" + Convert.ToBase64String(token) + "</xades:EncapsulatedTimeStamp></xades"
            + (ns == XadesNames.V141 ? "141" : string.Empty) + ":" + name + ">";
    }

    private static string RevocationValuesXml(Needs n)
    {
        StringBuilder sb = new();
        sb.Append("<xades:RevocationValues xmlns:xades=\"").Append(XadesNames.V132).Append("\">");
        if (n.Crls.Count > 0)
        {
            sb.Append("<xades:CRLValues>");
            foreach (CertificateRevocationList c in n.Crls)
            {
                sb.Append("<xades:EncapsulatedCRLValue>").Append(Convert.ToBase64String(c.Encoded.Span)).Append("</xades:EncapsulatedCRLValue>");
            }

            sb.Append("</xades:CRLValues>");
        }

        if (n.Ocsp.Count > 0)
        {
            sb.Append("<xades:OCSPValues>");
            foreach (OcspBasicResponse o in n.Ocsp)
            {
                sb.Append("<xades:EncapsulatedOCSPValue>").Append(Convert.ToBase64String(OcspWrap(o))).Append("</xades:EncapsulatedOCSPValue>");
            }

            sb.Append("</xades:OCSPValues>");
        }

        sb.Append("</xades:RevocationValues>");
        return sb.ToString();
    }

    private static string TimeStampValidationDataXml(Needs n, bool includeCertificates)
    {
        StringBuilder sb = new();
        sb.Append("<xades141:TimeStampValidationData xmlns:xades141=\"").Append(XadesNames.V141).Append("\" xmlns:xades=\"").Append(XadesNames.V132).Append("\">");
        if (includeCertificates && n.Certificates.Count > 0)
        {
            sb.Append("<xades:CertificateValues>");
            foreach (Certificate c in n.Certificates)
            {
                sb.Append("<xades:EncapsulatedX509Certificate>").Append(Convert.ToBase64String(c.Encoded.Span)).Append("</xades:EncapsulatedX509Certificate>");
            }

            sb.Append("</xades:CertificateValues>");
        }

        string rv = RevocationValuesXml(n);
        sb.Append(rv.Replace(" xmlns:xades=\"" + XadesNames.V132 + "\"", string.Empty, StringComparison.Ordinal));
        sb.Append("</xades141:TimeStampValidationData>");
        return sb.ToString();
    }

    // RFC 6960 §4.2.1: OCSPResponse ::= SEQUENCE { responseStatus ENUMERATED successful(0), responseBytes [0] EXPLICIT SEQUENCE { responseType, response OCTET STRING } }.
    private static byte[] OcspWrap(OcspBasicResponse basic) =>
        Asn1.DerWriter.Sequence(Asn1.DerWriter.Tlv(0x0A, [0]), Asn1.DerWriter.Context(0, Asn1.DerWriter.Sequence(Asn1.DerWriter.Oid(KnownOids.OcspBasic), Asn1.DerWriter.OctetString(basic.Encoded.Span))));
}

internal sealed class Needs
{
    public List<Certificate> Certificates { get; } = [];

    public List<CertificateRevocationList> Crls { get; } = [];

    public List<OcspBasicResponse> Ocsp { get; } = [];
}

internal static class XadesCollector
{
    /// <summary>
    /// Finds the path of each certificate to a trust anchor at the given instant and collects its certificates and the revocation data that applies to the path
    /// from what the caller supplied and the sources the caller named; nothing else is looked up.
    /// </summary>
    public static async ValueTask<Needs> CollectAsync(IReadOnlyList<(Certificate Cert, DateTimeOffset At, bool Tsa)> targets, List<Certificate> pool, RevocationData held, XadesValidationData vd, CancellationToken ct)
    {
        Needs needs = new();
        foreach ((Certificate cert, DateTimeOffset at, bool tsa) in targets)
        {
            ct.ThrowIfCancellationRequested();
            ValidationReport report = await PathValidator.ValidateAsync(cert, new ValidationOptions
            {
                TrustAnchors = vd.TrustAnchors,
                Intermediates = pool,
                ReferenceTime = at,
                Policy = vd.Policy,
                RequiredExtendedKeyUsage = tsa ? KnownOids.TimeStamping : null,
                CertificateSource = vd.CertificateSource,
            }, ct).ConfigureAwait(false);
            if (report.SelectedPath is not { } path)
            {
                throw new InvalidOperationException("No path from " + cert.Subject + " to a trust anchor was found at " + at.ToString("u", System.Globalization.CultureInfo.InvariantCulture) + ": " + (report.DecidingRule?.Reason ?? "no issuer") + ".");
            }

            // path.Certificates runs from the anchor's side to the target; the first entry is issued by the anchor certificate.
            for (int i = 0; i < path.Certificates.Length; i++)
            {
                CertificateReport cr = path.Certificates[i];
                if (cr.IsTrustAnchor)
                {
                    if (vd.IncludeAnchors && !needs.Certificates.Contains(cr.Certificate))
                    {
                        needs.Certificates.Add(cr.Certificate);
                    }

                    continue;
                }

                if (!needs.Certificates.Contains(cr.Certificate))
                {
                    needs.Certificates.Add(cr.Certificate);
                }

                Certificate? issuer = i == 0 ? path.AnchorCertificate : path.Certificates[i - 1].Certificate;
                if (issuer is not null)
                {
                    await AddRevocationAsync(needs, cr.Certificate, issuer, vd, ct).ConfigureAwait(false);
                    if (!RevocationCoverage.Has(cr.Certificate, issuer, needs.Crls, needs.Ocsp) && !RevocationCoverage.Has(cr.Certificate, issuer, held.Crls, held.OcspResponses))
                    {
                        throw new InvalidOperationException(RevocationCoverage.Missing(cr.Certificate));
                    }
                }
            }
        }

        // The certificates that signed the OCSP responses are part of the evidence too.
        foreach (OcspBasicResponse r in needs.Ocsp.ToList())
        {
            foreach (Certificate c in r.Certificates)
            {
                if (!needs.Certificates.Contains(c))
                {
                    needs.Certificates.Add(c);
                }
            }
        }

        return needs;
    }

    private static async ValueTask AddRevocationAsync(Needs needs, Certificate cert, Certificate issuer, XadesValidationData vd, CancellationToken ct)
    {
        List<RevocationData> candidates = [];
        if (vd.Revocation is { } supplied)
        {
            candidates.Add(supplied);
        }

        if (vd.RevocationSource is { } source)
        {
            List<string> crlUris = [];
            List<string> ocspUris = [];
            try
            {
                crlUris = [.. cert.Extensions.Get<CrlDistributionPoints>()?.Points.Select(static p => p.Name?.FullName).Where(static n => n is not null).SelectMany(static n => n!).Where(static n => n.Kind == GeneralNameKind.Uri).Select(static n => n.Value).Where(static v => v is not null).Select(static v => v!) ?? []];
                ocspUris = [.. cert.Extensions.Get<AuthorityInfoAccess>()?.UrisFor(KnownOids.AdOcsp) ?? []];
            }
            catch (X509ParseException)
            {
                // A certificate whose locations cannot be read is asked about with none.
            }

            candidates.Add(await source.GetRevocationDataAsync(cert, issuer, crlUris, ocspUris, ct).ConfigureAwait(false));
        }

        foreach (RevocationData data in candidates)
        {
            foreach (CertificateRevocationList crl in data.Crls)
            {
                if (crl.Issuer.Matches(issuer.Subject) && !needs.Crls.Contains(crl))
                {
                    needs.Crls.Add(crl);
                }
            }

            foreach (OcspBasicResponse r in data.OcspResponses)
            {
                if (r.Responses.Any(s => s.CertId.Matches(cert, issuer)) && !needs.Ocsp.Contains(r))
                {
                    needs.Ocsp.Add(r);
                }
            }
        }
    }
}
