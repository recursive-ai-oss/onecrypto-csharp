using System.Globalization;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Wire.Xml;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Xades;

internal static class XadesNames
{
    public const string V132 = "http://uri.etsi.org/01903/v1.3.2#";
    public const string V141 = "http://uri.etsi.org/01903/v1.4.1#";
    public const string SignedPropertiesType = "http://uri.etsi.org/01903#SignedProperties";
    public const string Ds = "http://www.w3.org/2000/09/xmldsig#";
}

/// <summary>A certificate named by a <c>SigningCertificate</c> or <c>SigningCertificateV2</c> entry: the digest of its DER and, when present, its issuer and serial number.</summary>
public sealed class XadesCertificateReference
{
    internal XadesCertificateReference(string digestMethod, byte[] digestValue, DistinguishedName? issuer, byte[]? serial)
    {
        DigestMethod = digestMethod;
        DigestValue = digestValue;
        Issuer = issuer;
        SerialNumber = serial;
    }

    /// <summary>The digest algorithm identifier.</summary>
    public string DigestMethod { get; }

    /// <summary>The digest of the certificate's DER encoding.</summary>
    public byte[] DigestValue { get; }

    /// <summary>The issuer from IssuerSerialV2, if given.</summary>
    public DistinguishedName? Issuer { get; }

    /// <summary>The serial number (INTEGER content octets) from IssuerSerialV2, if given.</summary>
    public byte[]? SerialNumber { get; }

    /// <summary>True when the certificate's digest equals the one named here and, if the entry names issuer and serial, those match too.</summary>
    public bool Matches(Certificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        if (!XmlAlgorithms.TryDigest(DigestMethod, out System.Security.Cryptography.HashAlgorithmName h) || XmlAlgorithms.Hash(h, certificate.Encoded.Span) is not { } d || !d.AsSpan().SequenceEqual(DigestValue))
        {
            return false;
        }

        return (Issuer is null || Issuer.Matches(certificate.Issuer)) && (SerialNumber is null || certificate.SerialNumber.Span.SequenceEqual(SerialNumber));
    }
}

/// <summary>A time-stamp qualifying property (<c>SignatureTimeStamp</c> or <c>ArchiveTimeStamp</c>) with the tokens it carries.</summary>
public sealed class XadesTimeStampProperty
{
    internal XadesTimeStampProperty(XmlNode element, bool isArchive, string? canonicalization, IReadOnlyList<string> prefixes, IReadOnlyList<byte[]> tokens, int includes)
    {
        Element = element;
        IsArchive = isArchive;
        CanonicalizationMethod = canonicalization;
        InclusiveNamespaces = prefixes;
        Tokens = tokens;
        IncludeCount = includes;
    }

    /// <summary>The element.</summary>
    public XmlNode Element { get; }

    /// <summary>True for an ArchiveTimeStamp, false for a SignatureTimeStamp.</summary>
    public bool IsArchive { get; }

    /// <summary>The canonicalisation algorithm the time-stamp's input was made with; null when the element names none (legacy signatures).</summary>
    public string? CanonicalizationMethod { get; }

    /// <summary>The InclusiveNamespaces prefixes of that canonicalisation.</summary>
    public IReadOnlyList<string> InclusiveNamespaces { get; }

    /// <summary>The encapsulated RFC 3161 tokens, DER, as written; one that is not base64 is empty.</summary>
    public IReadOnlyList<byte[]> Tokens { get; }

    /// <summary>The number of <c>Include</c> children (the "distributed" form of EN 319 132-1 §5.5.2.4 is not evaluated by this library).</summary>
    public int IncludeCount { get; }
}

/// <summary>The XAdES qualifying properties of one signature, read from its <c>QualifyingProperties</c>.</summary>
public sealed class XadesProperties
{
    internal XadesProperties(XmlNode qualifying)
    {
        QualifyingProperties = qualifying;
    }

    /// <summary>The <c>QualifyingProperties</c> element.</summary>
    public XmlNode QualifyingProperties { get; }

    /// <summary>The <c>SignedProperties</c> element, if present.</summary>
    public XmlNode? SignedProperties { get; internal set; }

    /// <summary>The <c>UnsignedSignatureProperties</c> element, if present.</summary>
    public XmlNode? UnsignedSignatureProperties { get; internal set; }

    /// <summary>The claimed signing time (xs:dateTime in SigningTime); not evidence of when the signature was made.</summary>
    public DateTimeOffset? SigningTime { get; internal set; }

    /// <summary>The certificates named by SigningCertificateV2 (or the older SigningCertificate), in order; the first is the signer's.</summary>
    public IReadOnlyList<XadesCertificateReference> SigningCertificates { get; internal set; } = [];

    /// <summary>True when SigningCertificateV2 was used rather than the older SigningCertificate.</summary>
    public bool SigningCertificateIsV2 { get; internal set; }

    /// <summary>True when the signature policy is implied (<c>SignaturePolicyImplied</c>).</summary>
    public bool PolicyImplied { get; internal set; }

    /// <summary>The explicit signature policy identifier (an OID or URI), if given.</summary>
    public string? PolicyIdentifier { get; internal set; }

    /// <summary>The explicit policy's digest algorithm identifier and value, if given.</summary>
    public (string Method, byte[] Value)? PolicyDigest { get; internal set; }

    /// <summary>The data object formats: the referenced object and its MIME type.</summary>
    public IReadOnlyList<(string ObjectReference, string? MimeType)> DataObjectFormats { get; internal set; } = [];

    /// <summary>The identifiers of the commitment types.</summary>
    public IReadOnlyList<string> CommitmentTypes { get; internal set; } = [];

    /// <summary>The claimed roles of SignerRoleV2 (or SignerRole).</summary>
    public IReadOnlyList<string> SignerRoles { get; internal set; } = [];

    // The time-stamp properties that are recognised and not checked, by element name.
    internal List<string> UncheckedTimeStamps { get; } = [];

    /// <summary>The SignatureTimeStamp properties, in order.</summary>
    public IReadOnlyList<XadesTimeStampProperty> SignatureTimeStamps { get; internal set; } = [];

    /// <summary>The ArchiveTimeStamp properties (both namespaces), in order.</summary>
    public IReadOnlyList<XadesTimeStampProperty> ArchiveTimeStamps { get; internal set; } = [];

    /// <summary>All certificates in CertificateValues and TimeStampValidationData.</summary>
    public IReadOnlyList<Certificate> Certificates { get; internal set; } = [];

    /// <summary>All CRLs in RevocationValues and TimeStampValidationData.</summary>
    public IReadOnlyList<CertificateRevocationList> Crls { get; internal set; } = [];

    /// <summary>All OCSP responses in RevocationValues and TimeStampValidationData.</summary>
    public IReadOnlyList<OcspBasicResponse> OcspResponses { get; internal set; } = [];

    /// <summary>True when CertificateValues is present.</summary>
    public bool HasCertificateValues { get; internal set; }

    /// <summary>True when RevocationValues is present.</summary>
    public bool HasRevocationValues { get; internal set; }

    /// <summary>
    /// Reads the qualifying properties that belong to a signature: the <c>QualifyingProperties</c> element inside one of its <c>ds:Object</c> elements whose
    /// <c>Target</c> names the signature's Id. Returns null when there are none.
    /// </summary>
    public static XadesProperties? Parse(XmlSignature signature)
    {
        ArgumentNullException.ThrowIfNull(signature);
        foreach (XmlNode o in signature.Objects)
        {
            foreach (XmlNode q in o.ChildElements().Where(static e => e.LocalName == "QualifyingProperties" && e.NamespaceUri is XadesNames.V132 or XadesNames.V141))
            {
                if (signature.Id is { } id && q.GetAttribute("Target") == "#" + id)
                {
                    return Read(q);
                }
            }
        }

        return null;
    }

    private static XadesProperties Read(XmlNode q)
    {
        XadesProperties p = new(q);
        XmlNode? signed = q.FirstChild(XadesNames.V132, "SignedProperties");
        p.SignedProperties = signed;
        XmlNode? ssp = signed?.FirstChild(XadesNames.V132, "SignedSignatureProperties");
        if (ssp is not null)
        {
            if (ssp.FirstChild(XadesNames.V132, "SigningTime") is { } st && DateTimeOffset.TryParse(st.TextContent.Trim(), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out DateTimeOffset when))
            {
                p.SigningTime = when;
            }

            XmlNode? sc = ssp.FirstChild(XadesNames.V132, "SigningCertificateV2");
            p.SigningCertificateIsV2 = sc is not null;
            sc ??= ssp.FirstChild(XadesNames.V132, "SigningCertificate");
            if (sc is not null)
            {
                p.SigningCertificates = [.. sc.ChildElements(XadesNames.V132, "Cert").Select(ReadCertRef).Where(static c => c is not null).Select(static c => c!)];
            }

            if (ssp.FirstChild(XadesNames.V132, "SignaturePolicyIdentifier") is { } spi)
            {
                p.PolicyImplied = spi.FirstChild(XadesNames.V132, "SignaturePolicyImplied") is not null;
                if (spi.FirstChild(XadesNames.V132, "SignaturePolicyId") is { } sid)
                {
                    p.PolicyIdentifier = sid.FirstChild(XadesNames.V132, "SigPolicyId")?.FirstChild(XadesNames.V132, "Identifier")?.TextContent.Trim();
                    XmlNode? hash = sid.FirstChild(XadesNames.V132, "SigPolicyHash");
                    if (hash?.FirstChild(XadesNames.Ds, "DigestMethod")?.GetAttribute("Algorithm") is { } dm && hash.FirstChild(XadesNames.Ds, "DigestValue") is { } dv)
                    {
                        p.PolicyDigest = TryB64(dv.TextContent, out byte[] pd) ? (dm, pd) : null;
                    }
                }
            }

            p.SignerRoles = [.. ssp.Descendants(XadesNames.V132, "ClaimedRole").Select(static e => e.TextContent.Trim())];
        }

        XmlNode? sdop = signed?.FirstChild(XadesNames.V132, "SignedDataObjectProperties");
        if (sdop is not null)
        {
            p.DataObjectFormats = [.. sdop.ChildElements(XadesNames.V132, "DataObjectFormat").Select(static e => (e.GetAttribute("ObjectReference") ?? string.Empty, e.FirstChild(XadesNames.V132, "MimeType")?.TextContent.Trim()))];
            p.CommitmentTypes = [.. sdop.Descendants(XadesNames.V132, "CommitmentTypeId").Select(static e => e.FirstChild(XadesNames.V132, "Identifier")?.TextContent.Trim() ?? string.Empty)];
        }

        if (sdop is not null)
        {
            p.UncheckedTimeStamps.AddRange(sdop.ChildElements().Where(static e => e.NamespaceUri == XadesNames.V132 && e.LocalName is "AllDataObjectsTimeStamp" or "IndividualDataObjectsTimeStamp").Select(static e => e.LocalName));
        }

        XmlNode? usp = q.FirstChild(XadesNames.V132, "UnsignedProperties")?.FirstChild(XadesNames.V132, "UnsignedSignatureProperties");
        p.UnsignedSignatureProperties = usp;
        if (usp is not null)
        {
            List<XadesTimeStampProperty> sts = [];
            List<XadesTimeStampProperty> ats = [];
            List<Certificate> certs = [];
            List<CertificateRevocationList> crls = [];
            List<OcspBasicResponse> ocsp = [];
            foreach (XmlNode e in usp.ChildElements())
            {
                bool isV = e.NamespaceUri is XadesNames.V132 or XadesNames.V141;
                if (!isV)
                {
                    continue;
                }

                switch (e.LocalName)
                {
                    case "SignatureTimeStamp":
                        sts.Add(ReadTimeStamp(e, false));
                        break;
                    case "ArchiveTimeStamp":
                        ats.Add(ReadTimeStamp(e, true));
                        break;
                    case "CertificateValues":
                        p.HasCertificateValues = true;
                        ReadValues(e, certs, crls, ocsp);
                        break;
                    case "RevocationValues":
                        p.HasRevocationValues = true;
                        ReadValues(e, certs, crls, ocsp);
                        break;
                    case "TimeStampValidationData":
                        ReadValues(e, certs, crls, ocsp);
                        break;
                    case "SigAndRefsTimeStamp" or "SigAndRefsTimeStampV2" or "RefsOnlyTimeStamp" or "RefsOnlyTimeStampV2":
                        p.UncheckedTimeStamps.Add(e.LocalName);
                        break;
                }
            }

            p.SignatureTimeStamps = sts;
            p.ArchiveTimeStamps = ats;
            p.Certificates = certs;
            p.Crls = crls;
            p.OcspResponses = ocsp;
        }

        return p;
    }

    private static void ReadValues(XmlNode container, List<Certificate> certs, List<CertificateRevocationList> crls, List<OcspBasicResponse> ocsp)
    {
        // Each container holds CertificateValues and/or RevocationValues (TimeStampValidationData holds both); read all of them.
        foreach (XmlNode e in container.Descendants(XadesNames.V132, "EncapsulatedX509Certificate"))
        {
            if (TryB64(e.TextContent, out byte[] der) && Certificate.TryParse(der, out Certificate? c) && c is not null)
            {
                certs.Add(c);
            }
        }

        foreach (XmlNode e in container.Descendants(XadesNames.V132, "EncapsulatedCRLValue"))
        {
            if (TryB64(e.TextContent, out byte[] der) && CertificateRevocationList.TryParse(der, out CertificateRevocationList? c) && c is not null)
            {
                crls.Add(c);
            }
        }

        foreach (XmlNode e in container.Descendants(XadesNames.V132, "EncapsulatedOCSPValue"))
        {
            if (TryB64(e.TextContent, out byte[] der) && TryBasic(der, out OcspBasicResponse? basic) && basic is not null)
            {
                ocsp.Add(basic);
            }
        }
    }

    internal static bool TryBasic(byte[] der, out OcspBasicResponse? basic)
    {
        basic = null;
        try
        {
            basic = OcspResponse.TryParse(der, out OcspResponse? resp) ? resp?.BasicResponse : null;
        }
        catch (X509ParseException)
        {
            basic = null;
        }

        return basic is not null;
    }

    private static XadesTimeStampProperty ReadTimeStamp(XmlNode e, bool archive)
    {
        XmlNode? cm = e.FirstChild(XadesNames.Ds, "CanonicalizationMethod");
        List<byte[]> tokens = [];
        foreach (XmlNode t in e.ChildElements(XadesNames.V132, "EncapsulatedTimeStamp"))
        {
            // A value that is not base64 stays in the list, empty, so that it is reported as a time-stamp that does not verify (EN 319 132-1 §4.5).
            tokens.Add(TryB64(t.TextContent, out byte[] der) ? der : []);
        }

        string[] prefixes = (cm?.FirstChild(XmlAlgorithms.ExcNs, "InclusiveNamespaces")?.GetAttribute("PrefixList") ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return new XadesTimeStampProperty(e, archive, cm?.GetAttribute("Algorithm"), prefixes, tokens, e.ChildElements(XadesNames.V132, "Include").Count());
    }

    private static XadesCertificateReference? ReadCertRef(XmlNode cert)
    {
        XmlNode? cd = cert.FirstChild(XadesNames.V132, "CertDigest");
        string? dm = cd?.FirstChild(XadesNames.Ds, "DigestMethod")?.GetAttribute("Algorithm");
        if (dm is null || cd?.FirstChild(XadesNames.Ds, "DigestValue") is not { } dv || !TryB64(dv.TextContent, out byte[] digest))
        {
            return null;
        }

        DistinguishedName? issuer = null;
        byte[]? serial = null;
        if (cert.FirstChild(XadesNames.V132, "IssuerSerialV2") is { } isv && TryB64(isv.TextContent, out byte[] der))
        {
            // RFC 5035 IssuerSerial: SEQUENCE { issuer GeneralNames, serialNumber INTEGER }; the directoryName [4] explicitly wraps the issuer Name.
            (issuer, serial) = ReadIssuerSerial(der);
        }

        return new XadesCertificateReference(dm, digest, issuer, serial);
    }

    private static (DistinguishedName? Issuer, byte[]? Serial) ReadIssuerSerial(byte[] der)
    {
        try
        {
            Asn1Reader r = new(der, Asn1Rules.Der);
            if (r.TryReadSequence(out Asn1Reader s) && s.TryReadSequence(out Asn1Reader names) && names.TryReadEncodedValue(out ReadOnlySpan<byte> general))
            {
                Asn1Reader g = new(general, Asn1Rules.Der);
                if (g.TryReadAnyContent(out Asn1Tag tag, out ReadOnlySpan<byte> name) && tag == Asn1Tag.Context(4, constructed: true) && s.TryReadIntegerBytes(out ReadOnlySpan<byte> serial))
                {
                    return (DistinguishedName.Parse(name.ToArray()), serial.ToArray());
                }
            }
        }
        catch (Exception e) when (e is Asn1ParseException or X509ParseException or ArgumentException)
        {
            // An unreadable IssuerSerialV2 leaves the entry with its digest only.
        }

        return (null, null);
    }

    internal static bool TryB64(string text, out byte[] bytes)
    {
        try
        {
            bytes = XmlSignature.DecodeBase64(text, "base64");
            return true;
        }
        catch (XmlSignatureParseException)
        {
            bytes = [];
            return false;
        }
    }
}
