using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Wire.Xml;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Xades;

/// <summary>The XAdES baseline level a signature has reached (EN 319 132-1 §6).</summary>
public enum XadesLevel
{
    /// <summary>Not a XAdES signature: no signed qualifying properties bound by the signature.</summary>
    None = 0,
    /// <summary>B-B: signing certificate and signing time under the signature.</summary>
    Basic = 1,
    /// <summary>B-T: a signature time-stamp as well.</summary>
    Timestamped = 2,
    /// <summary>B-LT: certificate and revocation values as well.</summary>
    LongTerm = 3,
    /// <summary>B-LTA: an archive time-stamp over everything.</summary>
    LongTermArchive = 4,
}

/// <summary>What the signed data is and where the signature goes.</summary>
public sealed class XadesSignRequest
{
    private XadesSignRequest()
    {
    }

    internal XmlTree? Document { get; private init; }

    internal XmlNode? Parent { get; private init; }

    internal string? ObjectXml { get; private init; }

    internal ReadOnlyMemory<byte> Data { get; private init; }

    internal string? DetachedUri { get; private init; }

    internal string? MimeType { get; private init; }

    internal bool Binary { get; private init; }

    // Further detached data objects the same signature covers.
    internal IReadOnlyList<(string Uri, ReadOnlyMemory<byte> Data, string MimeType)> More { get; private init; } = [];

    internal static XadesSignRequest DetachedAll(IReadOnlyList<(string Uri, ReadOnlyMemory<byte> Data, string MimeType)> objects) =>
        new() { DetachedUri = objects[0].Uri, Data = objects[0].Data, MimeType = objects[0].MimeType, More = [.. objects.Skip(1)] };

    /// <summary>An enveloped signature: the whole document is signed and the signature is appended under <paramref name="parent"/> (default: the root element).</summary>
    public static XadesSignRequest Enveloped(XmlTree document, XmlNode? parent = null) =>
        new() { Document = document ?? throw new ArgumentNullException(nameof(document)), Parent = parent, MimeType = "text/xml" };

    /// <summary>An enveloping signature over an XML fragment placed in a <c>ds:Object</c>, which becomes the root's child.</summary>
    /// <param name="xml">One well-formed XML element, as text.</param>
    public static XadesSignRequest EnvelopingXml(string xml) => new() { ObjectXml = xml ?? throw new ArgumentNullException(nameof(xml)), MimeType = "text/xml" };

    /// <summary>An enveloping signature over binary data, carried base64-encoded in a <c>ds:Object</c>.</summary>
    public static XadesSignRequest Enveloping(ReadOnlyMemory<byte> data, string mimeType) => new() { Data = data, MimeType = mimeType, Binary = true };

    /// <summary>A detached signature over data kept elsewhere; the verifier's resolver supplies the data for <paramref name="uri"/>.</summary>
    public static XadesSignRequest Detached(string uri, ReadOnlyMemory<byte> data, string mimeType) =>
        new() { DetachedUri = uri ?? throw new ArgumentNullException(nameof(uri)), Data = data, MimeType = mimeType };
}

/// <summary>Choices for signing XAdES. The signature time is an input: nothing here reads a clock.</summary>
public sealed class XadesSignOptions
{
    /// <summary>The claimed signing time, written as SigningTime (UTC, to the second).</summary>
    public required DateTimeOffset SigningTime { get; init; }

    /// <summary>The signing certificate; its key must be the signing key. SigningCertificateV2 names it by digest.</summary>
    public required Certificate SignerCertificate { get; init; }

    /// <summary>Certificates to put in KeyInfo after the signer's (an intermediate chain). Default none.</summary>
    public IReadOnlyList<Certificate> Chain { get; init; } = [];

    /// <summary>The digest algorithm for references and the certificate digest. Default SHA-256.</summary>
    public HashAlgorithmName Digest { get; init; } = HashAlgorithmName.SHA256;

    /// <summary>The scheme; default chosen from the key (see <see cref="XmlSigner.DefaultSpec"/>).</summary>
    public SignatureSpec? Spec { get; init; }

    /// <summary>The policy that judges the algorithms. Default <see cref="CryptoPolicy.Standard"/>.</summary>
    public CryptoPolicy? Policy { get; init; }

    /// <summary>Canonicalisation for SignedInfo and the signed properties. Default Exclusive XML Canonicalization, which EN 319 132-1 §4.5 recommends for sub-trees.</summary>
    public C14nMethod Canonicalization { get; init; } = C14nMethod.Exclusive;

    /// <summary>Commitment type identifiers (URIs or OIDs) to write as CommitmentTypeIndication over all signed data objects.</summary>
    public IReadOnlyList<string> CommitmentTypes { get; init; } = [];

    /// <summary>Claimed roles to write as SignerRoleV2.</summary>
    public IReadOnlyList<string> SignerRoles { get; init; } = [];
}

/// <summary>Creates XAdES-B-B signatures (EN 319 132-1) in one step or two. Later levels are added with <see cref="XadesAugmenter"/>.</summary>
public static class XadesSigner
{
    /// <summary>Phase one: builds the signature with its signed properties and returns the state to complete with a signature value.</summary>
    /// <param name="request">The data and where the signature goes.</param>
    /// <param name="options">The certificate, time and algorithms.</param>
    /// <param name="signerKey">The public key of the key that will sign.</param>
    /// <exception cref="ArgumentException">The certificate's key is not <paramref name="signerKey"/>, or a reference cannot be signed.</exception>
    /// <exception cref="PolicyViolationException">The policy refuses an algorithm.</exception>
    public static XmlPreparedSignature Prepare(XadesSignRequest request, XadesSignOptions options, PublicKeyInfo signerKey)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(signerKey);
        if (!options.SignerCertificate.PublicKey.Equals(signerKey))
        {
            throw new ArgumentException("The signing certificate does not hold the signing key.", nameof(options));
        }

        string sigId = "xmldsig-" + RandomNumberGenerator.GetHexString(16, lowercase: true);
        string propsId = sigId + "-signedprops";
        string dataId = sigId + "-data";
        string refId = sigId + "-ref0";
        C14nMethod c14n = options.Canonicalization;
        XmlTransformSpec canon = XmlTransformSpec.Canonicalization(c14n);
        List<XmlReferenceSpec> refs = [];
        List<string> objects = [];
        string? uriForFormat;
        if (request.Document is not null)
        {
            refs.Add(new XmlReferenceSpec { Uri = string.Empty, Id = refId, Digest = options.Digest, Transforms = [XmlTransformSpec.EnvelopedSignature, canon] });
            uriForFormat = refId;
        }
        else if (request.DetachedUri is not null)
        {
            refs.Add(new XmlReferenceSpec { Uri = request.DetachedUri, Id = refId, Digest = options.Digest, DetachedData = request.Data });
            for (int i = 0; i < request.More.Count; i++)
            {
                refs.Add(new XmlReferenceSpec { Uri = request.More[i].Uri, Id = sigId + "-ref" + (i + 1).ToString(CultureInfo.InvariantCulture), Digest = options.Digest, DetachedData = request.More[i].Data });
            }

            uriForFormat = refId;
        }
        else if (request.Binary)
        {
            objects.Add("<ds:Object Id=\"" + dataId + "\" MimeType=\"" + XmlSigner.Esc(request.MimeType ?? "application/octet-stream") + "\" Encoding=\"" + XmlAlgorithms.Base64 + "\">" + Convert.ToBase64String(request.Data.Span) + "</ds:Object>");
            refs.Add(new XmlReferenceSpec { Uri = "#" + dataId, Id = refId, Type = "http://www.w3.org/2000/09/xmldsig#Object", Digest = options.Digest, Transforms = [new XmlTransformSpec(XmlAlgorithms.Base64, [])] });
            uriForFormat = refId;
        }
        else
        {
            objects.Add("<ds:Object Id=\"" + dataId + "\">" + request.ObjectXml + "</ds:Object>");
            refs.Add(new XmlReferenceSpec { Uri = "#" + dataId, Id = refId, Type = "http://www.w3.org/2000/09/xmldsig#Object", Digest = options.Digest, Transforms = [canon] });
            uriForFormat = refId;
        }

        refs.Add(new XmlReferenceSpec { Uri = "#" + propsId, Type = XadesNames.SignedPropertiesType, Digest = options.Digest, Transforms = [canon] });
        objects.Add("<ds:Object>" + QualifyingProperties(sigId, propsId, [(uriForFormat, request.MimeType), .. request.More.Select((m, i) => (sigId + "-ref" + (i + 1).ToString(CultureInfo.InvariantCulture), (string?)m.MimeType))], options) + "</ds:Object>");

        List<Certificate> keyInfo = [options.SignerCertificate, .. options.Chain];
        XmlSignRequest xr = new()
        {
            Document = request.Document,
            Parent = request.Parent,
            References = refs,
            Objects = objects,
            SignedInfoMethod = c14n,
            KeyInfoCertificates = keyInfo,
            SignatureId = sigId,
            Spec = options.Spec,
        };
        return XmlSigner.Prepare(xr, signerKey, options.Policy, options.SigningTime);
    }

    /// <summary>Signs in one step with a key behind <see cref="ISigningKey"/>.</summary>
    /// <returns>The signed XML document (UTF-8).</returns>
    public static byte[] Sign(XadesSignRequest request, XadesSignOptions options, ISigningKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        XmlPreparedSignature p = Prepare(request, options, key.PublicKey);
        return p.Complete(p.Signature.SignWith(key));
    }

    /// <summary>Signs in one step, asynchronously, for keys that sign remotely.</summary>
    public static async ValueTask<byte[]> SignAsync(XadesSignRequest request, XadesSignOptions options, ISigningKey key, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        XmlPreparedSignature p = Prepare(request, options, key.PublicKey);
        byte[] value = await p.Signature.SignWithAsync(key, cancellationToken).ConfigureAwait(false);
        return p.Complete(value);
    }

    private static string QualifyingProperties(string sigId, string propsId, IReadOnlyList<(string RefId, string? MimeType)> dataObjects, XadesSignOptions o)
    {
        StringBuilder sb = new();
        sb.Append("<xades:QualifyingProperties xmlns:xades=\"").Append(XadesNames.V132).Append("\" Target=\"#").Append(sigId).Append("\">");
        sb.Append("<xades:SignedProperties Id=\"").Append(propsId).Append("\"><xades:SignedSignatureProperties>");
        sb.Append("<xades:SigningTime>").Append(o.SigningTime.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture)).Append("</xades:SigningTime>");
        string digestUri = XmlAlgorithms.DigestUri(o.Digest) ?? throw new NotSupportedException("No digest identifier for " + o.Digest.Name);
        byte[] certDigest = XmlAlgorithms.Hash(o.Digest, o.SignerCertificate.Encoded.Span) ?? throw new NotSupportedException("The digest is not available on this platform.");
        sb.Append("<xades:SigningCertificateV2><xades:Cert><xades:CertDigest><ds:DigestMethod Algorithm=\"").Append(digestUri).Append("\"/><ds:DigestValue>")
            .Append(Convert.ToBase64String(certDigest)).Append("</ds:DigestValue></xades:CertDigest><xades:IssuerSerialV2>")
            .Append(Convert.ToBase64String(IssuerSerial(o.SignerCertificate))).Append("</xades:IssuerSerialV2></xades:Cert></xades:SigningCertificateV2>");
        sb.Append("<xades:SignaturePolicyIdentifier><xades:SignaturePolicyImplied/></xades:SignaturePolicyIdentifier>");
        if (o.SignerRoles.Count > 0)
        {
            sb.Append("<xades:SignerRoleV2><xades:ClaimedRoles>");
            foreach (string r in o.SignerRoles)
            {
                sb.Append("<xades:ClaimedRole>").Append(XmlSigner.Esc(r)).Append("</xades:ClaimedRole>");
            }

            sb.Append("</xades:ClaimedRoles></xades:SignerRoleV2>");
        }

        sb.Append("</xades:SignedSignatureProperties><xades:SignedDataObjectProperties>");
        foreach ((string dataRefId, string? mimeType) in dataObjects)
        {
            sb.Append("<xades:DataObjectFormat ObjectReference=\"#").Append(dataRefId).Append("\">");
            if (mimeType is not null)
            {
                sb.Append("<xades:MimeType>").Append(XmlSigner.Esc(mimeType)).Append("</xades:MimeType>");
            }

            sb.Append("</xades:DataObjectFormat>");
        }

        foreach (string c in o.CommitmentTypes)
        {
            sb.Append("<xades:CommitmentTypeIndication><xades:CommitmentTypeId><xades:Identifier>").Append(XmlSigner.Esc(c)).Append("</xades:Identifier></xades:CommitmentTypeId><xades:AllSignedDataObjects/></xades:CommitmentTypeIndication>");
        }

        sb.Append("</xades:SignedDataObjectProperties></xades:SignedProperties></xades:QualifyingProperties>");
        return sb.ToString();
    }

    // RFC 5035 IssuerSerial: SEQUENCE { issuer GeneralNames, serialNumber INTEGER }, the issuer as a directoryName [4].
    private static byte[] IssuerSerial(Certificate c) =>
        DerWriter.Sequence(DerWriter.Sequence(DerWriter.Context(4, c.Issuer.Encoded.ToArray())), DerWriter.Tlv(0x02, c.SerialNumber.ToArray()));
}
