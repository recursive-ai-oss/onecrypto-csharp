using RecursiveAI.OneCrypto.Wire.Xml;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.TrustedLists;

/// <summary>
/// Checks the enveloped signature of a Trusted List with the XML-DSig layer (TS 119 612 §5.7): exactly one <c>ds:Signature</c>, a direct child of the
/// list's root, with one reference whose URI is empty and whose transforms include the enveloped-signature transform, so the signature covers the whole
/// document (plus, as XAdES has it, the signed properties). The key comes only from the certificates the caller trusts for this list, never from the KeyInfo the document carries. Anything else fails closed.
/// </summary>
public sealed class TrustedListXmlSignatureVerifier : ITrustedListSignatureVerifier
{
    private const string SignedPropertiesType = "http://uri.etsi.org/01903#SignedProperties";

    private readonly DateTimeOffset _referenceTime;
    private readonly XmlLimits? _limits;

    // Also the instant a set loaded with this verifier judges NextUpdate at.
    internal DateTimeOffset ReferenceTime => _referenceTime;

    /// <summary>Creates the verifier.</summary>
    /// <param name="referenceTime">The instant the algorithm policy judges the signature at, and at which <see cref="TrustedListSet"/> checks that the list of lists is not past its NextUpdate. There is no wall-clock default.</param>
    /// <param name="limits">XML parse limits; the defaults when null.</param>
    public TrustedListXmlSignatureVerifier(DateTimeOffset referenceTime, XmlLimits? limits = null)
    {
        _referenceTime = referenceTime;
        _limits = limits;
    }

    /// <inheritdoc/>
    public TrustedListSignatureResult Verify(ReadOnlyMemory<byte> xml, IReadOnlyList<Certificate> trustedSigners)
    {
        ArgumentNullException.ThrowIfNull(trustedSigners);
        if (trustedSigners.Count == 0)
        {
            return Invalid("no trusted signing certificate is known for this list");
        }

        XmlTree tree;
        try
        {
            tree = XmlTree.Parse(xml, _limits);
        }
        catch (XmlSignatureParseException e)
        {
            return Invalid("the list is not acceptable XML: " + e.Message);
        }

        IReadOnlyList<XmlSignature> signatures;
        try
        {
            signatures = XmlSignature.FindAll(tree);
        }
        catch (XmlSignatureParseException e)
        {
            return Invalid("the signature is malformed: " + e.Message);
        }

        if (signatures.Count != 1)
        {
            return Invalid(signatures.Count == 0 ? "the list carries no signature" : "the list carries more than one signature");
        }

        XmlSignature signature = signatures[0];
        if (signature.Element.Parent is not { } parent || !ReferenceEquals(parent, tree.Root))
        {
            return Invalid("the signature is not a direct child of the list's root element");
        }

        // A signature over part of the document leaves the rest free to change, so one reference must be the whole document. The only other reference allowed
        // is the XAdES SignedProperties of the list's signature (TS 119 612 section 5.7 asks for XAdES).
        IReadOnlyList<XmlReference> refs = signature.References;
        int whole = refs.Count(static r => r.Uri is { Length: 0 } && r.Transforms.Any(static t => t.Algorithm == XmlAlgorithms.Enveloped));
        int properties = refs.Count(static r => r.Type == SignedPropertiesType);
        if (whole != 1 || properties > 1 || refs.Count != whole + properties)
        {
            return Invalid("the signature does not cover the whole document with one enveloped reference");
        }

        XmlSignatureReport report = XmlSignatureVerifier.Verify(tree, signature, new XmlVerifyOptions
        {
            ReferenceTime = _referenceTime,
            Certificates = trustedSigners,
            UseKeyInfoCertificates = false,
            RequiredSignedNodes = [tree.Root],
        });
        if (!report.IsValid)
        {
            XmlCheck? failed = report.Checks.FirstOrDefault(static c => c.Status == XmlCheckStatus.Failed);
            return Invalid("the signature does not verify" + (failed is null ? string.Empty : ": " + failed.Rule + " (" + failed.Reason + ")"));
        }

        Certificate? signer = report.SignerCertificate;
        if (signer is null || !trustedSigners.Any(c => c.Encoded.Span.SequenceEqual(signer.Encoded.Span)))
        {
            return Invalid("the signature verified, but not with one of the trusted signing certificates");
        }

        return new TrustedListSignatureResult(TrustedListSignatureStatus.Valid, string.Empty, signer);
    }

    private static TrustedListSignatureResult Invalid(string reason) => new(TrustedListSignatureStatus.Invalid, reason);
}
