using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Wire.Cms;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Cades;

/// <summary>Builders for the CAdES attributes (ETSI EN 319 122-1 clause 5). Each returns a complete attribute, ready for <see cref="CmsSignerSpec"/> or <see cref="SignedData.WithUnsignedAttribute"/>.</summary>
public static class CadesAttributes
{
    /// <summary>content-hints (§5.2.4.1, RFC 2634 §2.9): <c>SEQUENCE { contentDescription UTF8String OPTIONAL, contentType OBJECT IDENTIFIER }</c>.</summary>
    /// <param name="contentType">The type of the signed content.</param>
    /// <param name="description">A human-readable description (not empty), or null.</param>
    public static CmsAttributeEntry ContentHints(string contentType, string? description)
    {
        ArgumentException.ThrowIfNullOrEmpty(contentType);
        byte[] value = string.IsNullOrEmpty(description)
            ? DerWriter.Sequence(DerWriter.Oid(contentType))
            : DerWriter.Sequence(DerWriter.Utf8String(description), DerWriter.Oid(contentType));
        return CmsAttributeEntry.Create(CadesOids.ContentHints, value);
    }

    /// <summary>mime-type (§5.2.4.2): a UTF8String media type.</summary>
    /// <param name="mimeType">For example <c>text/plain</c>.</param>
    public static CmsAttributeEntry MimeType(string mimeType)
    {
        ArgumentException.ThrowIfNullOrEmpty(mimeType);
        return CmsAttributeEntry.Create(CadesOids.MimeType, DerWriter.Utf8String(mimeType));
    }

    /// <summary>commitment-type-indication (§5.2.3) with a commitment type identifier and no qualifiers.</summary>
    /// <param name="commitmentType">An identifier such as <see cref="CadesOids.ProofOfApproval"/>.</param>
    public static CmsAttributeEntry CommitmentTypeIndication(string commitmentType)
    {
        ArgumentException.ThrowIfNullOrEmpty(commitmentType);
        return CmsAttributeEntry.Create(CadesOids.CommitmentType, DerWriter.Sequence(DerWriter.Oid(commitmentType)));
    }

    /// <summary>signature-policy-identifier (§5.2.9.1) naming a policy: <c>SignaturePolicyId { sigPolicyId, sigPolicyHash, sigPolicyQualifiers OPTIONAL }</c>.</summary>
    /// <param name="policy">The policy, its hash and an optional URI.</param>
    public static CmsAttributeEntry SignaturePolicyIdentifier(CadesSignaturePolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        string hashOid = DigestNames.GetOid(policy.DigestAlgorithm);
        var parts = new List<byte[]>
        {
            DerWriter.Oid(policy.Identifier),
            DerWriter.Sequence(DerWriter.Sequence(DerWriter.Oid(hashOid)), DerWriter.OctetString(policy.Digest.Span)),
        };
        if (policy.Uri is not null)
        {
            // SigPolicyQualifierInfo ::= SEQUENCE { sigPolicyQualifierId, sigQualifier }; the SPURI qualifier is an IA5String.
            byte[] uri = DerWriter.Tlv(0x16, System.Text.Encoding.ASCII.GetBytes(policy.Uri));
            parts.Add(DerWriter.Sequence(DerWriter.Sequence(DerWriter.Oid(CadesOids.SpqUri), uri)));
        }

        return CmsAttributeEntry.Create(CadesOids.SignaturePolicyId, DerWriter.Sequence([.. parts]));
    }

    /// <summary>certificate-values (§5.3, annex A): <c>SEQUENCE OF Certificate</c>.</summary>
    /// <param name="certificates">The certificates.</param>
    public static CmsAttributeEntry CertificateValues(IEnumerable<Certificate> certificates)
    {
        ArgumentNullException.ThrowIfNull(certificates);
        return CmsAttributeEntry.Create(CadesOids.CertificateValues, DerWriter.Sequence([.. certificates.Select(static c => c.Encoded.ToArray())]));
    }

    /// <summary>revocation-values (§5.3, annex A): <c>RevocationValues { [0] crlVals, [1] ocspVals }</c>.</summary>
    /// <param name="crls">CRLs, as encoded <c>CertificateList</c>s.</param>
    /// <param name="basicOcspResponses">Encoded <c>BasicOCSPResponse</c>s.</param>
    public static CmsAttributeEntry RevocationValues(IEnumerable<ReadOnlyMemory<byte>> crls, IEnumerable<ReadOnlyMemory<byte>> basicOcspResponses)
    {
        var parts = new List<byte[]>();
        byte[][] c = [.. crls.Select(static x => x.ToArray())];
        byte[][] o = [.. basicOcspResponses.Select(static x => x.ToArray())];
        if (c.Length > 0)
        {
            parts.Add(DerWriter.Context(0, DerWriter.Sequence(c)));
        }

        if (o.Length > 0)
        {
            parts.Add(DerWriter.Context(1, DerWriter.Sequence(o)));
        }

        return CmsAttributeEntry.Create(CadesOids.RevocationValues, DerWriter.Sequence([.. parts]));
    }

    /// <summary>
    /// An OCSP response as a <c>RevocationInfoChoice</c> for SignedData's <c>crls</c> field (RFC 5940 §4.2, EN 319 122-1 §5.4.2.2):
    /// <c>[1] IMPLICIT OtherRevocationInfoFormat { id-ri-ocsp-response, OCSPResponse }</c>.
    /// </summary>
    /// <param name="response">The basic response; it is wrapped in a successful OCSPResponse (RFC 6960 §4.2.1).</param>
    public static byte[] OcspRevocationChoice(OcspBasicResponse response)
    {
        ArgumentNullException.ThrowIfNull(response);
        byte[] ocspResponse = DerWriter.Sequence(
            [0x0A, 0x01, 0x00],
            DerWriter.Context(0, DerWriter.Sequence(DerWriter.Oid(KnownOids.OcspBasic), DerWriter.OctetString(response.Encoded.Span))));
        return DerWriter.Tlv(0xA1, DerWriter.Oid(CadesOids.RiOcspResponse), ocspResponse);
    }

    /// <summary>The signed attributes the options ask for besides the ones the signer writes itself.</summary>
    internal static List<CmsAttributeEntry> For(CadesSignOptions options)
    {
        var list = new List<CmsAttributeEntry>();
        if (options.ContentDescription is not null)
        {
            list.Add(ContentHints(options.ContentType, options.ContentDescription));
        }

        if (options.MimeType is not null)
        {
            list.Add(MimeType(options.MimeType));
        }

        if (options.CommitmentTypes.Count > 0)
        {
            list.Add(CommitmentTypeIndication(options.CommitmentTypes[0]));
        }

        if (options.SignaturePolicy is not null)
        {
            list.Add(SignaturePolicyIdentifier(options.SignaturePolicy));
        }

        list.AddRange(options.AdditionalSignedAttributes);
        return list;
    }

    /// <summary>The value of the revocation choices a signature carries, as the model types: CRLs and OCSP responses found in <c>crls</c> and in revocation-values.</summary>
    internal static void ReadRevocation(SignedData cms, SignerInfo signer, List<CertificateRevocationList> crls, List<OcspBasicResponse> ocsp)
    {
        foreach (ReadOnlyMemory<byte> e in cms.RevocationElements)
        {
            if (e.Span.Length == 0)
            {
                continue;
            }

            if (e.Span[0] == 0x30)
            {
                if (CertificateRevocationList.TryParse(e, out CertificateRevocationList? crl) && crl is not null)
                {
                    crls.Add(crl);
                }
            }
            else if (e.Span[0] == 0xA1 && TryReadOtherOcsp(e, out OcspBasicResponse? basic) && basic is not null)
            {
                ocsp.Add(basic);
            }
        }

        if (signer.FindUnsigned(CadesOids.RevocationValues) is { } rv)
        {
            foreach (ReadOnlyMemory<byte> v in rv.Values)
            {
                ReadRevocationValues(v, crls, ocsp);
            }
        }
    }

    private static bool TryReadOtherOcsp(ReadOnlyMemory<byte> element, out OcspBasicResponse? basic)
    {
        basic = null;
        try
        {
            var top = new Asn1Reader(element.Span, Asn1Rules.Ber);
            Asn1Reader other = top.ReadSequence(Asn1Tag.Context(1, true));
            if (other.ReadObjectIdentifier() != CadesOids.RiOcspResponse)
            {
                return false;
            }

            ReadOnlySpan<byte> response = other.ReadEncodedValue();
            if (!OcspResponse.TryParse(response.ToArray(), out OcspResponse? r) || r?.BasicResponse is not { } b)
            {
                return false;
            }

            basic = b;
            return true;
        }
        catch (Asn1ParseException)
        {
            return false;
        }
    }

    private static void ReadRevocationValues(ReadOnlyMemory<byte> value, List<CertificateRevocationList> crls, List<OcspBasicResponse> ocsp)
    {
        try
        {
            var top = new Asn1Reader(value.Span, Asn1Rules.Ber);
            Asn1Reader seq = top.ReadSequence();
            while (seq.HasData)
            {
                Asn1Tag tag = seq.PeekTag();
                if (tag == Asn1Tag.Context(0, true))
                {
                    // The module is EXPLICIT TAGS: [0] wraps the SEQUENCE OF.
                    Asn1Reader wrapped = seq.ReadSequence(tag);
                    Asn1Reader list = wrapped.ReadSequence();
                    while (list.HasData)
                    {
                        if (CertificateRevocationList.TryParse(list.ReadEncodedValue().ToArray(), out CertificateRevocationList? crl) && crl is not null)
                        {
                            crls.Add(crl);
                        }
                    }
                }
                else if (tag == Asn1Tag.Context(1, true))
                {
                    Asn1Reader wrapped = seq.ReadSequence(tag);
                    Asn1Reader list = wrapped.ReadSequence();
                    while (list.HasData)
                    {
                        try
                        {
                            ocsp.Add(OcspBasicResponse.Parse(list.ReadEncodedValue().ToArray()));
                        }
                        catch (X509ParseException)
                        {
                            // A response that cannot be read is left out; the validator then finds no revocation data for its certificate.
                        }
                    }
                }
                else
                {
                    seq.SkipValue();
                }
            }
        }
        catch (Asn1ParseException)
        {
            // A malformed attribute carries no usable values.
        }
    }

    /// <summary>The certificates in the certificate-values attribute of a signer.</summary>
    internal static void ReadCertificateValues(SignerInfo signer, List<Certificate> into)
    {
        if (signer.FindUnsigned(CadesOids.CertificateValues) is not { } cv)
        {
            return;
        }

        foreach (ReadOnlyMemory<byte> v in cv.Values)
        {
            try
            {
                var top = new Asn1Reader(v.Span, Asn1Rules.Ber);
                Asn1Reader seq = top.ReadSequence();
                while (seq.HasData)
                {
                    if (Certificate.TryParse(seq.ReadEncodedValue().ToArray(), out Certificate? c) && c is not null)
                    {
                        into.Add(c);
                    }
                }
            }
            catch (Asn1ParseException)
            {
                // A malformed attribute carries no usable values.
            }
        }
    }
}
