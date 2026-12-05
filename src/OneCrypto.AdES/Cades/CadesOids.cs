namespace RecursiveAI.OneCrypto.AdES.Cades;

/// <summary>The object identifiers of the CAdES attributes (ETSI EN 319 122-1 clause 5, annex D) and of the ESS and CMS attributes they build on.</summary>
public static class CadesOids
{
    /// <summary>content-hints, id-aa-contentHint (RFC 2634 §2.9).</summary>
    public const string ContentHints = "1.2.840.113549.1.9.16.2.4";

    /// <summary>signature-policy-identifier, id-aa-ets-sigPolicyId (EN 319 122-1 §5.2.9.1).</summary>
    public const string SignaturePolicyId = "1.2.840.113549.1.9.16.2.15";

    /// <summary>commitment-type-indication, id-aa-ets-commitmentType (EN 319 122-1 §5.2.3).</summary>
    public const string CommitmentType = "1.2.840.113549.1.9.16.2.16";

    /// <summary>signer-location, id-aa-ets-signerLocation (EN 319 122-1 §5.2.5).</summary>
    public const string SignerLocation = "1.2.840.113549.1.9.16.2.17";

    /// <summary>content-time-stamp, id-aa-ets-contentTimestamp (EN 319 122-1 §5.2.8).</summary>
    public const string ContentTimeStamp = "1.2.840.113549.1.9.16.2.20";

    /// <summary>certificate-values, id-aa-ets-certValues (EN 319 122-1 §5.3 and annex A).</summary>
    public const string CertificateValues = "1.2.840.113549.1.9.16.2.23";

    /// <summary>revocation-values, id-aa-ets-revocationValues.</summary>
    public const string RevocationValues = "1.2.840.113549.1.9.16.2.24";

    /// <summary>The older archive-time-stamp (v2), id-aa-ets-archiveTimestampV2 (ETSI TS 101 733). Read, never written.</summary>
    public const string ArchiveTimeStampV2 = "1.2.840.113549.1.9.16.2.27";

    /// <summary>mime-type, id-aa-ets-mimeType (EN 319 122-1 §5.2.4.2).</summary>
    public const string MimeType = "0.4.0.1733.2.1";

    /// <summary>archive-time-stamp-v3, id-aa-ets-archiveTimestampV3 (EN 319 122-1 §5.5.3).</summary>
    public const string ArchiveTimeStampV3 = "0.4.0.1733.2.4";

    /// <summary>ats-hash-index-v3, id-aa-ATSHashIndex-v3 (EN 319 122-1 §5.5.2).</summary>
    public const string AtsHashIndexV3 = "0.4.0.19122.1.5";

    /// <summary>id-ri-ocsp-response (RFC 5940 §4.2): an OCSP response inside the <c>crls</c> field.</summary>
    public const string RiOcspResponse = "1.3.6.1.5.5.7.16.2";

    /// <summary>id-spq-ets-uri, the signature policy URI qualifier (EN 319 122-1 §5.2.9.1).</summary>
    public const string SpqUri = "1.2.840.113549.1.9.16.5.1";

    /// <summary>proofOfOrigin commitment type (EN 319 122-1 §5.2.3).</summary>
    public const string ProofOfOrigin = "1.2.840.113549.1.9.16.6.1";

    /// <summary>proofOfReceipt commitment type.</summary>
    public const string ProofOfReceipt = "1.2.840.113549.1.9.16.6.2";

    /// <summary>proofOfDelivery commitment type.</summary>
    public const string ProofOfDelivery = "1.2.840.113549.1.9.16.6.3";

    /// <summary>proofOfSender commitment type.</summary>
    public const string ProofOfSender = "1.2.840.113549.1.9.16.6.4";

    /// <summary>proofOfApproval commitment type.</summary>
    public const string ProofOfApproval = "1.2.840.113549.1.9.16.6.5";

    /// <summary>proofOfCreation commitment type.</summary>
    public const string ProofOfCreation = "1.2.840.113549.1.9.16.6.6";
}
