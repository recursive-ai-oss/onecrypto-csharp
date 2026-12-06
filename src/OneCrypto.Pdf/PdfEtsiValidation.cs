using System.Xml.Linq;
using OnePdf;
using RecursiveAI.OneCrypto.AdES.Pades;
using RecursiveAI.OneCrypto.AdES.Qualification;
using RecursiveAI.OneCrypto.AdES.TrustedLists;
using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Validation;

namespace RecursiveAI.OneCrypto.Pdf;

/// <summary>
/// The ETSI verdict for every signature of a PDF file: the EN 319 102-1 result, the qualification against the Trusted Lists when they were given, and the TS 119 102-2 report.
/// </summary>
public sealed class PdfEtsiReport
{
    internal PdfEtsiReport(IReadOnlyList<SignatureValidationResult> signatures, IReadOnlyList<SignatureQualification?> qualifications, XDocument? report, IReadOnlyList<string> warnings)
    {
        Signatures = signatures;
        Qualifications = qualifications;
        Report = report;
        Warnings = warnings;
    }

    /// <summary>One result per signature, in file order; document time-stamps are evidence for the signatures before them and have no result of their own.</summary>
    public IReadOnlyList<SignatureValidationResult> Signatures { get; }

    /// <summary>The qualification conclusion per signature (same index, ETSI TS 119 615 §4); every entry is null when no Trusted Lists were given.</summary>
    public IReadOnlyList<SignatureQualification?> Qualifications { get; }

    /// <summary>The ETSI TS 119 102-2 validation report, or null when the file has no signature.</summary>
    public XDocument? Report { get; }

    /// <summary>Objects of the document security store that could not be read; they are left out of the evidence.</summary>
    public IReadOnlyList<string> Warnings { get; }

    /// <summary>True when the file has at least one signature and every signature is <see cref="ValidationIndication.TotalPassed"/>.</summary>
    public bool AllPassed => Signatures.Count > 0 && Signatures.All(static s => s.Indication == ValidationIndication.TotalPassed);
}

/// <summary>
/// One call from a <see cref="PdfDocument"/> to the ETSI verdict: OnePDF reads the file, <c>.AdES</c> judges it (ETSI EN 319 142-1 §5 over the EN 319 102-1 process) and qualifies it
/// (TS 119 615). The calls only hand the file over; trust, the policy and the time come from the caller.
/// </summary>
public static class PdfEtsiValidation
{
    /// <summary>
    /// Judges every signature of the file with the EN 319 102-1 process at the time given, with the validation data the file itself carries (certificates, CRLs and OCSP responses of its
    /// document security store, signature and document time-stamps). Nothing is fetched. Revocation that the file does not settle is reported, never assumed good.
    /// </summary>
    /// <param name="document">The document.</param>
    /// <param name="trusted">The trust anchors, for example a dev CA's root or a trust list's service certificates.</param>
    /// <param name="trustedLists">The EU Trusted Lists to qualify the signatures against, or null to skip the qualification.</param>
    /// <param name="policy">Judges every algorithm; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock for the validation time; the system clock when null.</param>
    /// <returns>The results, the qualifications and the TS 119 102-2 report.</returns>
    public static PdfEtsiReport ValidateEtsi(this PdfDocument document, IEnumerable<Certificate> trusted, TrustedListSet? trustedLists = null, CryptoPolicy? policy = null, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(document);
        ArgumentNullException.ThrowIfNull(trusted);
        return Validate(document, trusted, trustedLists, policy, (time ?? TimeProvider.System).GetUtcNow());
    }

    /// <summary>Like <see cref="ValidateEtsi"/> with the validation instant given explicitly.</summary>
    /// <param name="document">The document.</param>
    /// <param name="trusted">The trust anchors.</param>
    /// <param name="validationTime">The instant of validation.</param>
    /// <param name="trustedLists">The EU Trusted Lists, or null to skip the qualification.</param>
    /// <param name="policy">Judges every algorithm; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <returns>The results, the qualifications and the TS 119 102-2 report.</returns>
    public static PdfEtsiReport ValidateEtsiAt(this PdfDocument document, IEnumerable<Certificate> trusted, DateTimeOffset validationTime, TrustedListSet? trustedLists = null, CryptoPolicy? policy = null)
    {
        ArgumentNullException.ThrowIfNull(document);
        ArgumentNullException.ThrowIfNull(trusted);
        return Validate(document, trusted, trustedLists, policy, validationTime);
    }

    /// <summary>The PDF-neutral view of the file's signatures and document time-stamps, for callers that use <see cref="PadesMapper"/> or <see cref="PadesValidator"/> directly.</summary>
    /// <param name="document">The document.</param>
    /// <returns>One view per signature or document time-stamp whose <c>/Contents</c> is not empty, in file order.</returns>
    public static IReadOnlyList<PadesSignatureView> ToPadesViews(this PdfDocument document)
    {
        ArgumentNullException.ThrowIfNull(document);
        return
        [
            .. document.GetSignatures().Where(static s => !s.Contents.IsEmpty).Select(static s => new PadesSignatureView
            {
                FieldName = s.FieldName,
                SubFilter = s.SubFilter ?? string.Empty,
                Contents = s.Contents,
                OpenSignedData = s.OpenSignedData,
                // A document time-stamp covers the signatures that end before its own byte range's second part starts (ISO 32000-2 §12.8.5).
                Position = s.ByteRange is { Count: 4 } r ? r[2] : long.MaxValue,
            }),
        ];
    }

    private static PdfEtsiReport Validate(PdfDocument document, IEnumerable<Certificate> trusted, TrustedListSet? lists, CryptoPolicy? policy, DateTimeOffset at)
    {
        DssStore dss = DssStore.Read(document);
        var certificates = new List<Certificate>(dss.Certificates.Select(static c => c.Value));
        var revocation = new RevocationData { Crls = [.. dss.Crls.Select(static c => c.Value)], OcspResponses = [.. dss.Ocsp.Select(static o => o.Value)] };
        var material = new ValidationMaterial { Certificates = certificates, Revocation = revocation };
        var validationPolicy = new ValidationPolicy
        {
            Name = "PDF",
            TrustSource = new StaticTrustSource("trusted certificates", trusted.Select(TrustAnchor.FromCertificate)),
            Crypto = policy ?? CryptoPolicy.Standard,
            ExtraCertificates = certificates,
        };
        IReadOnlyList<SignatureValidationInput> inputs = PadesMapper.ToInputs(ToPadesViews(document), material);
        SignatureValidationResult[] results = [.. inputs.Select(i => SignatureValidator.Validate(i, validationPolicy, at))];
        SignatureQualification?[] qualifications = [.. results.Select(r => lists is null ? null : Qualifier.Conclude(r, lists))];
        XDocument? report = results.Length == 0 ? null : ValidationReportWriter.Build(results, lists is null ? null : qualifications);
        return new PdfEtsiReport(results, qualifications, report, dss.Warnings);
    }
}
