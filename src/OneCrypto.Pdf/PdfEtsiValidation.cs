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
    /// <remarks>
    /// What was added to the file after each signature is checked by OnePDF (ISO 32000-2 §12.8), with <paramref name="trusted"/> as its anchors. A change it does not permit gives
    /// TOTAL-FAILED / HASH_FAILURE; a change it could not check gives INDETERMINATE / SIG_CONSTRAINTS_FAILURE (EN 319 102-1 §5.2.8). The standard names no sub-indication for a
    /// later change, so both choices are this library's. A later visible signature counts only if its signer leads to a root certificate among the trust anchors, and never if it is EdDSA or ML-DSA. The reason is in the result's constraints (<c>PdfChangesAfterSigning</c>) and in the report.
    /// </remarks>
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
    /// <returns>One view per signature or document time-stamp, in file order; a signature with an empty <c>/Contents</c> does not pass.</returns>
    /// <remarks>
    /// The views carry OnePDF's check of what was added after each signature (see <see cref="ValidateEtsi"/>). <see cref="PadesValidator"/> makes it with the trust anchors of the
    /// policy you give it; <see cref="PadesMapper"/> has none, so there a later visible signature is not counted and the earlier one does not pass. Views rebuilt by the caller from
    /// these lose the check, and their results warn that later changes were not checked.
    /// </remarks>
    public static IReadOnlyList<PadesSignatureView> ToPadesViews(this PdfDocument document)
    {
        ArgumentNullException.ThrowIfNull(document);
        return Views(document, DssStore.Read(document));
    }

    private static IReadOnlyList<PadesSignatureView> Views(PdfDocument document, DssStore dss)
    {
        // Certificates of the file help to build a path; only the caller's anchors end one.
        Certificate[] stored = [.. dss.Certificates.Select(static c => c.Value)];
        return
        [
            .. document.GetSignatures().Select(s => new PadesSignatureView
            {
                FieldName = s.FieldName,
                OwnMaterial = dss.VriFor(s.Contents.ToArray()) is { } vri ? Material(vri) : null,
                SubFilter = s.SubFilter ?? string.Empty,
                Contents = s.Contents,
                OpenSignedData = s.OpenSignedData,
                // A document time-stamp covers the signatures that end before its own byte range's second part starts (ISO 32000-2 §12.8.5).
                Position = s.ByteRange is { Count: 4 } r ? r[2] : long.MaxValue,
                CheckChanges = trust =>
                {
                    var onePdf = new PdfSignatureVerifyOptions
                    {
                        TrustAnchors = PdfChanges.ToX509(trust.Anchors),
                        ExtraCertificates = PdfChanges.ToX509(stored.Concat(trust.Intermediates)),
                        ValidationTime = trust.At,
                    };
                    return PdfChanges.Check(s, onePdf);
                },
            }),
        ];
    }

    private static ValidationMaterial Material(DssStore store) => new()
    {
        Certificates = [.. store.Certificates.Select(static c => c.Value)],
        Revocation = new RevocationData { Crls = [.. store.Crls.Select(static c => c.Value)], OcspResponses = [.. store.Ocsp.Select(static o => o.Value)] },
    };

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
        SignatureValidationResult[] results = PadesValidator.Validate(Views(document, dss), material, validationPolicy, at);
        SignatureQualification?[] qualifications = [.. results.Select(r => lists is null ? null : Qualifier.Conclude(r, lists))];
        XDocument? report = results.Length == 0 ? null : ValidationReportWriter.Build(results, lists is null ? null : qualifications);
        if (report is not null)
        {
            AddChangeReasons(report, results);
        }

        return new PdfEtsiReport(results, qualifications, report, dss.Warnings);
    }

    // TS 119 102-2 gives the status of a signature a place for further data (AssociatedValidationReportData), so the reason travels with the indication.
    private static void AddChangeReasons(XDocument report, SignatureValidationResult[] results)
    {
        XElement root = report.Root!;
        XNamespace vr = root.Name.Namespace;
        XElement[] reports = [.. root.Elements(vr + "SignatureValidationReport")];
        for (int i = 0; i < results.Length; i++)
        {
            if (results[i].Constraints.FirstOrDefault(static c => c.Name == PadesChanges.ConstraintName) is not { } change)
            {
                continue;
            }

            reports[i].Element(vr + "SignatureValidationStatus")!.Add(new XElement(vr + "AssociatedValidationReportData",
                new XElement(vr + "AdditionalValidationReportData",
                    new XElement(vr + "ReportData",
                        new XElement(vr + "Type", "urn:recursiveai:onecrypto:reportdata:pdf-changes-after-signing"),
                        new XElement(vr + "Value", change.Reason)))));
        }
    }
}
