using System.Globalization;
using System.Xml;
using System.Xml.Linq;
using RecursiveAI.OneCrypto.AdES.Qualification;

namespace RecursiveAI.OneCrypto.AdES.Validation;

/// <summary>Writes the ETSI TS 119 102-2 V1.4.1 validation report (an XML document in the <c>http://uri.etsi.org/19102/v1.4.1#</c> namespace) for validated signatures.</summary>
/// <remarks>
/// One <c>SignatureValidationReport</c> is written per result. Certificates and time-stamp authorities that the report refers to
/// are listed once in <c>SignatureValidationObjects</c> and referred to by <c>VOReference</c> (TS 119 102-2 §5.2.4, §5.2.8).
/// The report is unsigned: <c>ds:Signature</c> is the caller's to add if the report must be authenticated.
/// </remarks>
public static class ValidationReportWriter
{
    /// <summary>The report namespace.</summary>
    public const string Namespace = "http://uri.etsi.org/19102/v1.4.1#";

    private static readonly XNamespace Vr = Namespace;

    /// <summary>Builds the report for one or more validated signatures.</summary>
    /// <param name="results">The validation results; at least one.</param>
    /// <param name="qualifications">The qualification conclusion per result (same index), or null for none. Entries may be null.</param>
    /// <returns>The report document.</returns>
    /// <exception cref="ArgumentException"><paramref name="results"/> is empty.</exception>
    public static XDocument Build(IReadOnlyList<SignatureValidationResult> results, IReadOnlyList<SignatureQualification?>? qualifications = null)
    {
        ArgumentNullException.ThrowIfNull(results);
        if (results.Count == 0)
        {
            throw new ArgumentException("A validation report needs at least one signature.", nameof(results));
        }

        var objects = new ObjectList();
        var root = new XElement(Vr + "ValidationReport");
        for (int i = 0; i < results.Count; i++)
        {
            SignatureQualification? q = qualifications is not null && i < qualifications.Count ? qualifications[i] : null;
            root.Add(Report(results[i], q, i + 1, objects));
        }

        if (objects.Elements.Count > 0)
        {
            root.Add(new XElement(Vr + "SignatureValidationObjects", objects.Elements));
        }

        return new XDocument(new XDeclaration("1.0", "utf-8", null), root);
    }

    /// <summary>Builds the report for one signature and serialises it as UTF-8.</summary>
    /// <param name="result">The validation result.</param>
    /// <param name="qualification">The qualification conclusion, or null.</param>
    /// <returns>The report's octets.</returns>
    public static byte[] Write(SignatureValidationResult result, SignatureQualification? qualification = null)
    {
        ArgumentNullException.ThrowIfNull(result);
        XDocument doc = Build([result], [qualification]);
        using var ms = new MemoryStream();
        var settings = new XmlWriterSettings { Indent = true, Encoding = new System.Text.UTF8Encoding(false) };
        using (var w = XmlWriter.Create(ms, settings))
        {
            doc.Save(w);
        }

        return ms.ToArray();
    }

    /// <summary>The URI of a main indication (TS 119 102-2 Table 4): <c>urn:etsi:019102:mainindication:total-passed</c> and so on.</summary>
    /// <param name="indication">The indication.</param>
    /// <returns>The URI.</returns>
    public static string MainIndicationUri(ValidationIndication indication) => indication switch
    {
        ValidationIndication.TotalPassed => "urn:etsi:019102:mainindication:total-passed",
        ValidationIndication.TotalFailed => "urn:etsi:019102:mainindication:total-failed",
        _ => "urn:etsi:019102:mainindication:indeterminate",
    };

    /// <summary>The URI of a sub-indication (TS 119 102-2 Table 5): <c>urn:etsi:019102:subindication:REVOKED</c> and so on.</summary>
    /// <param name="sub">The sub-indication; must not be <see cref="ValidationSubIndication.None"/>.</param>
    /// <returns>The URI.</returns>
    public static string SubIndicationUri(ValidationSubIndication sub) => "urn:etsi:019102:subindication:" + Indications.Name(sub);

    private static XElement Report(SignatureValidationResult r, SignatureQualification? q, int number, ObjectList objects)
    {
        var report = new XElement(Vr + "SignatureValidationReport");
        string sigId = "S" + number.ToString(CultureInfo.InvariantCulture);
        report.Add(new XElement(Vr + "SignatureIdentifier",
            new XAttribute("id", sigId),
            new XElement(Vr + "HashOnly", "false"),
            new XElement(Vr + "DocHashOnly", "false")));

        // TS 119 102-2 §5.1.3: every constraint the process applied, with its own status.
        var constraints = new XElement(Vr + "ValidationConstraintsEvaluationReport");
        foreach (BuildingBlockResult b in r.BuildingBlocks)
        {
            constraints.Add(Constraint("urn:etsi:019102:buildingblock:" + b.Name, b.Indication, b.SubIndication));
        }

        foreach (ConstraintResult c in r.Constraints)
        {
            constraints.Add(Constraint("urn:etsi:019102:constraint:" + c.Name, c.Status, ValidationSubIndication.None));
        }

        if (constraints.HasElements)
        {
            report.Add(constraints);
        }

        // TS 119 102-2 §5.2.3: the validation time and the best proof of existence of the signature.
        DateTimeOffset best = r.SignatureProofOfExistence ?? r.ControlTime;
        bool timestamped = r.TimeStamps.Any(t => t.IsValid && t.Kind is TimeStampKind.Signature or TimeStampKind.Archive);
        report.Add(new XElement(Vr + "ValidationTimeInfo",
            new XElement(Vr + "ValidationTime", Time(r.ValidationTime)),
            new XElement(Vr + "BestSignatureTime",
                new XElement(Vr + "POETime", Time(best)),
                new XElement(Vr + "TypeOfProof", timestamped ? "urn:etsi:019102:poetype:validation" : "urn:etsi:019102:poetype:policy"))));

        if (r.SigningCertificate is not null)
        {
            string id = objects.Certificate(r.SigningCertificate);
            report.Add(new XElement(Vr + "SignerInformation",
                new XElement(Vr + "SignerCertificate", new XAttribute("VOReference", id)),
                new XElement(Vr + "Signer", r.SigningCertificate.Subject.ToString())));
        }

        if (q is not null)
        {
            report.Add(new XElement(Vr + "SignatureQuality",
                new XElement(Vr + "SignatureQualityInformation", QualityUri(q.Level))));
        }

        report.Add(new XElement(Vr + "SignatureValidationProcess",
            new XElement(Vr + "SignatureValidationProcessID", ProcessUri(r.Process))));

        foreach (TimeStampResult t in r.TimeStamps)
        {
            if (t.Authority is not null)
            {
                objects.Certificate(t.Authority);
            }
        }

        var status = new XElement(Vr + "SignatureValidationStatus", new XElement(Vr + "MainIndication", MainIndicationUri(r.Indication)));
        if (r.SubIndication != ValidationSubIndication.None && r.Indication != ValidationIndication.TotalPassed)
        {
            status.Add(new XElement(Vr + "SubIndication", SubIndicationUri(r.SubIndication)));
        }

        report.Add(status);
        return report;
    }

    private static XElement Constraint(string id, ValidationIndication indication, ValidationSubIndication sub)
    {
        var status = new XElement(Vr + "ValidationStatus", new XElement(Vr + "MainIndication", MainIndicationUri(indication)));
        if (sub != ValidationSubIndication.None)
        {
            status.Add(new XElement(Vr + "SubIndication", SubIndicationUri(sub)));
        }

        return new XElement(Vr + "ValidationConstraint",
            new XElement(Vr + "ValidationConstraintIdentifier", id),
            new XElement(Vr + "ConstraintStatus", new XElement(Vr + "Status", "urn:etsi:019102:constraintStatus:applied")),
            status);
    }

    private static string ProcessUri(ValidationProcess p) => p switch
    {
        ValidationProcess.Basic => "urn:etsi:019102:validationprocess:Basic",
        ValidationProcess.WithTime => "urn:etsi:019102:validationprocess:LTVM",
        ValidationProcess.Auto => "urn:etsi:019102:validationprocess:Basic",
        _ => "urn:etsi:019102:validationprocess:LTA",
    };

    // TS 119 102-2 has no fixed list for signature quality (it is policy-defined); these names are ours and say what they mean.
    private static string QualityUri(SignatureQualificationLevel l) => "urn:onecrypto:signature-qualification:" + l;

    private static string Time(DateTimeOffset t) => t.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

    private sealed class ObjectList
    {
        private readonly Dictionary<string, string> _ids = new(StringComparer.Ordinal);

        public List<XElement> Elements { get; } = [];

        public string Certificate(Certificate c)
        {
            string key = Convert.ToHexString(c.Encoded.Span);
            if (_ids.TryGetValue(key, out string? id))
            {
                return id;
            }

            id = "C" + (_ids.Count + 1).ToString(CultureInfo.InvariantCulture);
            _ids[key] = id;
            Elements.Add(new XElement(Vr + "ValidationObject",
                new XAttribute("id", id),
                new XElement(Vr + "ObjectType", "urn:etsi:019102:validationObject:certificate"),
                new XElement(Vr + "ValidationObjectRepresentation", new XElement(Vr + "base64", Convert.ToBase64String(c.Encoded.Span)))));
            return id;
        }
    }
}
