using System.Collections.Immutable;
using RecursiveAI.OneCrypto.AdES.TrustedLists;
using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Qualification;

/// <summary>What a Trusted List says about a certificate for one purpose (ETSI TS 119 615 §4.4: Qualified, Not qualified, or the list cannot confirm).</summary>
public enum QualificationStatus
{
    /// <summary>The list confirms an EU qualified certificate for the purpose.</summary>
    Qualified,

    /// <summary>The list says the certificate is not a qualified certificate for the purpose (or no listed service issued it).</summary>
    NotQualified,

    /// <summary>The list cannot confirm either: duplicate or inconsistent entries, unsupported criteria, a certificate that disagrees with the list.</summary>
    Indeterminate,
}

/// <summary>The qualified-certificate determination of TS 119 615 §4.4 and the QSCD determination of §4.5 for one certificate at one instant.</summary>
public sealed class CertificateQualification
{
    internal CertificateQualification(Certificate certificate, DateTimeOffset at) { Certificate = certificate; At = at; }

    /// <summary>The certificate judged.</summary>
    public Certificate Certificate { get; }

    /// <summary>The instant the lists were consulted at.</summary>
    public DateTimeOffset At { get; }

    /// <summary>Qualified for electronic signatures (Table 1).</summary>
    public QualificationStatus ForESignature { get; internal set; } = QualificationStatus.NotQualified;

    /// <summary>Qualified for electronic seals (Table 2).</summary>
    public QualificationStatus ForESeal { get; internal set; } = QualificationStatus.NotQualified;

    /// <summary>Qualified for website authentication (Table 3).</summary>
    public QualificationStatus ForWebSiteAuthentication { get; internal set; } = QualificationStatus.NotQualified;

    /// <summary>True when the private key is in a qualified signature or seal creation device, from the list's qualifiers or (when the list is silent) the certificate's QcSSCD statement. False means it is not, or that this cannot be confirmed; <see cref="QscdBasis"/> says which.</summary>
    public bool IsQscd { get; internal set; }

    /// <summary>How the QSCD answer was reached.</summary>
    public string QscdBasis { get; internal set; } = "a QSCD cannot be confirmed: the certificate is not qualified for electronic signatures or electronic seals";

    /// <summary>The issuing service the certificate matched, if any.</summary>
    public TrustService? Service { get; internal set; }

    /// <summary>The service's state at the instant.</summary>
    public TrustServiceState? ServiceState { get; internal set; }

    /// <summary>The provider that runs the service.</summary>
    public TrustServiceProvider? Provider { get; internal set; }

    /// <summary>The territory of the list that names the service.</summary>
    public string Territory { get; internal set; } = string.Empty;

    /// <summary>Findings and sub-status values of TS 119 615 (<c>WARNING_T1_Not_Enough_Info_on_QC_Type</c> and so on) and plain-words notes.</summary>
    public ImmutableArray<string> Notes { get; internal set; } = [];

    /// <summary>True when the certificate is qualified for at least one purpose.</summary>
    public bool IsQualified => ForESignature == QualificationStatus.Qualified || ForESeal == QualificationStatus.Qualified || ForWebSiteAuthentication == QualificationStatus.Qualified;
}

/// <summary>The legal level of a validated signature (ETSI TS 119 615, TS 119 172-4 §C): what the validation and the lists together support.</summary>
public enum SignatureQualificationLevel
{
    /// <summary>The signature did not validate (TOTAL-FAILED or INDETERMINATE); no qualification is claimed.</summary>
    NotValid,

    /// <summary>An advanced electronic signature: the certificate is not qualified for signatures.</summary>
    AdES,

    /// <summary>An advanced signature based on a qualified certificate, the key not in a QSCD.</summary>
    AdESQc,

    /// <summary>A qualified electronic signature: advanced, based on a qualified certificate, key in a QSCD.</summary>
    Qes,

    /// <summary>An advanced electronic seal.</summary>
    AdESeal,

    /// <summary>An advanced seal based on a qualified certificate, the key not in a QSCD.</summary>
    AdESealQc,

    /// <summary>A qualified electronic seal.</summary>
    QeSeal,

    /// <summary>The lists cannot say whether the certificate is qualified.</summary>
    Indeterminate,
}

/// <summary>The qualified status of a validated signature.</summary>
public sealed class SignatureQualification
{
    internal SignatureQualification(SignatureQualificationLevel level, CertificateQualification? certificate, string reason) { Level = level; Certificate = certificate; Reason = reason; }

    /// <summary>The level.</summary>
    public SignatureQualificationLevel Level { get; }

    /// <summary>The certificate determination behind it.</summary>
    public CertificateQualification? Certificate { get; }

    /// <summary>Why, in plain words.</summary>
    public string Reason { get; }

    /// <inheritdoc/>
    public override string ToString() => Level.ToString();
}

/// <summary>Qualification of certificates and signatures against EU Trusted Lists (ETSI TS 119 615 §4.3 to §4.5). Pure functions over the lists and an explicit instant.</summary>
public static class Qualifier
{
    private static readonly DateTimeOffset EidasStart = new(2016, 6, 30, 22, 0, 0, TimeSpan.Zero);

    // The qualifiers of TS 119 612 §5.5.9.2.3 that have no public constant: the legal-person one, and the SSCD ones of Directive 1999/93/EC.
    private const string Ext = "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/";
    private const string QcForLegalPerson = Ext + "QCForLegalPerson";
    private const string QcWithSscd = Ext + "QCWithSSCD";
    private const string QcNoSscd = Ext + "QCNoSSCD";
    private const string QcSscdStatusAsInCert = Ext + "QCSSCDStatusAsInCert";

    /// <summary>Concludes the qualified status of a validated signature. The certificate is judged at the signature's earliest proven time (or the validation time when none is proven), as TS 119 615 asks for the time of the signature.</summary>
    /// <param name="result">The validation result.</param>
    /// <param name="lists">The Trusted Lists.</param>
    public static SignatureQualification Conclude(SignatureValidationResult result, TrustedListSet lists)
    {
        ArgumentNullException.ThrowIfNull(result);
        ArgumentNullException.ThrowIfNull(lists);
        if (!result.IsValid || result.SigningCertificate is null)
        {
            return new SignatureQualification(SignatureQualificationLevel.NotValid, null, "The signature is " + result + "; qualification applies only to valid signatures.");
        }

        DateTimeOffset at = result.SignatureProofOfExistence ?? result.ValidationTime;
        CertificateQualification q = Determine(result.SigningCertificate, lists, at, result.ValidationTime);
        if (q.ForESignature == QualificationStatus.Qualified)
        {
            return q.IsQscd
                ? new SignatureQualification(SignatureQualificationLevel.Qes, q, "Qualified certificate for electronic signatures with the key in a QSCD.")
                : new SignatureQualification(SignatureQualificationLevel.AdESQc, q, "Qualified certificate for electronic signatures; the key is not confirmed to be in a QSCD.");
        }

        if (q.ForESeal == QualificationStatus.Qualified)
        {
            return q.IsQscd
                ? new SignatureQualification(SignatureQualificationLevel.QeSeal, q, "Qualified certificate for electronic seals with the key in a QSCD.")
                : new SignatureQualification(SignatureQualificationLevel.AdESealQc, q, "Qualified certificate for electronic seals; the key is not confirmed to be in a QSCD.");
        }

        if (q.ForESignature == QualificationStatus.Indeterminate || q.ForESeal == QualificationStatus.Indeterminate)
        {
            return new SignatureQualification(SignatureQualificationLevel.Indeterminate, q, "The Trusted Lists cannot confirm whether the certificate is qualified.");
        }

        bool seal = q.Certificate.Extensions.TryGet(out QcStatements? qc) && qc is not null && qc.Types.Contains(QcStatements.QcTypeEseal);
        return new SignatureQualification(seal ? SignatureQualificationLevel.AdESeal : SignatureQualificationLevel.AdES, q, "The certificate is not a qualified certificate according to the Trusted Lists.");
    }

    /// <summary>Determines whether a certificate was a qualified certificate at <paramref name="at"/> and whether its key was in a QSCD.</summary>
    /// <param name="certificate">The end-entity certificate.</param>
    /// <param name="lists">The Trusted Lists.</param>
    /// <param name="at">The instant: the time of the signature.</param>
    public static CertificateQualification Determine(Certificate certificate, TrustedListSet lists, DateTimeOffset at) => Determine(certificate, lists, at, at);

    private static CertificateQualification Determine(Certificate certificate, TrustedListSet lists, DateTimeOffset at, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        ArgumentNullException.ThrowIfNull(lists);
        var q = new CertificateQualification(certificate, at);
        var notes = new List<string>();

        // PRO-4.1.4-13: nothing can be concluded from an expired list of lists.
        if (lists.IsExpiredAt(now) || (lists.LoadedAt is { } loaded && lists.IsExpiredAt(loaded)))
        {
            q.ForESignature = q.ForESeal = q.ForWebSiteAuthentication = QualificationStatus.Indeterminate;
            q.Notes = ["LOTL_NEXTUPDATE_PASSED"];
            return q;
        }

        // §4.3: the services of type CA/QC whose identity names the issuer of the certificate, with the state in force at the instant.
        var matches = new List<(string Territory, TrustServiceProvider Provider, TrustService Service, TrustServiceState State)>();
        foreach (var (territory, provider, service) in lists.FindServices(certificate))
        {
            TrustServiceState? s = service.StateAt(at);
            if (s is { ServiceType: TrustedListUris.CaQc })
            {
                matches.Add((territory, provider, service, s));
            }
        }

        if (matches.Count == 0)
        {
            notes.Add("No_confirmation_found_in_EUMSTL");
            q.Notes = [.. notes];
            return q;
        }

        var (terr, prov, svc, state) = matches[0];
        q.Territory = terr;
        q.Provider = prov;
        q.Service = svc;
        q.ServiceState = state;
        // PRO-4.2.4-10: an expired member state list is still used, with a warning.
        DateTimeOffset judged = lists.LoadedAt ?? now;
        if (lists.UsedLists.Any(l => l.Territory == terr && l.NextUpdate is { } due && due < judged))
        {
            notes.Add("WARNING_EUTL_NEXTUPDATE_PASSED");
        }

        if (matches.Select(static m => m.Provider.Name).Distinct(StringComparer.Ordinal).Count() > 1)
        {
            notes.Add("ERROR_TSP_CONFLICT");
            q.ForESignature = q.ForESeal = q.ForWebSiteAuthentication = QualificationStatus.Indeterminate;
            q.Notes = [.. notes];
            return q;
        }

        // §4.4.4 PRO-4.4.4-06: the issuer's organizationName must be the provider's name or trade name.
        string? org = certificate.Issuer.Rdns.SelectMany(static r => r.Attributes).FirstOrDefault(static a => a.Type == "2.5.4.10")?.Text;
        if (org is not null && !matches.Any(m => NameMatches(org, m.Provider)))
        {
            notes.Add("ERROR_TSP_NAME_INCONSISTENCY_BETWEEN_CERT_AND_TL");
            q.ForESignature = q.ForESeal = q.ForWebSiteAuthentication = QualificationStatus.Indeterminate;
            q.Notes = [.. notes];
            return q;
        }

        if (matches.Count > 1 && matches.Select(static m => m.State.Status).Distinct().Count() > 1)
        {
            notes.Add("ERROR_TL-SERVICE-ENTRY-SDI_DUPLICATION_STATUS_CONFLICT");
            q.ForESignature = q.ForESeal = q.ForWebSiteAuthentication = QualificationStatus.Indeterminate;
            q.Notes = [.. notes];
            return q;
        }

        // TS 119 615 PRO-4.4.4-07: the eIDAS rules need both the date and the certificate's notBefore on or after 2016-06-30T22:00:00Z.
        bool eidas = at >= EidasStart && certificate.NotBefore >= EidasStart;
        if (!eidas)
        {
            notes.Add("The instant or the certificate predates 2016-06-30; the rules of Directive 1999/93/EC (Table 5) are applied as the eIDAS tables with the pre-eIDAS statuses.");
        }

        _ = certificate.Extensions.TryGet(out QcStatements? qc);
        bool compliance = qc?.IsQualified ?? false;
        HashSet<int> types = [.. (qc?.Types ?? []).Select(static t => t switch { QcStatements.QcTypeEsign => 1, QcStatements.QcTypeEseal => 2, QcStatements.QcTypeWeb => 3, _ => 0 })];
        types.Remove(0);
        if (types.Count > 1)
        {
            notes.Add("WARNING_CERT_Inconsistency_in_QcType_qualifiers_Non-compliance_with_EN319412-5");
        }

        q.ForESignature = Table(matches.Select(static m => m.State).ToList(), TrustedListUris.ForESignatures, TrustedListUris.QcForESig, 1, compliance, types, certificate, eidas, notes);
        // PRO-4.4.4-33 a and b: before 2016-07-01, or for a certificate issued before it, there is no qualified seal or website certificate.
        q.ForESeal = !eidas ? QualificationStatus.NotQualified : Table(matches.Select(static m => m.State).ToList(), TrustedListUris.ForESeals, TrustedListUris.QcForESeal, 2, compliance, types, certificate, eidas, notes);
        q.ForWebSiteAuthentication = !eidas ? QualificationStatus.NotQualified : Table(matches.Select(static m => m.State).ToList(), TrustedListUris.ForWebSiteAuthentication, TrustedListUris.QcForWsa, 3, compliance, types, certificate, eidas, notes);

        // §4.5 QSCD determination.
        if (q.ForESignature == QualificationStatus.Qualified || q.ForESeal == QualificationStatus.Qualified)
        {
            // PRO-4.5.4-04: the qualifiers of the services for the purposes confirmed. Under the Directive rules (PRO-4.4.4-33 g) every service entry counts.
            List<TrustServiceState> states = [.. matches.Select(static m => m.State).Where(s => !eidas
                || (q.ForESignature == QualificationStatus.Qualified && Serves(s, TrustedListUris.ForESignatures))
                || (q.ForESeal == QualificationStatus.Qualified && Serves(s, TrustedListUris.ForESeals)))];
            (q.IsQscd, q.QscdBasis) = Qscd(states, qc, certificate, at < EidasStart, notes);
        }
        else if (q.IsQualified)
        {
            // TS 119 615 PRO-4.5.4-05: without a qualified status for signatures or seals the QSCD answer is indeterminate.
            notes.Add("The certificate is not qualified for electronic signatures or electronic seals, so the list cannot confirm a QSCD.");
        }

        q.Notes = [.. notes.Distinct()];
        return q;
    }

    private static bool NameMatches(string org, TrustServiceProvider p) =>
        string.Equals(org.Trim(), p.Name.Trim(), StringComparison.OrdinalIgnoreCase) || p.TradeNames.Any(t => string.Equals(org.Trim(), t.Trim(), StringComparison.OrdinalIgnoreCase));

    // A service that names no purpose is one for electronic signatures (TS 119 612 §5.5.9.4).
    private static bool Serves(TrustServiceState s, string asi) =>
        s.AdditionalServiceInformation.Contains(asi) || (s.AdditionalServiceInformation.Length == 0 && asi == TrustedListUris.ForESignatures);

    private static bool IsKnown(string qualifier) => qualifier is QcForLegalPerson or QcWithSscd or QcNoSscd or QcSscdStatusAsInCert or TrustedListUris.QcWithQscd or TrustedListUris.QcNoQscd
        or TrustedListUris.QcQscdStatusAsInCert or TrustedListUris.QcQscdManagedOnBehalf or TrustedListUris.QcForESig or TrustedListUris.QcForESeal or TrustedListUris.QcForWsa
        or TrustedListUris.NotQualified or TrustedListUris.QcStatement;

    // Tables 1 to 3 of TS 119 615 §4.4.4: row from QcCompliance and QcType, column from the qualifiers that apply to the certificate.
    private static QualificationStatus Table(List<TrustServiceState> states, string asi, string ownQualifier, int ownType, bool compliance, HashSet<int> types, Certificate cert, bool eidas, List<string> notes)
    {
        List<TrustServiceState> forPurpose = [.. states.Where(s => Serves(s, asi))];
        if (forPurpose.Count == 0 || forPurpose.Any(static s => s.Status == TrustedListUris.Withdrawn) || forPurpose.All(static s => !s.IsGranted))
        {
            return QualificationStatus.NotQualified;
        }

        if (forPurpose.Any(static s => !s.IsGranted && s.Status != TrustedListUris.Withdrawn))
        {
            notes.Add("ERROR_Service_Status_Non-compliance_with_TS119612");
            return QualificationStatus.Indeterminate;
        }

        var applying = new HashSet<string>(StringComparer.Ordinal);
        // PRO-4.4.4-12 and the NotQualified column: an element that could change a Qualified answer, had it been applied.
        bool undecided = false;
        // PRO-4.4.4-12: the qualifiers that leave this purpose undecided. QCForLegalPerson does so for signatures only (a.7), and only under the
        // eIDAS rules: the clause for earlier dates, PRO-4.4.4-33 h.2, does not name it.
        List<string> others = [.. new[] { TrustedListUris.QcForESig, TrustedListUris.QcForESeal, TrustedListUris.QcForWsa }.Where(o => o != ownQualifier)];
        if (ownQualifier == TrustedListUris.QcForESig && eidas)
        {
            others.Add(QcForLegalPerson);
        }

        foreach (QualificationElement e in forPurpose.SelectMany(static s => s.Qualifications))
        {
            switch (Matches(e.Criteria, cert))
            {
                case true:
                    applying.UnionWith(e.Qualifiers);
                    if (!e.Qualifiers.All(IsKnown))
                    {
                        notes.Add("WARNING_Unknown_qualifiers: a qualifier this library does not know was ignored.");
                    }

                    break;
                case null:
                    notes.Add("A qualification element has criteria this library does not evaluate and was not applied.");
                    undecided |= e.Qualifiers.Any(u => u == TrustedListUris.NotQualified || others.Contains(u));
                    break;
            }
        }

        // PRO-4.4.4-12: one of those qualifiers, or NotQualified with QCStatement, means the list cannot confirm.
        if (others.Any(applying.Contains) || (applying.Contains(TrustedListUris.NotQualified) && applying.Contains(TrustedListUris.QcStatement)))
        {
            notes.Add("WARNING_TL_Inconsistency_in_applying_qualifiers");
            return QualificationStatus.Indeterminate;
        }

        bool notQ = applying.Contains(TrustedListUris.NotQualified);
        bool stmt = applying.Contains(TrustedListUris.QcStatement);
        bool own = applying.Contains(ownQualifier);

        // A qualified certificate with no QcType is a signature certificate (EN 319 412-5 §4.2.3), so for rows it counts as type 1.
        HashSet<int> t = compliance && types.Count == 0 ? [1] : types;
        bool hasOwn = t.Contains(ownType);
        bool unique = t.Count == 1 && hasOwn;
        bool mixed = hasOwn && t.Count > 1;
        const QualificationStatus Q = QualificationStatus.Qualified, N = QualificationStatus.NotQualified, I = QualificationStatus.Indeterminate;

        // Columns: 0 none of the qualifiers, 1 NotQualified, 2 QCStatement alone, 3 own qualifier alone, 4 QCStatement and own qualifier.
        int col = notQ ? 1 : stmt && own ? 4 : own ? 3 : stmt ? 2 : 0;
        QualificationStatus answer = Cell();
        if (answer == Q && undecided)
        {
            notes.Add("An element that was not applied carries NotQualified or another qualifier that would leave the answer open, so the list cannot confirm that the certificate is qualified.");
            return I;
        }

        return answer;

        QualificationStatus Cell()
        {
            switch (col)
            {
                case 1:
                    return N;
                case 3:
                    return compliance ? Q : N;
                case 4:
                    return Q;
                default:
                    if (compliance)
                    {
                        return unique ? Q : mixed ? I : N;
                    }

                    if (col == 0)
                    {
                        return N;
                    }

                    // QCStatement alone, no QcCompliance: only an unambiguous QcType of this purpose confirms it.
                    if (t.Count == 0 || mixed)
                    {
                        if (t.Count == 0)
                        {
                            notes.Add("WARNING_Not_Enough_Info_on_QC_Type");
                        }

                        return I;
                    }

                    return unique ? Q : N;
            }
        }
    }

    // Null when the answer depends on a criterion this library does not evaluate: such a criterion is neither met nor unmet, so it decides nothing that the others do not.
    private static bool? Matches(QualificationCriteria c, Certificate cert)
    {
        var results = new List<bool?>();
        if (c.HasUnsupportedCriteria)
        {
            results.Add(null);
        }

        if (c.KeyUsage.Length > 0)
        {
            // TS 119 612 §5.5.9.2.2.1: the assertion needs the keyUsage extension, also when every bit it lists is "false".
            bool all = cert.KeyUsage is not null;
            KeyUsages have = cert.KeyUsage?.Usages ?? KeyUsages.None;
            foreach (var bit in c.KeyUsage)
            {
                KeyUsages flag = KeyUsageByName(bit.Key);
                bool set = flag != KeyUsages.None && (have & flag) != 0;
                if (set != bit.Value)
                {
                    all = false;
                }
            }

            results.Add(all);
        }

        if (c.PolicySets.Length > 0)
        {
            IReadOnlyList<PolicyInformation> asserted = cert.Extensions.TryGet(out CertificatePolicies? cp) && cp is not null ? cp.Policies : [];
            results.Add(c.PolicySets.All(p => asserted.Any(a => a.PolicyId == p)));
        }

        if (c.SubjectAttributes.Length > 0)
        {
            // TS 119 612 §5.5.9.2.2.3 2): every identifier names an attribute the subject name has.
            HashSet<string> have = [.. cert.Subject.Rdns.SelectMany(static r => r.Attributes).Select(static a => a.Type)];
            results.Add(c.SubjectAttributes.All(have.Contains));
        }

        if (c.KeyPurposes.Length > 0)
        {
            // TS 119 612 §5.5.9.2.2.3 1): the extension is present and holds every purpose listed.
            results.Add(cert.Extensions.TryGet(out ExtendedKeyUsage? eku) && eku is not null && c.KeyPurposes.All(p => eku.Purposes.Contains(p)));
        }

        foreach (QualificationCriteria n in c.Nested)
        {
            results.Add(Matches(n, cert));
        }

        if (results.Count == 0)
        {
            return true;
        }

        // The value that settles the list whatever the unevaluated criteria would say.
        bool settling = c.Assertion != CriteriaAssertion.All;
        if (results.Contains(settling))
        {
            return c.Assertion == CriteriaAssertion.AtLeastOne;
        }

        return results.Contains(null) ? null : c.Assertion != CriteriaAssertion.AtLeastOne;
    }

    private static KeyUsages KeyUsageByName(string name) => name switch
    {
        "digitalSignature" => KeyUsages.DigitalSignature,
        "nonRepudiation" or "contentCommitment" => KeyUsages.NonRepudiation,
        "keyEncipherment" => KeyUsages.KeyEncipherment,
        "dataEncipherment" => KeyUsages.DataEncipherment,
        "keyAgreement" => KeyUsages.KeyAgreement,
        "keyCertSign" => KeyUsages.KeyCertSign,
        "crlSign" => KeyUsages.CrlSign,
        "encipherOnly" => KeyUsages.EncipherOnly,
        "decipherOnly" => KeyUsages.DecipherOnly,
        _ => KeyUsages.None,
    };

    // §4.5: the list's qualifiers decide; where it is silent the certificate's own QcSSCD statement is used and the note says so. Before
    // 2016-07-01 the SSCD qualifiers are the list's word (PRO-4.5.4-03), from then on the QSCD ones (PRO-4.5.4-04).
    private static (bool Qscd, string Basis) Qscd(List<TrustServiceState> states, QcStatements? qc, Certificate cert, bool beforeEidas, List<string> notes)
    {
        var applying = new HashSet<string>(StringComparer.Ordinal);
        bool noQscdUndecided = false;
        bool unknownCritical = false;
        string no = beforeEidas ? QcNoSscd : TrustedListUris.QcNoQscd;
        foreach (QualificationElement e in states.SelectMany(static s => s.Qualifications))
        {
            switch (Matches(e.Criteria, cert))
            {
                case true:
                    applying.UnionWith(e.Qualifiers);
                    // PRO-4.5.4-04 b: an unknown qualifier is a warning, or a failure when its extension is critical.
                    if (!e.Qualifiers.All(IsKnown))
                    {
                        unknownCritical |= e.IsCritical;
                        notes.Add(e.IsCritical ? "ERROR_Unknown_critical_qualifiers_for_QSCD_status" : "WARNING_Unknown_qualifiers_for_QSCD_status");
                    }

                    break;
                case null:
                    noQscdUndecided |= e.Qualifiers.Contains(no);
                    break;
            }
        }

        if (unknownCritical)
        {
            return (false, "a QSCD cannot be confirmed: a critical qualification extension has a qualifier this library does not know");
        }

        bool withQscd = applying.Contains(beforeEidas ? QcWithSscd : TrustedListUris.QcWithQscd);
        bool noQscd = applying.Contains(no);
        bool managed = !beforeEidas && applying.Contains(TrustedListUris.QcQscdManagedOnBehalf);
        bool asInCert = applying.Contains(beforeEidas ? QcSscdStatusAsInCert : TrustedListUris.QcQscdStatusAsInCert);
        bool certSays = qc?.StatesQscd ?? false;
        // PRO-4.5.4-04(c) 1 and 2: from 2016-07-01 an SSCD qualifier without its QSCD counterpart contradicts the list.
        bool sscdAlone = !beforeEidas && ((applying.Contains(QcWithSscd) && !withQscd) || (applying.Contains(QcNoSscd) && !noQscd));
        if (sscdAlone || (withQscd && noQscd) || (asInCert && (withQscd || noQscd || managed)))
        {
            notes.Add("WARNING_TL_Inconsistency_in_QSCD_qualifiers");
            return (false, "the list gives conflicting QSCD qualifiers");
        }

        if (noQscd)
        {
            return (false, "the list says the key is not in a QSCD (QCNoQSCD)");
        }

        // A yes would rest on the element that was not applied not being meant for this certificate.
        if (noQscdUndecided && (withQscd || managed || certSays))
        {
            return (false, "a QSCD cannot be confirmed: an element with criteria this library does not evaluate carries QCNoQSCD");
        }

        if (withQscd)
        {
            return (true, "the list says the key is in a QSCD (QCWithQSCD)");
        }

        if (managed)
        {
            return (true, "the list says the QSCD is managed on behalf of the signatory (QCQSCDManagedOnBehalf)");
        }

        if (asInCert)
        {
            return certSays ? (true, "the list defers to the certificate, whose QcSSCD statement is present") : (false, "the list defers to the certificate, which has no QcSSCD statement");
        }

        if (certSays)
        {
            notes.Add("WARNING_QSCD_status_taken_from_the_certificate");
            return (true, "the list is silent; the certificate's QcSSCD statement is used");
        }

        return (false, "neither the list nor the certificate states a QSCD");
    }
}
