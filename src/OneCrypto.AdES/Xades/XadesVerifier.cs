using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Tsp;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.Wire.Cms;
using RecursiveAI.OneCrypto.Wire.Xml;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Xades;

/// <summary>What the caller supplies to verify XAdES. Nothing in the document chooses the key or the trust.</summary>
public sealed class XadesVerifyOptions
{
    /// <summary>The moment the policy and the validity of certificates are judged at, when no time-stamp proves an earlier time. Required: there is no wall-clock default.</summary>
    public required DateTimeOffset ReferenceTime { get; init; }

    /// <summary>The algorithm policy. Default <see cref="CryptoPolicy.Standard"/>.</summary>
    public CryptoPolicy Policy { get; init; } = CryptoPolicy.Standard;

    /// <summary>Trust anchors for the signer and for the time-stamp authorities. Without any, the cryptography is checked and the status is Indeterminate.</summary>
    public IReadOnlyList<TrustAnchor> TrustAnchors { get; init; } = [];

    /// <summary>Further certificates to use for building paths and as signer candidates, besides those in KeyInfo and CertificateValues.</summary>
    public IReadOnlyList<Certificate> Certificates { get; init; } = [];

    /// <summary>Resolves detached references (see <see cref="XmlReferenceResolver"/>).</summary>
    public XmlReferenceResolver? Resolver { get; init; }

    /// <summary>CRLs and OCSP responses the caller holds, added to those in the signature.</summary>
    public RevocationData? Revocation { get; init; }

    /// <summary>Which certificates need revocation data for the status to be Valid. Default the signer's; with none supplied the status is Indeterminate, never Valid.</summary>
    public RevocationScope RevocationRequired { get; init; } = RevocationScope.EndEntity;

    /// <summary>Nodes the application relies on; each must lie under a node the signature covers (see <see cref="XmlVerifyOptions.RequiredSignedNodes"/>).</summary>
    public IReadOnlyList<XmlNode> RequiredSignedNodes { get; init; } = [];
}

/// <summary>The overall verdict.</summary>
public enum XadesStatus
{
    /// <summary>The signature, its bindings, its time-stamps and the signer's path all check out.</summary>
    Valid = 0,
    /// <summary>Something failed: a digest, the signature value, a binding, a time-stamp or the path.</summary>
    Invalid = 1,
    /// <summary>The cryptography holds, but trust or revocation could not be established with what was supplied.</summary>
    Indeterminate = 2,
}

/// <summary>One time-stamp token checked.</summary>
public sealed class XadesTimeStampReport
{
    internal XadesTimeStampReport(XadesTimeStampProperty property, int tokenIndex, TimeStampReport? report, bool trusted, string? problem)
    {
        Property = property;
        TokenIndex = tokenIndex;
        Report = report;
        Trusted = trusted;
        Problem = problem;
    }

    /// <summary>The property holding the token.</summary>
    public XadesTimeStampProperty Property { get; }

    /// <summary>The token's position in the property.</summary>
    public int TokenIndex { get; }

    /// <summary>The core RFC 3161 verification, or null when the token could not be read.</summary>
    public TimeStampReport? Report { get; }

    /// <summary>True when the token verified over exactly the octets this property covers and the TSA's path reached a supplied anchor.</summary>
    public bool Trusted { get; }

    /// <summary>Why the token could not be checked, if it could not.</summary>
    public string? Problem { get; }

    /// <summary>The time the token proves, when it verified.</summary>
    public DateTimeOffset? GenTime => Holds(Report) ? Report!.GenTime : null;

    /// <summary>True when the token is well-formed, its signature verifies and it covers the right octets (trust is separate, see <see cref="Trusted"/>).</summary>
    public bool IsValid => Problem is null && Holds(Report);

    // The token's own rules held. An authority whose revocation no data settled (RevocationUnknown) still holds here: this report speaks of the
    // token, and the XAdES verifier reports the unsettled trust as a warning rather than rejecting the signature.
    private static bool Holds(TimeStampReport? report) => report is { Outcome: VerificationOutcome.Valid or VerificationOutcome.RevocationUnknown };
}

/// <summary>The verdict on one XAdES signature.</summary>
public sealed class XadesReport
{
    internal XadesReport(XmlSignatureReport signature, XadesProperties? properties, Certificate? signer, ValidationReport? chain, IReadOnlyList<XadesTimeStampReport> signatureTimeStamps,
        IReadOnlyList<XadesTimeStampReport> archiveTimeStamps, IReadOnlyList<XmlCheck> checks, XadesLevel level, XadesStatus status, DateTimeOffset validationTime)
    {
        Signature = signature;
        Properties = properties;
        SignerCertificate = signer;
        Chain = chain;
        SignatureTimeStamps = signatureTimeStamps;
        ArchiveTimeStamps = archiveTimeStamps;
        Checks = checks;
        Level = level;
        Status = status;
        ValidationTime = validationTime;
    }

    /// <summary>The XML signature verdict: references, digests, signature value.</summary>
    public XmlSignatureReport Signature { get; }

    /// <summary>The qualifying properties, or null when the signature has none bound to it.</summary>
    public XadesProperties? Properties { get; }

    /// <summary>The certificate that SigningCertificateV2 names and whose key verified the signature value, when found.</summary>
    public Certificate? SignerCertificate { get; }

    /// <summary>The signer's certification path verdict, or null when it was not evaluated (no signer found, or no trust anchors).</summary>
    public ValidationReport? Chain { get; }

    /// <summary>The SignatureTimeStamp tokens, checked.</summary>
    public IReadOnlyList<XadesTimeStampReport> SignatureTimeStamps { get; }

    /// <summary>The ArchiveTimeStamp tokens, checked.</summary>
    public IReadOnlyList<XadesTimeStampReport> ArchiveTimeStamps { get; }

    /// <summary>The rules applied beyond XML Signature's own (see <see cref="Signature"/>), with outcomes.</summary>
    public IReadOnlyList<XmlCheck> Checks { get; }

    /// <summary>The highest baseline level whose evidence is present and valid.</summary>
    public XadesLevel Level { get; }

    /// <summary>The verdict.</summary>
    public XadesStatus Status { get; }

    /// <summary>The time the signer's path was validated at: the earliest valid signature time-stamp, else the reference time.</summary>
    public DateTimeOffset ValidationTime { get; }

    /// <summary>True when <see cref="Status"/> is <see cref="XadesStatus.Valid"/>.</summary>
    public bool IsValid => Status == XadesStatus.Valid;

    /// <summary>The first check with this rule name, or null.</summary>
    public XmlCheck? Find(string rule) => Checks.FirstOrDefault(c => c.Rule == rule);
}

/// <summary>Verifies XAdES signatures (EN 319 132-1) on top of the hardened XML Signature layer and the core path validator.</summary>
public static class XadesVerifier
{
    /// <summary>
    /// Verifies every signature in a document. A document with more signatures than <see cref="XmlLimits.MaxSignatures"/> gets one further Invalid report that says
    /// so: the signatures past the limit are not verified.
    /// </summary>
    /// <exception cref="XmlSignatureParseException">The document is not acceptable XML.</exception>
    public static IReadOnlyList<XadesReport> VerifyAll(ReadOnlyMemory<byte> xml, XadesVerifyOptions options, XmlLimits? limits = null)
    {
        XmlTree tree = XmlTree.Parse(xml, limits);
        return VerifyAll(tree, options);
    }

    /// <summary>
    /// Verifies every signature of a parsed document; a malformed signature gives an Invalid report, not an exception. A document with more signatures than
    /// <see cref="XmlLimits.MaxSignatures"/> gets one further Invalid report that says so: the signatures past the limit are not verified.
    /// </summary>
    public static IReadOnlyList<XadesReport> VerifyAll(XmlTree tree, XadesVerifyOptions options)
    {
        ArgumentNullException.ThrowIfNull(tree);
        List<XadesReport> reports = [];
        XmlDigestBudget budget = new();
        using CallBudget.Scope call = CallBudget.Enter(null);
        foreach (XmlNode s in tree.Document.Descendants(XmlAlgorithms.Ds, "Signature"))
        {
            if (reports.Count >= tree.Limits.MaxSignatures)
            {
                reports.Add(Malformed("more signatures than the limit (XmlLimits.MaxSignatures is " + tree.Limits.MaxSignatures + "): the rest were not verified", options.ReferenceTime));
                break;
            }

            reports.Add(Verify(tree, s, options, budget));
        }

        return reports;
    }

    /// <summary>Verifies one signature element of a parsed document.</summary>
    public static XadesReport Verify(XmlTree tree, XmlNode signatureElement, XadesVerifyOptions options)
    {
        ArgumentNullException.ThrowIfNull(tree);
        ArgumentNullException.ThrowIfNull(signatureElement);
        ArgumentNullException.ThrowIfNull(options);
        using CallBudget.Scope call = CallBudget.Enter(null);
        return Verify(tree, signatureElement, options, new XmlDigestBudget());
    }

    private static XadesReport Verify(XmlTree tree, XmlNode signatureElement, XadesVerifyOptions options, XmlDigestBudget budget)
    {
        try
        {
            return Check(tree, signatureElement, options, budget);
        }
        catch (XmlSignatureParseException e)
        {
            // A limit met while canonicalising what a time-stamp covers.
            return Malformed(e.Message, options.ReferenceTime);
        }
    }

    private static XadesReport Malformed(string reason, DateTimeOffset referenceTime)
    {
        XmlCheck failed = new("structure", XmlCheckStatus.Failed, reason, "XML Signature §4");
        return new XadesReport(new XmlSignatureReport(null, [], [failed], [], null, null, null), null, null, null, [], [], [failed], XadesLevel.None, XadesStatus.Invalid, referenceTime);
    }

    private static XadesReport Check(XmlTree tree, XmlNode signatureElement, XadesVerifyOptions options, XmlDigestBudget budget)
    {
        ArgumentNullException.ThrowIfNull(options);
        XmlSignature sig;
        try
        {
            sig = XmlSignature.Parse(signatureElement, tree.Limits);
        }
        catch (XmlSignatureParseException e)
        {
            XmlSignatureReport bad = XmlSignatureVerifier.Verify(tree, signatureElement, new XmlVerifyOptions { ReferenceTime = options.ReferenceTime });
            return new XadesReport(bad, null, null, null, [], [], [new XmlCheck("structure", XmlCheckStatus.Failed, e.Message, "XML Signature §4")], XadesLevel.None, XadesStatus.Invalid, options.ReferenceTime);
        }

        List<XmlCheck> checks = [];
        XadesProperties? props = XadesProperties.Parse(sig);
        List<Certificate> pool = [.. options.Certificates, .. sig.KeyInfoCertificates];
        if (props is not null)
        {
            pool.AddRange(props.Certificates);
        }

        // EN 319 132-1 §5.2.2: SigningCertificateV2 names the signer's certificate by digest; KeyInfo alone does not choose who signed.
        Certificate? signer = null;
        if (props is null)
        {
            checks.Add(new XmlCheck("qualifying-properties", XmlCheckStatus.Failed, "the signature has no QualifyingProperties targeting it", "EN 319 132-1 §4.3"));
        }
        else if (props.SigningCertificates.Count == 0)
        {
            checks.Add(new XmlCheck("signing-certificate", XmlCheckStatus.Failed, "SigningCertificateV2 is missing: nothing binds the signature to a certificate", "EN 319 132-1 §6.2.1 (B-B)"));
        }
        else
        {
            signer = pool.FirstOrDefault(props.SigningCertificates[0].Matches);
            checks.Add(signer is null
                ? new XmlCheck("signing-certificate", XmlCheckStatus.Failed, "no certificate available matches the digest in SigningCertificateV2", "EN 319 132-1 §5.2.2")
                : new XmlCheck("signing-certificate", XmlCheckStatus.Passed, "the signing certificate matches SigningCertificateV2" + (props.SigningCertificateIsV2 ? string.Empty : " (the older SigningCertificate form)"), "EN 319 132-1 §5.2.2"));
        }

        if (props is not null && props.SigningTime is null)
        {
            checks.Add(new XmlCheck("signing-time", XmlCheckStatus.Warning, "no SigningTime", "EN 319 132-1 §6.2.1"));
        }

        // RFC 5280 §4.2.1.3: a certificate that states its key usage signs documents with digitalSignature or nonRepudiation.
        if (signer is not null)
        {
            if (!signer.TryGetExtension(out KeyUsageExtension? usage))
            {
                checks.Add(new XmlCheck("key-usage", XmlCheckStatus.Failed, "the signer's keyUsage extension is malformed", "RFC 5280 §4.2.1.3"));
            }
            else if (usage is not null && (usage.Usages & (KeyUsages.DigitalSignature | KeyUsages.NonRepudiation)) == 0)
            {
                checks.Add(new XmlCheck("key-usage", XmlCheckStatus.Failed, $"the signer's keyUsage ({usage.Usages}) allows neither digitalSignature nor nonRepudiation", "RFC 5280 §4.2.1.3"));
            }
        }

        XmlSignatureReport xml = XmlSignatureVerifier.Verify(tree, sig, new XmlVerifyOptions
        {
            ReferenceTime = options.ReferenceTime,
            Policy = options.Policy,
            Certificates = signer is null ? [] : [signer],
            Resolver = options.Resolver,
            RequiredSignedNodes = options.RequiredSignedNodes,
        }, budget);

        if (props is not null)
        {
            // The qualifying properties count only if the signature covers them (EN 319 132-1 §4.4.2): a reference of the SignedProperties type pointing at them.
            XmlReferenceReport? sp = xml.References.FirstOrDefault(r => r.Reference.Type == XadesNames.SignedPropertiesType);
            bool bound = sp is { Resolved: true, DigestMatches: true } && props.SignedProperties is not null && ReferenceEquals(sp.Target, props.SignedProperties);
            checks.Add(bound
                ? new XmlCheck("signed-properties", XmlCheckStatus.Passed, "the signed properties are covered by a reference of the SignedProperties type", "EN 319 132-1 §4.4.2")
                : new XmlCheck("signed-properties", XmlCheckStatus.Failed, "no verified reference of Type SignedProperties points at this signature's SignedProperties element", "EN 319 132-1 §4.4.2"));
        }

        List<XadesTimeStampReport> sts = [];
        List<XadesTimeStampReport> ats = [];
        RevocationData revocation = Merge(options.Revocation, props);
        if (props is not null && xml.Signature is not null)
        {
            // An archive time-stamp covers the unsigned properties before it (EN 319 132-1 §5.5.2), so the archive time-stamps are checked latest first:
            // what a trusted one covers existed at its time, and a later revocation of an earlier authority does not reach it (EN 319 102-1 §5.6.2).
            List<XmlNode> unsigned = props.UnsignedSignatureProperties is { } u ? [.. u.ChildElements()] : [];
            List<(int Position, DateTimeOffset Time)> proofs = [];
            DateTimeOffset? CoveredBy(XmlNode element)
            {
                int at = unsigned.FindIndex(n => ReferenceEquals(n, element));
                return proofs.Where(p => at >= 0 && p.Position > at).Select(static p => (DateTimeOffset?)p.Time).Min();
            }

            foreach (XadesTimeStampProperty t in props.ArchiveTimeStamps.Reverse())
            {
                C14nMethod m = MethodOf(t, sig);
                byte[] input = XadesImprints.ArchiveTimeStampInput(tree, sig, xml.References, props, t.Element, m, t.InclusiveNamespaces);
                List<XadesTimeStampReport> tokens = [];
                CheckTokens(t, input, options, pool, revocation, CoveredBy(t.Element), tokens);
                ats.InsertRange(0, tokens);
                int position = unsigned.FindIndex(n => ReferenceEquals(n, t.Element));
                proofs.AddRange(tokens.Where(r => position >= 0 && r.IsValid && r.Trusted && r.GenTime is not null).Select(r => (position, r.GenTime!.Value)));
            }

            foreach (XadesTimeStampProperty t in props.SignatureTimeStamps)
            {
                C14nMethod m = MethodOf(t, sig);
                byte[] input = XadesImprints.SignatureTimeStampInput(sig, m, t.InclusiveNamespaces.Count > 0 ? t.InclusiveNamespaces : sig.CanonicalizationPrefixes);
                CheckTokens(t, input, options, pool, revocation, CoveredBy(t.Element), sts);
            }
        }

        if (props is { UncheckedTimeStamps.Count: > 0 })
        {
            checks.Add(new XmlCheck("time-stamp-not-checked", XmlCheckStatus.Warning, "not checked: " + string.Join(", ", props.UncheckedTimeStamps) + "; only SignatureTimeStamp and ArchiveTimeStamp are read", "EN 319 132-1 §5"));
        }

        foreach (XadesTimeStampReport r in sts.Concat(ats))
        {
            string kind = r.Property.IsArchive ? "archive-time-stamp" : "signature-time-stamp";
            checks.Add(r.IsValid
                ? new XmlCheck(kind, r.Trusted ? XmlCheckStatus.Passed : XmlCheckStatus.Warning, "token verified" + (r.Trusted ? string.Empty : "; its authority's path did not reach a supplied trust anchor") + ", time " + r.GenTime?.ToString("u", System.Globalization.CultureInfo.InvariantCulture), "RFC 3161 §2.4.2; EN 319 132-1 §5.3")
                : new XmlCheck(kind, r.Report?.IsSetAside == true ? XmlCheckStatus.Warning : XmlCheckStatus.Failed, r.Problem ?? string.Join("; ", r.Report?.Checks.Where(c => c.Status == CmsCheckStatus.Failed).Select(c => c.Reason) ?? []), "RFC 3161 §2.4.2; EN 319 132-1 §5.3"));
        }

        DateTimeOffset when = options.ReferenceTime;
        DateTimeOffset? proven = sts.Where(static r => r.IsValid && r.Trusted).Select(static r => r.GenTime).Where(static t => t is not null).Min();
        bool pastTime = false;
        if (proven is { } p)
        {
            when = p;
            pastTime = true;
        }

        DateTimeOffset? archiveTime = ats.Where(static r => r.IsValid && r.Trusted).Select(static r => r.GenTime).Where(static t => t is not null).Min();

        ValidationReport? chain = null;
        if (signer is not null)
        {
            if (options.TrustAnchors.Count == 0)
            {
                checks.Add(new XmlCheck("chain", XmlCheckStatus.Warning, "no trust anchors were supplied; the signer's certificate was not validated", "RFC 5280 §6"));
            }
            else
            {
                chain = PathValidator.Validate(signer, new ValidationOptions
                {
                    TrustAnchors = options.TrustAnchors,
                    Intermediates = pool,
                    ReferenceTime = when,
                    Policy = options.Policy,
                    Revocation = revocation,
                    RevocationRequired = options.RevocationRequired,
                    RevocationModel = pastTime ? RevocationModel.PastTime : RevocationModel.Current,
                    RevocationDataTime = pastTime ? archiveTime ?? options.ReferenceTime : null,
                });
                checks.Add(chain.Verdict switch
                {
                    ValidationVerdict.Valid => new XmlCheck("chain", XmlCheckStatus.Passed, "the signer's certificate chains to a trust anchor at " + when.ToString("u", System.Globalization.CultureInfo.InvariantCulture), "RFC 5280 §6; EN 319 102-1 §5.2.6"),
                    ValidationVerdict.Indeterminate => new XmlCheck("chain", XmlCheckStatus.Warning, "the path could not be fully established: " + chain.DecidingRule?.Reason, "RFC 5280 §6; EN 319 102-1 §5.2.6"),
                    _ => new XmlCheck("chain", XmlCheckStatus.Failed, chain.DecidingRule?.Reason ?? "the path is not valid", "RFC 5280 §6; EN 319 102-1 §5.2.6"),
                });
            }
        }

        // A manifest entry that could not be checked leaves the signature undecided; every other failed check refutes it.
        bool cryptoFailed = xml.Checks.Any(static c => c.Status == XmlCheckStatus.Failed && c.Rule != XmlManifestProcessor.ResolvedRule) || xml.SignerKey is null || checks.Any(static c => c.Status == XmlCheckStatus.Failed);
        XadesLevel level = Level(props, xml, checks, sts, ats);
        XadesStatus status = cryptoFailed ? XadesStatus.Invalid
            : chain is null || chain.Verdict == ValidationVerdict.Indeterminate ? XadesStatus.Indeterminate
            : chain.Verdict == ValidationVerdict.Valid ? XadesStatus.Valid : XadesStatus.Invalid;
        if (status == XadesStatus.Valid && (!xml.IsValid || sts.Concat(ats).Any(static r => !r.Trusted && r.Report?.IsSetAside != true)))
        {
            status = XadesStatus.Indeterminate;
        }

        return new XadesReport(xml, props, signer, chain, sts, ats, checks, level, status, when);
    }

    private static C14nMethod MethodOf(XadesTimeStampProperty t, XmlSignature sig)
    {
        // The time-stamp names its own canonicalisation (EN 319 132-1 §4.5); a legacy one that does not is taken to use the signature's.
        if (t.CanonicalizationMethod is { } alg && XmlCanonicalizer.TryFromUri(alg, out C14nMethod m))
        {
            return m;
        }

        return XmlCanonicalizer.TryFromUri(sig.CanonicalizationMethod, out C14nMethod sm) ? sm : C14nMethod.Canonical10;
    }

    private static RevocationData Merge(RevocationData? supplied, XadesProperties? props)
    {
        List<CertificateRevocationList> crls = [.. supplied?.Crls ?? [], .. props?.Crls ?? []];
        List<OcspBasicResponse> ocsp = [.. supplied?.OcspResponses ?? [], .. props?.OcspResponses ?? []];
        return new RevocationData { Crls = crls, OcspResponses = ocsp };
    }

    private static XadesLevel Level(XadesProperties? props, XmlSignatureReport xml, List<XmlCheck> checks, List<XadesTimeStampReport> sts, List<XadesTimeStampReport> ats)
    {
        if (props is null || checks.Any(static c => c.Rule is "signing-certificate" or "signed-properties" && c.Status == XmlCheckStatus.Failed) || xml.SignerKey is null)
        {
            return XadesLevel.None;
        }

        if (!sts.Any(static r => r.IsValid))
        {
            return XadesLevel.Basic;
        }

        if (!(props.HasCertificateValues && props.HasRevocationValues))
        {
            return XadesLevel.Timestamped;
        }

        return ats.Any(static r => r.IsValid) ? XadesLevel.LongTermArchive : XadesLevel.LongTerm;
    }

    // Each token is verified with the core RFC 3161 verifier over a request built from the imprint of the covered octets (the nonce is absent, so the
    // imprint is what binds the token to this data), and its authority's path is validated against the supplied anchors.
    private static void CheckTokens(XadesTimeStampProperty t, byte[] input, XadesVerifyOptions options, List<Certificate> pool, RevocationData revocation, DateTimeOffset? existedBy, List<XadesTimeStampReport> into)
    {
        for (int i = 0; i < t.Tokens.Count; i++)
        {
            byte[] tokenBytes = t.Tokens[i];
            if (!SignedData.TryParse(tokenBytes, out SignedData? token, null, allowTrailingZeros: true) || token is null || !token.HasEncapsulatedContent || token.EncapsulatedContentType != CmsOids.TstInfo)
            {
                into.Add(new XadesTimeStampReport(t, i, null, false, "the value is not a CMS SignedData holding a TSTInfo"));
                continue;
            }

            TstInfo info;
            try
            {
                info = TstInfo.FromSignedData(token);
            }
            catch (TimeStampParseException e)
            {
                into.Add(new XadesTimeStampReport(t, i, null, false, "the TSTInfo is malformed: " + e.Message));
                continue;
            }

            if (!TspRead.TryImprintHash(info.HashAlgorithm.Oid, out HashAlgorithmName hash, out _) || XmlAlgorithms.Hash(hash, input) is not { } digest)
            {
                into.Add(new XadesTimeStampReport(t, i, null, false, "the token's hash algorithm " + info.HashAlgorithm.Oid + " cannot be computed here"));
                continue;
            }

            TimeStampRequest request;
            try
            {
                request = TimeStampRequest.Create(new TimeStampRequestOptions { Hash = hash, MessageImprint = digest, CertReq = false });
            }
            catch (ArgumentException e)
            {
                into.Add(new XadesTimeStampReport(t, i, null, false, e.Message));
                continue;
            }

            TimeStampReport report = TimeStampVerifier.Verify(request, tokenBytes, new TimeStampVerifyOptions
            {
                ExtraCertificates = [.. pool, .. token.Certificates],
                Policy = options.Policy,
                TrustAnchors = options.TrustAnchors,
                Revocation = revocation,
            }, existedBy);
            CmsCheck? trust = report.Find("trust");
            bool trusted = options.TrustAnchors.Count > 0 && (report.Outcome is VerificationOutcome.Valid or VerificationOutcome.RevocationUnknown) && trust is { Status: CmsCheckStatus.Passed or CmsCheckStatus.Warning or CmsCheckStatus.RevocationUnknown };
            into.Add(new XadesTimeStampReport(t, i, report, trusted, null));
        }
    }
}
