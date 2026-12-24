using System.Linq;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Tsp;

/// <summary>
/// Revocation of a time-stamp authority reported after the time its token states (RFC 3161 §4; EN 319 102-1 §5.4, §5.5.4). The path is validated as of genTime,
/// which reads only the data that existed then; every list and response supplied that names a certificate of the path is therefore also read as of its own issue.
/// </summary>
internal static class TimeStampRevocation
{
    // Each entry read costs one path validation.
    private const int MaxEntries = 64;
    private const int MaxReleaseTries = 8;

    internal readonly record struct Finding(bool OfAuthority, string Reason);

    /// <summary>The signature checks one search made to tell which supplied data a key at hand signed.</summary>
    internal sealed class Work
    {
        public SignatureBudget Budget { get; } = new();

        public int SignatureChecks => Budget.Checks;
    }

    /// <summary>The revocation or hold that reaches back to the token, or null.</summary>
    /// <param name="authorityPath">The validated path of the authority as of genTime.</param>
    /// <param name="pool">Untrusted certificates for path building.</param>
    /// <param name="anchors">The trust anchors.</param>
    /// <param name="genTime">The time the token states.</param>
    /// <param name="data">Every CRL and OCSP response supplied.</param>
    /// <param name="existedBy">A time something else proves the token existed at (a later time-stamp that covers it): a revocation after it does not reach the token.</param>
    /// <param name="policy">The policy that judges the path and the revocation data.</param>
    /// <param name="limits">The path-building limits (null: the default); <see cref="ValidationLimits.MaxSignatureChecks"/> also bounds the checks made here.</param>
    /// <param name="work">Counts those checks.</param>
    internal static Finding? Find(PathReport? authorityPath, IReadOnlyList<Certificate> pool, IReadOnlyList<TrustAnchor> anchors, DateTimeOffset genTime, RevocationData? data, DateTimeOffset? existedBy,
        CryptoPolicy policy, ValidationLimits? limits, Work? work = null)
    {
        if (authorityPath is null || data is null)
        {
            return null;
        }

        // The certificates of the path, a trusted one included: supplied data that shows it revoked counts. So does the anchor above them, when another
        // certificate issued it.
        var subjects = new List<(Certificate Certificate, bool Trusted)>(authorityPath.Certificates.Select(static c => (c.Certificate, c.IsTrustAnchor)));
        if (authorityPath.AnchorCertificate is { } top && !subjects.Any(s => s.Certificate.Equals(top))
            && !(top.Subject.Matches(top.Issuer) && top.VerifySignature(top.PublicKey, policy.FipsMode).IsValid))
        {
            subjects.Add((top, true));
        }

        using CallBudget.Scope call = CallBudget.Enter(limits);
        var signers = new Signers(pool, anchors, [.. subjects.Select(static s => s.Certificate)], policy.FipsMode,
            (limits ?? ValidationLimits.Default).MaxSignatureChecks, work ?? new Work());
        bool limited = false;
        var everything = new Dictionary<DateTimeOffset, ValidationReport>();
        Certificate authority = authorityPath.Target;
        int read = 0;
        foreach ((RevocationData entry, DateTimeOffset issued) in Entries(subjects, data, signers))
        {
            if (++read > MaxEntries)
            {
                return new Finding(true, "More revocation entries name the time-stamp authority's path than are read, so it is not known to be unrevoked.");
            }

            ValidationReport report = Validate(genTime, issued, entry);
            limited |= report.LimitReached;
            foreach ((Certificate Certificate, RevocationReport Revocation) c in Statuses(report))
            {
                RevocationReport r = c.Revocation;
                bool isAuthority = c.Certificate.Equals(authority);
                // Data that names a certificate of the path as revoked and cannot be used leaves open whether the token stands.
                if (r.Contradicted && !r.OnlyUnread)
                {
                    return new Finding(isAuthority, "Revocation data names a certificate of the time-stamp authority's path as revoked and cannot be used: " + r.Reason);
                }

                if (r.Status != RevocationStatus.Revoked || !ReachesBack(r, isAuthority))
                {
                    continue;
                }

                if (r.RevocationReason == RevocationReason.CertificateHold && Released(c.Certificate, issued))
                {
                    continue;
                }

                string who = isAuthority ? "The time-stamp authority's certificate" : "A CA certificate of the time-stamp authority's path";
                return new Finding(isAuthority, $"{who} was revoked or put on hold at {r.RevocationTime:u} (reason {r.RevocationReason?.ToString() ?? "not stated"}), which reaches the token of {genTime:u}.");
            }
        }

        // What a limit kept from being looked at may have been a revocation.
        return limited || signers.Exhausted
            ? new Finding(true, "A work limit was reached while the revocation data of the time-stamp authority's path was read, so it is not known to be unrevoked.")
            : null;

        ValidationReport Validate(DateTimeOffset reference, DateTimeOffset at, RevocationData revocation) => PathValidator.Validate(authority, new ValidationOptions
        {
            TrustAnchors = anchors,
            Intermediates = pool,
            ReferenceTime = reference,
            RevocationDataTime = at,
            Revocation = revocation,
            RequiredExtendedKeyUsage = KnownOids.TimeStamping,
            Policy = policy,
            Limits = limits ?? ValidationLimits.Default,
        });

        static IEnumerable<(Certificate, RevocationReport)> Statuses(ValidationReport report)
        {
            if (report.SelectedPath is not { } path)
            {
                yield break;
            }

            foreach (CertificateReport c in path.Certificates)
            {
                yield return (c.Certificate, c.Revocation);
            }

            if (path is { AnchorRevocation: { } status, AnchorCertificate: { } anchor })
            {
                yield return (anchor, status);
            }
        }

        // RFC 3161 §4: tokens made before the revocation stay good only for these reasons, stated in the entry; an entry without a reason code invalidates
        // them. For a CA above the authority the rule of the past-time model applies (compromise or no stated reason reaches back).
        bool ReachesBack(RevocationReport r, bool isAuthority)
        {
            if (existedBy is { } proven && r.RevocationTime is { } revoked && proven < revoked)
            {
                return false;
            }

            if (r.RevocationReason == RevocationReason.CertificateHold || r.RevocationTime is not { } when || when <= genTime)
            {
                return true;
            }

            return isAuthority
                ? r.RevocationReason is not (RevocationReason.Unspecified or RevocationReason.AffiliationChanged or RevocationReason.Superseded or RevocationReason.CessationOfOperation)
                : r.RevocationReason is null or RevocationReason.Unspecified or RevocationReason.KeyCompromise or RevocationReason.CACompromise or RevocationReason.AACompromise;
        }

        // RFC 5280 §5.3.1: a hold can end. It has when later data, read with everything supplied as of its own issue, shows the certificate good.
        bool Released(Certificate held, DateTimeOffset since) =>
            data.Crls.Where(c => subjects.Any(s => signers.Signed(c, s.Certificate, s.Trusted))).Select(static c => c.ThisUpdate)
                .Concat(data.OcspResponses.SelectMany(static o => o.Responses).Select(static s => s.ThisUpdate))
                .Where(t => t > since)
                .Distinct()
                .OrderDescending()
                .Take(MaxReleaseTries)
                .Any(t => Statuses(Everything(t)).Any(c => c.Item1.Equals(held) && c.Item2.Status == RevocationStatus.Good));

        // One validation per instant, however many holds ask.
        ValidationReport Everything(DateTimeOffset at)
        {
            if (!everything.TryGetValue(at, out ValidationReport? report))
            {
                everything[at] = report = Validate(at, at, data);
                limited |= report.LimitReached;
            }

            return report;
        }
    }

    // Each CRL (a delta with the complete lists it may refine) and each OCSP response that names one of the certificates as its issuer would, alone, with its
    // issue time. Data no key at hand signed could not change the answer, and is not worth a path validation.
    private static IEnumerable<(RevocationData Data, DateTimeOffset Issued)> Entries(List<(Certificate Certificate, bool Trusted)> subjects, RevocationData data, Signers signers)
    {
        foreach (CertificateRevocationList crl in data.Crls)
        {
            if (signers.Exhausted)
            {
                yield break;
            }

            if (!subjects.Any(s => Names(crl, s.Certificate) && signers.Signed(crl, s.Certificate, s.Trusted)))
            {
                continue;
            }

            IReadOnlyList<CertificateRevocationList> lists = [crl];
            if (crl.IsDelta)
            {
                lists = [crl, .. data.Crls.Where(b => !b.IsDelta && b.Issuer.Matches(crl.Issuer) && b.ThisUpdate <= crl.ThisUpdate)];
            }

            yield return (new RevocationData { Crls = lists }, crl.ThisUpdate);
        }

        foreach (OcspBasicResponse response in data.OcspResponses)
        {
            foreach (OcspSingleResponse single in response.Responses)
            {
                if (single.Status == OcspCertStatus.Revoked && subjects.Any(s => Names(single.CertId, s.Certificate) && signers.Signed(response, s.Certificate, s.Trusted)))
                {
                    yield return (new RevocationData { OcspResponses = [response] }, single.ThisUpdate);
                }
            }
        }
    }

    private static bool Names(CertificateRevocationList crl, Certificate certificate)
    {
        try
        {
            return crl.Find(certificate.SerialNumber.Span) is not null;
        }
        catch (X509ParseException)
        {
            // The list is unusable; the path validator says the same of it.
            return false;
        }
    }

    private static bool Names(OcspCertId id, Certificate certificate) =>
        SignatureAlgorithms.TryHash(id.HashAlgorithm.Oid, out HashAlgorithmName hash)
        && id.SerialNumber.Span.TrimStart((byte)0).SequenceEqual(certificate.SerialNumber.Span.TrimStart((byte)0))
        && CryptographicOperations.HashData(hash, certificate.Issuer.Encoded.Span).AsSpan().SequenceEqual(id.IssuerNameHash.Span);

    // The keys at hand that may sign revocation data about a certificate: those of its issuer's name, of the list issuers its distribution points name,
    // and of responders its issuer certified. Names are free to repeat, so each signature is checked once per key, all checks draw on one budget, and
    // the key the data's authorityKeyIdentifier names is tried first. When the budget is spent nothing further is taken as signed, and
    // <see cref="Exhausted"/> says that the answer is incomplete.
    private sealed class Signers(IReadOnlyList<Certificate> pool, IReadOnlyList<TrustAnchor> anchors, Certificate[] path, bool fips, int budget, Work work)
    {
        private readonly Certificate[] _certificates = [.. path, .. pool, .. anchors.Select(static a => a.Certificate).OfType<Certificate>()];
        private readonly Dictionary<(object Signed, PublicKeyInfo Key), bool> _checked = [];
        private readonly Dictionary<string, (PublicKeyInfo Key, Certificate? Certificate)[]> _keys = new(StringComparer.Ordinal);

        public bool Exhausted { get; private set; }

        private bool Verifies<T>(T signed, PublicKeyInfo key, Func<T, PublicKeyInfo, bool, SignatureVerification> verify) where T : class
        {
            if (_checked.TryGetValue((signed, key), out bool valid))
            {
                return valid;
            }

            int units = SignatureBudget.Units(signed, key);
            if (!work.Budget.TryCharge(units, budget) || (!CallBudget.Current!.Verifications.ContainsKey((signed, key, fips)) && !CallBudget.Current.TryCharge(units)))
            {
                Exhausted = true;
                return false;
            }

            SignatureVerification result = CallBudget.Current!.Verifications.GetOrAdd((signed, key, fips), static (k, v) => v((T)k.Item1, k.Item2, k.Item3), verify);
            return _checked[(signed, key)] = result.IsValid;
        }

        private bool Verifies(Certificate certificate, PublicKeyInfo key) => Verifies(certificate, key, static (c, k, f) => c.VerifySignature(k, f));

        private (PublicKeyInfo Key, Certificate? Certificate)[] KeysOf(DistinguishedName name)
        {
            string id = Convert.ToHexString(name.Encoded.Span);
            if (!_keys.TryGetValue(id, out (PublicKeyInfo Key, Certificate? Certificate)[]? keys))
            {
                _keys[id] = keys = [.. _certificates.Where(c => c.Subject.Matches(name)).Select(static c => (c.PublicKey, (Certificate?)c))
                    .Concat(anchors.Where(a => a.Name.Matches(name)).Select(static a => (a.PublicKey, a.Certificate)))
                    .DistinctBy(static k => k.PublicKey)];
            }

            return keys;
        }

        private static bool KeyIdentifierMatches(Certificate? certificate, ReadOnlyMemory<byte> wanted)
        {
            try
            {
                return certificate?.SubjectKeyIdentifier is { } ski && ski.KeyIdentifier.Span.SequenceEqual(wanted.Span);
            }
            catch (X509ParseException)
            {
                return false;
            }
        }

        // For a trusted certificate that nothing at hand is shown to have issued, data naming it is not passed over: the pinned-certificate rule.
        private bool Unvouched(Certificate subject, bool trusted) => trusted && !KeysOf(subject.Issuer).Any(k => Verifies(subject, k.Key));

        public bool Signed(CertificateRevocationList crl, Certificate subject, bool trusted)
        {
            if (IsListIssuer(crl.Issuer, subject))
            {
                IEnumerable<(PublicKeyInfo Key, Certificate? Certificate)> keys = KeysOf(crl.Issuer);
                ReadOnlyMemory<byte>? wanted = null;
                try
                {
                    wanted = crl.AuthorityKeyIdentifier?.KeyIdentifier;
                }
                catch (X509ParseException)
                {
                    // Every key of the name is tried in turn.
                }

                if (wanted is { } identifier)
                {
                    keys = keys.OrderByDescending(k => KeyIdentifierMatches(k.Certificate, identifier));
                }

                if (keys.Any(k => Verifies(crl, k.Key, static (l, key, f) => l.VerifySignature(key, f))))
                {
                    return true;
                }
            }

            return crl.Issuer.Matches(subject.Issuer) && Unvouched(subject, trusted);
        }

        public bool Signed(OcspBasicResponse response, Certificate subject, bool trusted)
        {
            (PublicKeyInfo Key, Certificate? Certificate)[] issuers = KeysOf(subject.Issuer);
            bool Responds(PublicKeyInfo key) => Verifies(response, key, static (r, k, f) => r.VerifySignature(k, f));
            return issuers.Any(k => Responds(k.Key))
                || response.Certificates.Concat(_certificates).Any(c => c.Issuer.Matches(subject.Issuer) && response.ResponderId.Matches(c)
                    && issuers.Any(k => Verifies(c, k.Key)) && Responds(c.PublicKey))
                || Unvouched(subject, trusted);
        }

        private static bool IsListIssuer(DistinguishedName name, Certificate subject)
        {
            if (name.Matches(subject.Issuer))
            {
                return true;
            }

            try
            {
                return subject.TryGetExtension(out CrlDistributionPoints? points) && points is not null && points.Points.Any(p =>
                    p.CrlIssuer?.Any(g => g.Kind == GeneralNameKind.DirectoryName && g.DirectoryName?.Matches(name) == true) == true);
            }
            catch (X509ParseException)
            {
                return false;
            }
        }
    }
}
