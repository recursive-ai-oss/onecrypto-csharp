using System.Linq;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Validation;

internal sealed partial class Engine
{
    private const string ExpiredCertsOnCrl = "2.5.29.60";
    private const string OcspArchiveCutoff = "1.3.6.1.5.5.7.48.1.6";

    private bool _askingAboutResponder;

    // RFC 5280 gives a delta, a stale list and a list whose base is missing no say on who is still good. What they report as revoked stays reported: a
    // revocation for good counts whatever the list's age (§5.3.1), a hold counts until something later shows it ended, and data that cannot be used leaves
    // the status open (§6.3.3). This reads everything supplied once more for that.
    private Finding? Sweep(CertView v, IssuerInfo issuer, Certificate[] path, TrustAnchor anchor, RevocationData data,
        List<(CertificateRevocationList List, bool EveryReason)> releases, List<DateTimeOffset> answeredGood, out string? doubt, out string? weak)
    {
        doubt = null;
        weak = null;
        var holds = new List<HeldAt>();
        var seen = new HashSet<CertificateRevocationList>();
        foreach (CertificateRevocationList crl in data.Crls)
        {
            if (!seen.Add(crl))
            {
                continue;
            }

            RevokedCertificate? entry = null;
            try
            {
                if (Applicable(v, issuer, crl, out _) == RevocationReasons.None)
                {
                    continue;
                }

                entry = FindEntry(v, crl);
                if (entry is null)
                {
                    // An authentic list with a critical extension nobody here processes (§5.2) may say anything.
                    if (crl.Extensions.Any(static e => e.Critical && !KnownCrlExtensions.Contains(e.Oid))
                        && UsableCrl(crl, issuer, path, anchor, out _, out _, out _, ignoreCritical: true))
                    {
                        weak ??= $"a CRL from {crl.Issuer} has a critical extension that cannot be processed, and nothing else gives the status";
                    }

                    continue;
                }

                if (entry.Reason == RevocationReason.RemoveFromCrl || StatusOf(entry) is not { Status: RevocationStatus.Revoked } listed)
                {
                    continue;
                }

                // The invalidityDate (§5.3.2) says when the key was already in doubt, which may be before the entry's own date.
                if (IsLaterNews(crl.ThisUpdate, entry.InvalidityDate is { } from && from < entry.RevocationDate ? from : entry.RevocationDate))
                {
                    continue;
                }

                if (!UsableCrl(crl, issuer, path, anchor, out PublicKeyInfo? key, out string? why, out bool stale) || key is null)
                {
                    // A list no key at hand signed is anyone's claim: it keeps nothing from being good.
                    if (SignedBySomeone(crl, issuer, path, anchor))
                    {
                        doubt ??= $"a CRL from {crl.Issuer} lists the certificate as revoked and cannot be used: {why}";
                    }

                    continue;
                }

                if (listed.RevReason != RevocationReason.CertificateHold)
                {
                    return stale ? listed with { Reason = listed.Reason + $"; the CRL is stale (nextUpdate {crl.NextUpdate:u}) but a revocation for this reason is permanent" } : listed;
                }

                _ = crl.Number; // a number that cannot be decoded throws here, not when lists are compared
                holds.Add(new HeldAt(crl.ThisUpdate, crl));
            }
            catch (X509ParseException e)
            {
                if (entry is not null)
                {
                    doubt ??= $"a CRL from {crl.Issuer} lists the certificate and cannot be read: {e.Message}";
                }
            }
        }

        var responses = new HashSet<OcspBasicResponse>();
        foreach (OcspBasicResponse resp in data.OcspResponses)
        {
            if (!responses.Add(resp))
            {
                continue;
            }

            foreach (OcspSingleResponse s in resp.Responses)
            {
                if (s.Status != OcspCertStatus.Revoked || !CertIdMatches(s.CertId, v.Cert, issuer))
                {
                    continue;
                }

                DateTimeOffset when = s.RevocationTime ?? s.ThisUpdate;
                if (_o.RevocationModel == RevocationModel.PastTime && when > _o.ReferenceTime && !CompromiseReason(s.RevocationReason))
                {
                    continue;
                }

                if (IsLaterNews(s.ThisUpdate, when))
                {
                    continue;
                }

                string? why;
                PublicKeyInfo? key = AuthoriseResponder(resp, v, issuer, path, anchor, data, out why);
                if (key is not null)
                {
                    SignatureVerification sv = VerifyOcsp(resp, key);
                    why = !sv.IsValid ? "the signature does not verify: " + sv.Reason
                        : PkiSignaturePolicy(resp.SignatureAlgorithm, key, "OCSP response")
                        ?? (s.ThisUpdate > DataTime ? $"thisUpdate {s.ThisUpdate:u} is after the time the data is judged at" : null);
                }

                if (why is not null && !SignedByVouched(resp, issuer))
                {
                    continue;
                }

                if (why is not null)
                {
                    doubt ??= "an OCSP response says the certificate is revoked and cannot be used: " + why;
                }
                else if (s.RevocationReason != RevocationReason.CertificateHold)
                {
                    return new Finding(RevocationStatus.Revoked, $"OCSP says revoked at {when:u}" + (s.RevocationReason is { } rr ? $", reason {rr}" : string.Empty),
                        "RFC 6960 §2.2", "OCSP", when, s.RevocationReason);
                }
                else
                {
                    holds.Add(new HeldAt(s.ThisUpdate, null));
                }
            }
        }

        // A hold stands until a list that follows it, or a later good OCSP answer, shows that it ended.
        foreach (HeldAt hold in holds)
        {
            bool ended = answeredGood.Any(t => t > hold.ThisUpdate)
                || releases.Any(r => r.List.ThisUpdate <= _o.ReferenceTime && Follows(r.List, hold)
                    && (r.EveryReason || (hold.List is { } list && SameScope(r.List, list))));
            if (!ended)
            {
                doubt ??= $"data with thisUpdate {hold.ThisUpdate:u} says the certificate is on hold, and nothing later shows that the hold was lifted";
            }
        }

        return null;
    }

    // EN 319 102-1 §5.6.2: data issued after the data time that dates the revocation after the reference time reports something that happened later. It takes
    // nothing from what the data of the time shows. The data time is the caller's, not the earlier one an expired certificate is judged at.
    private bool IsLaterNews(DateTimeOffset issued, DateTimeOffset revoked) =>
        _o.RevocationModel == RevocationModel.PastTime && revoked > _o.ReferenceTime && issued > (_o.RevocationDataTime ?? _o.ReferenceTime);

    // Whether a key that goes by the list's issuer name signed it, whether or not that signer may be relied on.
    private bool SignedBySomeone(CertificateRevocationList crl, IssuerInfo issuer, Certificate[] path, TrustAnchor anchor) =>
        (crl.Issuer.Matches(issuer.Name) && VerifyCrl(crl, issuer.Key).IsValid)
        || (crl.Issuer.Matches(anchor.Name) && VerifyCrl(crl, anchor.PublicKey).IsValid)
        || _st.PoolBySubject(crl.Issuer).Concat(path.Where(c => c.Subject.Matches(crl.Issuer))).Any(c => VerifyCrl(crl, c.PublicKey).IsValid);

    // The same for a response: the issuer, a trusted responder, or a certificate the issuer signed.
    private bool SignedByVouched(OcspBasicResponse resp, IssuerInfo issuer) =>
        VerifyOcsp(resp, issuer.Key).IsValid
        || _o.TrustedOcspResponders.Any(t => VerifyOcsp(resp, t.PublicKey).IsValid)
        || resp.Certificates.Concat(_st.Pool).Any(c => resp.ResponderId.Matches(c) && VerifyCert(c, issuer.Key).IsValid && VerifyOcsp(resp, c.PublicKey).IsValid);

    // RFC 5280 §6.3.3 lets an issuer remove expired certificates from its lists, so a list issued after expiry shows nothing about one unless
    // expiredCertsOnCRL (X.509 (10/2019) §9.5.2.8) reaches back to the certificate's expiry.
    private static bool KeepsExpired(CertView v, CertificateRevocationList crl) =>
        crl.ThisUpdate <= v.Cert.NotAfter || ReachesBack(crl.Extensions, ExpiredCertsOnCrl, v.Cert.NotAfter);

    // RFC 6960 §4.4.4: the same for OCSP, stated by the archive cutoff.
    private static bool KeepsExpired(CertView v, OcspBasicResponse resp, OcspSingleResponse s)
    {
        if (s.ThisUpdate <= v.Cert.NotAfter)
        {
            return true;
        }

        try
        {
            return ReachesBack(s.Extensions, OcspArchiveCutoff, v.Cert.NotAfter) || ReachesBack(resp.Extensions, OcspArchiveCutoff, v.Cert.NotAfter);
        }
        catch (X509ParseException)
        {
            return false;
        }
    }

    private static bool ReachesBack(ExtensionCollection extensions, string oid, DateTimeOffset notAfter)
    {
        if (extensions.Find(oid) is not { } e)
        {
            return false;
        }

        var reader = new Asn1Reader(e.Value.Span, Asn1Rules.Der);
        return reader.TryReadGeneralizedTime(out DateTimeOffset since) && !reader.HasData && since <= notAfter;
    }

    // Whether the CA certified the signer's name and key for the instant given, by any certificate among those at hand.
    private bool CertifiedAt(Certificate signer, DateTimeOffset at, List<Certificate> candidates, TrustAnchor anchor)
    {
        foreach (Certificate c in candidates)
        {
            if (at < c.NotBefore || at > c.NotAfter || !c.PublicKey.Equals(signer.PublicKey) || !c.Subject.Matches(signer.Subject)
                || !c.Issuer.Matches(signer.Issuer) || (View(c).KeyUsage is { } ku && (ku.Usages & KeyUsages.CrlSign) == 0))
            {
                continue;
            }

            IEnumerable<PublicKeyInfo> issuers = _st.PoolBySubject(c.Issuer).Select(static x => x.PublicKey);
            if (anchor.Name.Matches(c.Issuer))
            {
                issuers = issuers.Prepend(anchor.PublicKey);
            }

            if (issuers.Any(k => VerifyCert(c, k).IsValid))
            {
                return true;
            }
        }

        return false;
    }

    // ---------------------------------------------------------------- which certificates the data speaks of

    // Some supplied list or response, authentic or not, reports this certificate as revoked.
    private bool Named(CertView v)
    {
        if (_o.Revocation is not { } data)
        {
            return false;
        }

        foreach (CertificateRevocationList crl in data.Crls)
        {
            try
            {
                if ((crl.Issuer.Matches(v.Cert.Issuer) || crl.IsIndirect) && FindEntry(v, crl) is { } entry && entry.Reason != RevocationReason.RemoveFromCrl)
                {
                    return true;
                }
            }
            catch (X509ParseException)
            {
                // What cannot be read names nothing.
            }
        }

        return data.OcspResponses.Any(r => r.Responses.Any(s => s.Status == OcspCertStatus.Revoked && SerialAndNameMatch(s.CertId, v.Cert)));
    }

    // Some supplied list or response is about certificates like this one.
    private bool SpokenOf(CertView v)
    {
        if (_o.Revocation is not { } data)
        {
            return false;
        }

        foreach (CertificateRevocationList crl in data.Crls)
        {
            try
            {
                if (crl.Issuer.Matches(v.Cert.Issuer) || crl.IsIndirect)
                {
                    return true;
                }
            }
            catch (X509ParseException)
            {
                // What cannot be read speaks of nothing.
            }
        }

        return data.OcspResponses.Any(r => r.Responses.Any(s => SerialAndNameMatch(s.CertId, v.Cert)));
    }

    private static bool SerialAndNameMatch(OcspCertId id, Certificate cert) =>
        SignatureAlgorithms.TryHash(id.HashAlgorithm.Oid, out HashAlgorithmName h)
        && id.SerialNumber.Span.TrimStart((byte)0).SequenceEqual(cert.SerialNumber.Span.TrimStart((byte)0))
        && CryptographicOperations.HashData(h, cert.Issuer.Encoded.Span).AsSpan().SequenceEqual(id.IssuerNameHash.Span);

    // ---------------------------------------------------------------- a target that is itself trusted

    // A certificate the caller trusts directly needs no status, but data that revokes it is not passed over. Each certificate at hand that signed it is
    // asked as its issuer.
    private void CheckPinned(CertView v, TrustAnchor self, CertResults r)
    {
        if (_o.Revocation is not { } data || !(SpokenOf(v) || Named(v)))
        {
            return;
        }

        r.Revocation = JudgeTrusted(v, self, data, target: true);
        AddRevocationResult(r, r.Revocation, false);
    }

    // The same for a trust anchor above the target that another certificate issued: what data says revokes it, or may, decides the path. A self-signed
    // root has no issuer to say so (RFC 5280 §6.1.1 (d)).
    private RevocationReport? CheckAnchorRevocation(CertView anchor, TrustAnchor self, List<RuleResult> path)
    {
        if (_o.Revocation is not { } data || !Named(anchor) || (anchor.SelfIssued && VerifyCert(anchor.Cert, anchor.Cert.PublicKey).IsValid))
        {
            return null;
        }

        RevocationReport report = JudgeTrusted(anchor, self, data, target: false);
        if (report.Status == RevocationStatus.Revoked || report.Contradicted)
        {
            path.Add(new RuleResult(ValidationRule.Revocation, report.Status == RevocationStatus.Revoked ? RuleOutcome.Fail : RuleOutcome.Indeterminate,
                "trust anchor: " + report.Reason, report.Clause));
        }

        return report;
    }

    private RevocationReport JudgeTrusted(CertView v, TrustAnchor self, RevocationData data, bool target)
    {
        var issuers = new List<(IssuerInfo Issuer, TrustAnchor Anchor)>();
        foreach (TrustAnchor a in _o.TrustAnchors)
        {
            if (a is not null && a.Name.Matches(v.Cert.Issuer) && VerifyCert(v.Cert, a.PublicKey).IsValid)
            {
                issuers.Add((new IssuerInfo(a.Name, a.PublicKey, a.Certificate, a.Certificate is null ? null : View(a.Certificate)), a));
            }
        }

        foreach (Certificate c in _st.PoolBySubject(v.Cert.Issuer))
        {
            if (issuers.Count < _l.MaxCandidatesPerCertificate && !issuers.Any(i => i.Issuer.Key.Equals(c.PublicKey)) && VerifyCert(v.Cert, c.PublicKey).IsValid)
            {
                issuers.Add((new IssuerInfo(c.Subject, c.PublicKey, c, View(c)), self));
            }
        }

        _revPolicy.Clear();
        _revNotes.Clear();
        Finding? revoked = null;
        Finding? good = null;
        string? doubt = null;
        bool limited = false;
        foreach ((IssuerInfo issuer, TrustAnchor anchor) in issuers)
        {
            Judgement j = Judge(v, issuer, [v.Cert], anchor, data, _revNotes);
            if (j.Pick is { Status: RevocationStatus.Revoked })
            {
                revoked = j.Pick;
                break;
            }

            good ??= j.Pick;
            doubt ??= j.Doubt ?? j.WeakDoubt;
            limited |= j.Limited;
        }

        // A work limit met while the issuers were sought or the data was read: a revocation may not have been looked at.
        if (revoked is null && doubt is null && (limited || _limit) && Named(v))
        {
            doubt = "supplied data says the certificate is revoked, and a work limit stopped the reading of it";
        }

        // Data that names the certificate and that no issuer at hand could be asked about, or could read, is not passed over. Above the target, data that
        // an issuer at hand did not sign is anyone's claim, as for every certificate of a path.
        if (revoked is null && good is null && doubt is null && (target || issuers.Count == 0) && Named(v))
        {
            doubt = "supplied data says the certificate is revoked, and no certificate at hand is shown to have issued it and can check that data";
        }

        RevocationReport report = (revoked ?? (doubt is null ? good : null)) is { } pick
            ? new RevocationReport(pick.Status, pick.Reason, pick.Clause, pick.Time, pick.RevReason, pick.Source)
            : new RevocationReport(RevocationStatus.Unknown, doubt ?? "no supplied data gives the status of this certificate", "RFC 5280 §6.3.3")
            {
                Contradicted = doubt is not null,
            };
        return report with { Notes = [.. _revNotes], PolicyDecisions = [.. _revPolicy] };
    }
}
