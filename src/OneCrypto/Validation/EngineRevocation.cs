using System.Linq;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Validation;

/// <summary>The issuer of a certificate in a path, as far as revocation needs it.</summary>
internal sealed record IssuerInfo(DistinguishedName Name, PublicKeyInfo Key, Certificate? Cert, CertView? View);

internal sealed partial class Engine
{
    private const RevocationReasons AllReasons = (RevocationReasons)0x1FE;

    // The algorithm-policy decisions about revocation data seen while checking one certificate, and the reasons data was not used. Both end up in the
    // certificate's RevocationReport.
    private readonly List<PolicyDecision> _revPolicy = [];
    private readonly List<string> _revNotes = [];

    private sealed record Finding(RevocationStatus Status, string Reason, string Clause, string? Source, DateTimeOffset? Time = null, RevocationReason? RevReason = null);

    private RevocationReport CheckRevocation(CertView v, IssuerInfo issuer, Certificate[] path, TrustAnchor anchor)
    {
        _revPolicy.Clear();
        RevocationData? data = _o.Revocation;
        if (data is null || (data.Crls.Count == 0 && data.OcspResponses.Count == 0))
        {
            return new RevocationReport(RevocationStatus.Unknown, "no revocation data was supplied for this certificate", "RFC 5280 §6.3");
        }

        var notes = _revNotes;
        notes.Clear();
        Judgement j = Judge(v, issuer, path, anchor, data, notes);
        // EN 319 102-1 §5.6.2.2.4 step 2: as of a past time, a target that has expired by the data time is judged with data issued while it was valid.
        if (j is { Pick: null, Doubt: null, WeakDoubt: null, Limited: false } && _o.RevocationModel == RevocationModel.PastTime
            && ReferenceEquals(v.Cert, path[^1]) && v.Cert.NotAfter < DataTime)
        {
            j = JudgeWhileValid(v, issuer, path, anchor, data) ?? j;
        }

        if (j.Pick is { } pick)
        {
            return new RevocationReport(pick.Status, pick.Reason, pick.Clause, pick.Time, pick.RevReason, pick.Source) { Notes = [.. notes], PolicyDecisions = [.. _revPolicy] };
        }

        string why = j.Doubt ?? (j.Limited ? "a work limit stopped the reading of the revocation data before all of it was looked at"
            : j.WeakDoubt ?? (notes.Count == 0 ? "no applicable CRL or OCSP response" : string.Join("; ", notes.Distinct().Take(4))));
        return new RevocationReport(RevocationStatus.Unknown, why, "RFC 5280 §6.3.3; RFC 6960 §3.2")
        {
            Notes = [.. notes],
            PolicyDecisions = [.. _revPolicy],
            Contradicted = j.Doubt is not null || j.WeakDoubt is not null,
            OnlyUnread = j.Doubt is null,
        };
    }

    private const int MaxEarlierDataTimes = 8;

    // The data as it stood at the issue date of each list or response issued from the reference time to the certificate's expiry, newest first: the first one
    // that shows the certificate good. All of the data has been read for revocations already.
    private Judgement? JudgeWhileValid(CertView v, IssuerInfo issuer, Certificate[] path, TrustAnchor anchor, RevocationData data)
    {
        IEnumerable<DateTimeOffset> times = data.Crls.Select(static c => c.ThisUpdate).Concat(data.OcspResponses.Select(static o => o.ProducedAt))
            .Where(t => t >= _o.ReferenceTime && t <= v.Cert.NotAfter)
            .Distinct()
            .OrderByDescending(static t => t)
            .Take(MaxEarlierDataTimes);
        foreach (DateTimeOffset time in times)
        {
            _earlierDataTime = time;
            try
            {
                var then = new RevocationData
                {
                    Crls = data.Crls.Where(c => c.ThisUpdate <= time).ToArray(),
                    OcspResponses = data.OcspResponses.Where(o => o.ProducedAt <= time).ToArray(),
                };
                Judgement j = Judge(v, issuer, path, anchor, then, []);
                if (j.Pick is not null)
                {
                    return j;
                }
            }
            finally
            {
                _earlierDataTime = null;
            }
        }

        return null;
    }

    // What the supplied data says about one certificate. Doubt: the data says, or may say, that the certificate is revoked and that could not be settled.
    // WeakDoubt: an authentic list that cannot be processed, and nothing else settles the status.
    private readonly record struct Judgement(Finding? Pick, bool Limited, string? Doubt, string? WeakDoubt);

    private Judgement Judge(CertView v, IssuerInfo issuer, Certificate[] path, TrustAnchor anchor, RevocationData data, List<string> notes)
    {
        // A work limit met while this certificate's data is read means that something supplied was not looked at, and that may have been a revocation:
        // a "good" found beside it does not stand. A revocation that was found does.
        bool limitedBefore = _limit;
        _limit = false;
        // OCSP is read first: a response past its nextUpdate that reports a hold bears on whether the CRLs show an earlier hold lifted.
        var heldAgain = new List<HeldAt>();
        var answeredGood = new List<DateTimeOffset>();
        var releases = new List<(CertificateRevocationList List, bool EveryReason)>();
        var ocspNotes = new List<string>();
        Finding? ocsp = CheckOcsp(v, issuer, path, anchor, data, ocspNotes, heldAgain, answeredGood);
        Finding? crl = CheckCrls(v, issuer, path, anchor, data, notes, heldAgain, releases);
        notes.AddRange(ocspNotes);
        Finding? revoked = crl is { Status: RevocationStatus.Revoked } ? crl : ocsp is { Status: RevocationStatus.Revoked } ? ocsp : null;
        string? doubt = null;
        string? weak = null;
        if (revoked is null)
        {
            revoked = Sweep(v, issuer, path, anchor, data, releases, answeredGood, out doubt, out weak);
        }

        bool limited = _limit;
        _limit |= limitedBefore;
        if (revoked is not null)
        {
            return new Judgement(revoked, limited, null, null);
        }

        Finding? good = limited || doubt is not null ? null
            : ocsp is { Status: RevocationStatus.Good } ? ocsp
            : crl is { Status: RevocationStatus.Good } ? crl
            : null;
        return new Judgement(good, limited, doubt, good is null ? weak : null);
    }

    private static readonly HashSet<string> KnownCrlExtensions = new(StringComparer.Ordinal)
    {
        KnownOids.AuthorityKeyIdentifier, KnownOids.IssuerAltName, KnownOids.CrlNumber, KnownOids.DeltaCrlIndicator,
        KnownOids.IssuingDistributionPoint, KnownOids.FreshestCrl, KnownOids.AuthorityInfoAccess, ExpiredCertsOnCrl,
    };

    private static RevocationReasons BitOf(RevocationReason? r) => r switch
    {
        RevocationReason.KeyCompromise => RevocationReasons.KeyCompromise,
        RevocationReason.CACompromise => RevocationReasons.CACompromise,
        RevocationReason.AffiliationChanged => RevocationReasons.AffiliationChanged,
        RevocationReason.Superseded => RevocationReasons.Superseded,
        RevocationReason.CessationOfOperation => RevocationReasons.CessationOfOperation,
        RevocationReason.CertificateHold => RevocationReasons.CertificateHold,
        RevocationReason.PrivilegeWithdrawn => RevocationReasons.PrivilegeWithdrawn,
        RevocationReason.AACompromise => RevocationReasons.AACompromise,
        _ => RevocationReasons.None,
    };

    // ---------------------------------------------------------------- CRLs (RFC 5280 §6.3)

    // Authentic data saying that the certificate is on hold, as of its thisUpdate: a CRL (with its scope and number) or, with no list, an OCSP response.
    private readonly record struct HeldAt(DateTimeOffset ThisUpdate, CertificateRevocationList? List);

    private Finding? CheckCrls(CertView v, IssuerInfo issuer, Certificate[] path, TrustAnchor anchor, RevocationData data, List<string> notes, List<HeldAt> heldAgain,
        List<(CertificateRevocationList List, bool EveryReason)> releases) // filled with the lists that show the certificate is not on hold
    {
        // Every usable list is read before "good" is answered, so the order of the lists does not matter: a revocation in any of them counts.
        RevocationReasons covered = RevocationReasons.None;
        Finding? good = null;
        // Every hold and every list that could lift one is kept: by date and number together, neither the newest hold nor the newest release stands for the others.
        var holds = new List<(Finding Finding, CertificateRevocationList List)>();
        var deltas = new HashSet<CertificateRevocationList>();
        var removing = new HashSet<CertificateRevocationList>(); // the deltas among them that release the certificate
        var seen = new HashSet<CertificateRevocationList>();
        int used = 0;
        foreach (CertificateRevocationList crl in data.Crls)
        {
            if (crl.IsDelta || !seen.Add(crl))
            {
                continue;
            }

            try
            {
                RevocationReasons coverage = Applicable(v, issuer, crl, out string? why);
                if (coverage == RevocationReasons.None)
                {
                    notes.Add($"a CRL from {crl.Issuer} does not apply: {why}");
                    continue;
                }

                if (!UsableCrl(crl, issuer, path, anchor, out PublicKeyInfo? signerKey, out string? bad, out bool stale) || signerKey is null)
                {
                    notes.Add($"a CRL from {crl.Issuer} is not usable: {bad}");
                    continue;
                }

                if (stale)
                {
                    // RFC 5280 §6.3.3 (a) wants a current CRL, so a stale one cannot show a certificate is good. What it can still show is a revocation that
                    // nothing undoes: §5.3.1 makes every reason except certificateHold final, so a stale but authentic CRL that lists the certificate
                    // for another reason is as good as a current one for that purpose. A hold may have been lifted since, so it is not relied on.
                    Finding? old = StatusOf(FindEntry(v, crl));
                    if (old is { Status: RevocationStatus.Revoked } && old.RevReason != RevocationReason.CertificateHold)
                    {
                        return old with { Reason = old.Reason + $"; the CRL is stale (nextUpdate {crl.NextUpdate:u}) but a revocation for this reason is permanent" };
                    }

                    notes.Add(old is { Status: RevocationStatus.Revoked }
                        ? $"a stale CRL (nextUpdate {crl.NextUpdate:u}) from {crl.Issuer} lists the certificate on hold; the hold may since have been lifted, so it is not relied on"
                        : $"a CRL from {crl.Issuer} is stale (nextUpdate {crl.NextUpdate:u}) and does not list the certificate");
                    continue;
                }

                // Only a current list that applies and verifies counts towards the limit: anything else in the data cannot crowd such a list out.
                if (++used > _l.MaxRevocationObjectsPerCertificate)
                {
                    _limit = true;
                    break;
                }

                // Delta CRLs refine a complete CRL (§5.2.4, §6.3.3 (c)–(d)). Every usable one is read: a revocation in any of them counts, whichever has the
                // highest number, and only removeFromCRL or a later list ends a hold (§5.3.1).
                List<CertificateRevocationList> usable = UsableDeltas(crl, data, signerKey, notes);
                Finding f = StatusOf(FindEntry(v, crl));
                if (f.Status == RevocationStatus.Revoked)
                {
                    if (f.RevReason != RevocationReason.CertificateHold)
                    {
                        return f;
                    }

                    holds.Add((f, crl));
                }

                bool everyReason = (coverage & AllReasons) == AllReasons;
                bool broken = false;
                Finding? afterwards = null; // a delta entry that does not count at the reference time
                foreach (CertificateRevocationList delta in usable)
                {
                    try
                    {
                        deltas.Add(delta);
                        if (FindEntry(v, delta) is not { } entry)
                        {
                            continue;
                        }

                        // A revocation that does not count at the reference time (past-time model) leaves the certificate good there, but not every such entry
                        // ends an earlier hold.
                        Finding? d = entry.Reason == RevocationReason.RemoveFromCrl ? null : StatusOf(entry);
                        if (d is not { Status: RevocationStatus.Revoked })
                        {
                            afterwards = d ?? afterwards;
                            if (EndsAHold(entry) && KeepsExpired(v, delta) && removing.Add(delta))
                            {
                                releases.Add((delta, everyReason));
                            }

                            continue;
                        }

                        if (d.RevReason != RevocationReason.CertificateHold)
                        {
                            return d;
                        }

                        holds.Add((d, delta));
                    }
                    catch (X509ParseException e)
                    {
                        broken = true;
                        notes.Add($"a delta CRL from {delta.Issuer} is not usable: an entry cannot be decoded ({e.Message})");
                    }
                }

                // With a delta that cannot be read, this list cannot show the certificate good.
                if (broken)
                {
                    continue;
                }

                // An issuer may drop a certificate from its lists once it has expired, so a later list shows nothing unless it says it keeps them.
                if (!KeepsExpired(v, crl))
                {
                    notes.Add($"a CRL from {crl.Issuer} was issued after the certificate expired and does not say that it keeps expired certificates");
                    continue;
                }

                // A list too old to show the certificate good at the reference time can still show that a hold was lifted before it. A list that does not
                // speak for every reason releases a hold of its own scope only.
                if (f.Status == RevocationStatus.Good && EndsAHold(FindEntry(v, crl)))
                {
                    releases.Add((crl, everyReason));
                }

                if (_o.RevocationModel == RevocationModel.PastTime && crl.ThisUpdate < _o.ReferenceTime)
                {
                    notes.Add($"a CRL from {crl.Issuer} was issued before the reference time and cannot show the certificate was not revoked then");
                    continue;
                }

                // A hold, if one stands, is answered before "good" is.
                covered |= coverage;
                good = afterwards ?? (f.Status == RevocationStatus.Good ? f : StatusOf(null));
            }
            catch (X509ParseException e)
            {
                // A CRL or CRL entry whose extension cannot be decoded is unusable; it never aborts the validation.
                notes.Add($"a CRL from {crl.Issuer} is not usable: an extension cannot be decoded ({e.Message})");
            }
        }

        // Two delta lists of one scope and number say the same (§5.2.3). Where they do not, the release is not relied on.
        releases.RemoveAll(r => removing.Contains(r.List)
            && deltas.Any(d => !removing.Contains(d) && d.Number == r.List.Number && SameScope(d, r.List)));

        if (holds.Count > 0)
        {
            if (releases.Count > 0)
            {
                AddHoldsFromAnyList(v, issuer, path, anchor, data, heldAgain);
            }

            if (StandingHold(holds, releases, heldAgain) is { } standing)
            {
                return standing;
            }
        }

        if (good is not null && (covered & AllReasons) == AllReasons)
        {
            return good with { Reason = "no applicable CRL lists the certificate, and the CRLs together cover every revocation reason" };
        }

        if (covered != RevocationReasons.None && (covered & AllReasons) != AllReasons)
        {
            notes.Add("the usable CRLs do not cover every revocation reason");
        }

        return null;
    }

    // Every authentic list that applies and reports a hold, current or past its nextUpdate, delta lists with any base included. Such data does not revoke
    // by itself here; it only keeps a release that does not follow it from lifting a hold.
    private void AddHoldsFromAnyList(CertView v, IssuerInfo issuer, Certificate[] path, TrustAnchor anchor, RevocationData data, List<HeldAt> heldAgain)
    {
        foreach (CertificateRevocationList crl in data.Crls)
        {
            try
            {
                if (Applicable(v, issuer, crl, out _) != RevocationReasons.None
                    && UsableCrl(crl, issuer, path, anchor, out PublicKeyInfo? signerKey, out _, out _) && signerKey is not null
                    && StatusOf(FindEntry(v, crl)) is { Status: RevocationStatus.Revoked, RevReason: RevocationReason.CertificateHold })
                {
                    _ = crl.Number; // a number that cannot be decoded throws here, not when lists are compared
                    heldAgain.Add(new HeldAt(crl.ThisUpdate, crl));
                }
            }
            catch (X509ParseException)
            {
                // An unreadable list says nothing.
            }
        }
    }

    // A release follows a hold when its thisUpdate is later. Within one scope the numbers must also rise (RFC 5280 §5.2.3): where date and number
    // contradict each other nothing shows which list came last. Lists of different scopes, lists without a number and OCSP responses are ordered by
    // date alone.
    // A delta CRL may be issued with the same thisUpdate as the list it updates (§5.2.4); its higher number then says which came last.
    private static bool Follows(CertificateRevocationList release, HeldAt hold) =>
        (release.ThisUpdate > hold.ThisUpdate
            || (release.ThisUpdate == hold.ThisUpdate && release.IsDelta && hold.List is { } before && SameScope(release, before) && release.Number > before.Number))
        && !(hold.List is { } list && SameScope(release, list) && release.Number is { } later && list.Number is { } earlier && later <= earlier);

    // A hold is lifted by a list that does not name the certificate, or a delta list that removes it, that follows the list with the hold, is not dated
    // after the reference time (RFC 5280 §6.3.3: the status asked about is that of the reference time) and also follows all other data that reports the
    // certificate on hold. Returns the newest hold that nothing lifts, saying why a release did not count, or null.
    private Finding? StandingHold(List<(Finding Finding, CertificateRevocationList List)> holds, List<(CertificateRevocationList List, bool EveryReason)> releases, List<HeldAt> heldAgain)
    {
        foreach ((Finding finding, CertificateRevocationList list) in holds.OrderByDescending(static h => h.List.ThisUpdate).ThenBy(static h => h.Finding.Time))
        {
            var held = new HeldAt(list.ThisUpdate, list);
            CertificateRevocationList? contradicting = null;
            DateTimeOffset? afterReference = null; // the earliest release dated after the reference time
            (DateTimeOffset Release, DateTimeOffset Held)? overtaken = null; // the newest release that later data on hold overrides, and that data
            bool lifted = false;
            foreach ((CertificateRevocationList release, bool everyReason) in releases)
            {
                // A list that does not speak for every reason releases only a hold of its own scope.
                if (release.ThisUpdate < list.ThisUpdate || (release.ThisUpdate == list.ThisUpdate && !release.IsDelta) || (!everyReason && !SameScope(release, list)))
                {
                    continue;
                }

                if (!Follows(release, held))
                {
                    if (contradicting is null || release.ThisUpdate > contradicting.ThisUpdate
                        || (release.ThisUpdate == contradicting.ThisUpdate && release.Number > contradicting.Number))
                    {
                        contradicting = release;
                    }

                    continue;
                }

                if (release.ThisUpdate > _o.ReferenceTime)
                {
                    if (afterReference is null || release.ThisUpdate < afterReference)
                    {
                        afterReference = release.ThisUpdate;
                    }

                    continue;
                }

                DateTimeOffset? again = heldAgain.Where(h => !Follows(release, h)).Max(static h => (DateTimeOffset?)h.ThisUpdate);
                if (again is { } at)
                {
                    if (overtaken is not { } o || release.ThisUpdate > o.Release || (release.ThisUpdate == o.Release && at > o.Held))
                    {
                        overtaken = (release.ThisUpdate, at);
                    }

                    continue;
                }

                lifted = true;
                break;
            }

            if (lifted)
            {
                continue;
            }

            if (overtaken is { } x)
            {
                return finding with
                {
                    Reason = finding.Reason + $"; the release with thisUpdate {x.Release:u} does not count, because data with thisUpdate {x.Held:u}, current or past its "
                        + "nextUpdate, says the certificate is on hold and the release does not follow it (RFC 5280 §5.3.1)",
                };
            }

            if (afterReference is { } after)
            {
                return finding with
                {
                    Reason = finding.Reason + $"; the release with thisUpdate {after:u} does not count, because it is later than the time asked about "
                        + $"({_o.ReferenceTime:u}) and does not show that the hold had ended by then (RFC 5280 §6.3.3)",
                };
            }

            return contradicting is null
                ? finding
                : finding with
                {
                    Reason = finding.Reason + $"; a list with a later thisUpdate ({contradicting.ThisUpdate:u}) does not name it, but its cRLNumber {contradicting.Number} does not exceed "
                        + $"{list.Number} of the list with the hold, so it does not show that the hold was lifted (RFC 5280 §5.2.3)",
                };
        }

        return null;
    }

    // The scope of a list (RFC 5280 §5.2.3, §5.2.4): its issuer and its issuingDistributionPoint.
    private static bool SameScope(CertificateRevocationList a, CertificateRevocationList b)
    {
        Extension? x = a.Extensions.Find(KnownOids.IssuingDistributionPoint);
        Extension? y = b.Extensions.Find(KnownOids.IssuingDistributionPoint);
        return a.Issuer.Matches(b.Issuer) && (x is null ? y is null : y is not null && x.Value.Span.SequenceEqual(y.Value.Span));
    }

    private static RevocationReasons Applicable(CertView v, IssuerInfo issuer, CertificateRevocationList crl, out string? why)
    {
        why = null;
        IssuingDistributionPoint? idp;
        try
        {
            idp = crl.IssuingDistributionPoint;
        }
        catch (X509ParseException)
        {
            why = "issuingDistributionPoint is malformed";
            return RevocationReasons.None;
        }

        bool direct = crl.Issuer.Matches(v.Cert.Issuer);
        if (idp?.OnlyContainsAttributeCerts == true)
        {
            why = "it covers attribute certificates only";
            return RevocationReasons.None;
        }

        if (idp?.OnlyContainsUserCerts == true && v.IsCa)
        {
            why = "it covers end-entity certificates only";
            return RevocationReasons.None;
        }

        if (idp?.OnlyContainsCACerts == true && !v.IsCa)
        {
            why = "it covers CA certificates only";
            return RevocationReasons.None;
        }

        if (!direct && idp?.IndirectCrl != true)
        {
            why = "its issuer is not the certificate's issuer and it is not an indirect CRL";
            return RevocationReasons.None;
        }

        IReadOnlyList<DistributionPoint>? dps = v.CrlDistributionPoints?.Points;
        RevocationReasons dpReasons = AllReasons;
        if (dps is null || dps.Count == 0)
        {
            if (!direct)
            {
                why = "the certificate names no CRL issuer other than its own";
                return RevocationReasons.None;
            }

            if (idp?.DistributionPoint is not null)
            {
                why = "the CRL is scoped to a distribution point the certificate does not name";
                return RevocationReasons.None;
            }
        }
        else
        {
            DistributionPoint? match = null;
            foreach (DistributionPoint dp in dps)
            {
                if (DpMatches(v, dp, idp, crl, direct))
                {
                    match = dp;
                    break;
                }
            }

            if (match is null)
            {
                why = "no distribution point of the certificate matches the CRL's issuingDistributionPoint";
                return RevocationReasons.None;
            }

            dpReasons = match.Reasons ?? AllReasons;
        }

        RevocationReasons cov = dpReasons & (idp?.OnlySomeReasons ?? AllReasons) & AllReasons;
        if (cov == RevocationReasons.None)
        {
            why = "its reason scope is disjoint from the certificate's";
        }

        return cov;
    }

    private static bool DpMatches(CertView v, DistributionPoint dp, IssuingDistributionPoint? idp, CertificateRevocationList crl, bool direct)
    {
        if (dp.CrlIssuer is { Count: > 0 } issuers)
        {
            bool named = false;
            foreach (GeneralName g in issuers)
            {
                if (g.Kind == GeneralNameKind.DirectoryName)
                {
                    try
                    {
                        if (g.DirectoryName?.Matches(crl.Issuer) == true)
                        {
                            named = true;
                        }
                    }
                    catch (X509ParseException)
                    {
                    }
                }
            }

            if (!named)
            {
                return false;
            }
        }
        else if (!direct)
        {
            return false;
        }

        if (idp?.DistributionPoint is not { } iname)
        {
            return true;
        }

        if (dp.Name is not { } dname)
        {
            return false;
        }

        return DpNamesIntersect(dname, iname, crl.Issuer, dp.CrlIssuer);
    }

    private static bool DpNamesIntersect(DistributionPointName a, DistributionPointName b, DistinguishedName crlIssuer, IReadOnlyList<GeneralName>? dpCrlIssuer)
    {
        if (a.FullName is not null && b.FullName is not null)
        {
            return a.FullName.Any(x => b.FullName.Any(y => x.Equals(y) || NamesEqual(x, y)));
        }

        if (a.FullName is null && b.FullName is null)
        {
            return a.RelativeName.Span.SequenceEqual(b.RelativeName.Span);
        }

        // One is a name relative to the CRL issuer: complete it with the issuer's name (§4.2.1.13).
        DistributionPointName full = a.FullName is not null ? a : b;
        DistributionPointName rel = a.FullName is null ? a : b;
        foreach (GeneralName g in full.FullName!)
        {
            if (g.Kind != GeneralNameKind.DirectoryName)
            {
                continue;
            }

            try
            {
                DistinguishedName? dn = g.DirectoryName;
                if (dn is null)
                {
                    continue;
                }

                var parts = new List<byte[]>();
                foreach (RelativeDistinguishedName r in crlIssuer.Rdns)
                {
                    parts.Add(r.Encoded.ToArray());
                }

                parts.Add(Asn1.DerWriter.Tlv(0x31, rel.RelativeName.ToArray()));
                DistinguishedName built = DistinguishedName.Parse(Asn1.DerWriter.Sequence([.. parts]));
                if (built.Matches(dn))
                {
                    return true;
                }
            }
            catch (X509ParseException)
            {
            }
        }

        return false;
    }

    private static bool NamesEqual(GeneralName x, GeneralName y)
    {
        if (x.Kind != y.Kind)
        {
            return false;
        }

        if (x.Kind == GeneralNameKind.DirectoryName)
        {
            try
            {
                return x.DirectoryName?.Matches(y.DirectoryName) == true;
            }
            catch (X509ParseException)
            {
                return false;
            }
        }

        return x.Value is not null && string.Equals(x.Value, y.Value, StringComparison.OrdinalIgnoreCase);
    }

    private bool UsableCrl(CertificateRevocationList crl, IssuerInfo issuer, Certificate[] path, TrustAnchor anchor, out PublicKeyInfo? signerKey, out string? why, out bool stale,
        bool ignoreCritical = false) // only to ask whether a list that cannot be processed is authentic
    {
        signerKey = null;
        why = null;
        stale = false;
        foreach (Extension e in crl.Extensions)
        {
            if (!ignoreCritical && e.Critical && !KnownCrlExtensions.Contains(e.Oid))
            {
                why = $"critical CRL extension {e.Oid} is not recognised";
                return false;
            }
        }

        if (crl.Extensions.HasDuplicates)
        {
            why = "a CRL extension appears more than once";
            return false;
        }

        if (CriticalEntryExtension(crl) is { } entryExt)
        {
            why = entryExt;
            return false;
        }

        if (_o.StrictStructure)
        {
            // RFC 5280 §5.2.3: cRLNumber is mandatory and never critical. §5.3: a serial number is listed once.
            Extension? number = crl.Extensions.Find(KnownOids.CrlNumber);
            if (number is null || number.Critical)
            {
                why = number is null ? "the CRL has no cRLNumber" : "cRLNumber is marked critical";
                return false;
            }

            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (RevokedCertificate e in crl.Entries)
            {
                if (!seen.Add(Convert.ToHexString(e.SerialNumber.Span)) && !crl.IsIndirect)
                {
                    why = "the CRL lists a serial number twice";
                    return false;
                }
            }
        }

        // Freshness at the revocation-data time (§6.3.3 (a)(1)); §5.1.2.5 makes nextUpdate mandatory.
        if (crl.ThisUpdate > DataTime)
        {
            why = $"thisUpdate {crl.ThisUpdate:u} is after the time the data is judged at";
            return false;
        }

        if (crl.NextUpdate is not { } next)
        {
            why = "the CRL has no nextUpdate";
            return false;
        }

        // A stale CRL is still authenticated below (only then may it be read at all); the caller decides what a stale CRL can show.
        stale = next < DataTime;

        // Find the signer.
        bool direct = crl.Issuer.Matches(issuer.Name);
        if (direct)
        {
            // The issuing certificate may be the CRL signer; when its keyUsage rules that out, or its key does not verify the CRL,
            // another certificate of the same name may hold the CRL signing key (RFC 5280 §6.3.3 (f), PKITS 4.4.19).
            if (issuer.View?.KeyUsage is { } ku && (ku.Usages & KeyUsages.CrlSign) == 0)
            {
                why = "the issuing certificate's keyUsage lacks cRLSign";
            }
            else
            {
                SignatureVerification sv = VerifyCrl(crl, issuer.Key);
                if (sv.IsValid)
                {
                    string? refused = PkiSignaturePolicy(crl.SignatureAlgorithm, issuer.Key, "CRL");
                    if (refused is null)
                    {
                        signerKey = issuer.Key;
                        return true;
                    }

                    why = refused;
                }
                else
                {
                    why = "signature does not verify with the issuing certificate's key: " + sv.Reason;
                }
            }
        }

        // An indirect CRL or a separate CRL signer: its certificate must itself be valid (§6.3.3 (f)).
        var candidates = new List<Certificate>(_st.PoolBySubject(crl.Issuer));
        candidates.AddRange(path);
        if (anchor.Certificate is not null)
        {
            candidates.Add(anchor.Certificate);
        }
        foreach (Certificate c in candidates)
        {
            if (!c.Subject.Matches(crl.Issuer))
            {
                continue;
            }

            if (!VerifyCrl(crl, c.PublicKey).IsValid)
            {
                continue;
            }

            CertView cv = View(c);
            if (cv.KeyUsage is { } ku2 && (ku2.Usages & KeyUsages.CrlSign) == 0)
            {
                why = "the CRL signer's keyUsage lacks cRLSign";
                continue;
            }

            if (PkiSignaturePolicy(crl.SignatureAlgorithm, c.PublicKey, "CRL") is { } refusedBySigner)
            {
                why = refusedBySigner;
                continue;
            }

            // RFC 5280 §6.3.3 (f): the signer's certificate must itself be valid, and that includes its validity period. Checking it first spares a nested
            // path search for the expired reissues of a signing key that a pool of old certificates holds.
            // In the past-time model the data is collected later, and its signer may have been certified after the time asked about; it is then validated
            // at the time it signed the list.
            DateTimeOffset at = _o.ReferenceTime;
            if (_o.RevocationModel == RevocationModel.PastTime && RefSecond < c.NotBefore && crl.ThisUpdate >= c.NotBefore && crl.ThisUpdate <= c.NotAfter)
            {
                at = crl.ThisUpdate;
            }
            else if (RefSecond < c.NotBefore || RefSecond > c.NotAfter)
            {
                why = "the CRL signer's certificate is not valid at the reference time";
                continue;
            }

            // A list dated after the certificate expired counts only if the signing key was certified again for the time the list was issued.
            if (crl.ThisUpdate > c.NotAfter && !CertifiedAt(c, crl.ThisUpdate, candidates, anchor))
            {
                why = "the CRL is dated after its signer's certificate expired, and no other certificate of that name and key was valid then";
                continue;
            }

            string? bad = ValidateSigner(c, anchor, at);
            if (bad is null)
            {
                signerKey = c.PublicKey;
                return true;
            }

            why = "the CRL signer's certificate is not valid: " + bad;
        }

        why ??= "no certificate that verifies the CRL's signature was found";
        return false;
    }

    // RFC 5280 §5.3: a CRL with a critical entry extension the application cannot process must not be used for any certificate, listed or not.
    private static string? CriticalEntryExtension(CertificateRevocationList crl)
    {
        try
        {
            foreach (RevokedCertificate entry in crl.Entries)
            {
                foreach (Extension e in entry.Extensions)
                {
                    if (e.Critical && e.Oid is not (KnownOids.CrlReason or KnownOids.InvalidityDate or KnownOids.CertificateIssuer))
                    {
                        return $"critical CRL entry extension {e.Oid} is not recognised";
                    }
                }
            }
        }
        catch (X509ParseException)
        {
            return "a CRL entry is malformed";
        }

        return null;
    }

    // RFC 5280 §6.3.3 (f): the CRL signer's path must end at the trust anchor of the certificate's own path, so the sub-validation trusts that anchor alone.
    // Otherwise any other trusted root could certify a key for the CA's name and vouch for the CA's certificates.
    private string? ValidateSigner(Certificate signer, TrustAnchor anchor, DateTimeOffset at)
    {
        // One answer per signer, anchor and nesting depth for the whole validation: a pool holding many certificates for the signing key would otherwise
        // be validated again from every nested level.
        var key = (signer, anchor, _depth, at);
        if (_st.SignerCache.TryGetValue(key, out string? cached))
        {
            return cached;
        }

        if (_st.SignerValidations >= _l.MaxSignerValidations)
        {
            _limit = true;
            return $"the limit of {_l.MaxSignerValidations} CRL signer validations was reached";
        }

        _st.SignerValidations++;
        _st.SignerCache[key] = "validation of this signer is in progress";
        var sub = new ValidationOptions
        {
            TrustAnchors = [anchor],
            Intermediates = _o.Intermediates,
            ReferenceTime = at,
            Policy = _o.Policy,
            ApplyAnchorNameConstraints = _o.ApplyAnchorNameConstraints,
            StrictAnchorStructure = _o.StrictAnchorStructure,
            CheckAnchorValidity = _o.CheckAnchorValidity,
            StrictStructure = false,
            Limits = _l,
            // The signer's own status matters (PKITS 4.4.21), but its CRLs are not chased further than a few levels.
            Revocation = _depth < 3 ? _o.Revocation : null,
            RevocationRequired = _depth < 3 ? _o.RevocationRequired : RevocationScope.None,
            UnknownRevocationIsFatal = _depth < 3 && _o.UnknownRevocationIsFatal,
            RevocationModel = _o.RevocationModel,
            RevocationDataTime = DataTime,
        };
        var engine = new Engine(sub, _depth + 1, _st);
        ValidationReport rep = engine.Run(signer);
        if (engine.LimitReached)
        {
            _limit = true;
        }

        string? result = rep.IsValid ? null : rep.DecidingRule?.Reason ?? "no path to a trust anchor";
        _st.SignerCache[key] = result;
        return result;
    }

    // The algorithm policy for the signature on a CRL or OCSP response: the same question, with the same rule ids, as for a certificate's signature
    // (a PKI signature, so SHA-1 is judged by the PKI cutoff). Findings go to the certificate's RevocationReport; a refusal returns the reason.
    private string? PkiSignaturePolicy(AlgorithmIdentifier algorithm, PublicKeyInfo signerKey, string what)
    {
        Policy.PolicyReport pr = _o.Policy.CheckSignature(algorithm, signerKey, CryptoUse.VerifyPki, DataTime);
        PolicyDecision? refused = null;
        foreach (PolicyDecision d in pr.Findings)
        {
            if (!_revPolicy.Contains(d))
            {
                _revPolicy.Add(d);
            }

            if (d.Verdict == PolicyVerdict.Rejected)
            {
                refused ??= d;
            }
        }

        return refused is { } r ? $"the {what} signature is refused by the {_o.Policy.Name} policy ({r.Rule}): {r.Reason}" : null;
    }

    private List<CertificateRevocationList> UsableDeltas(CertificateRevocationList baseCrl, RevocationData data, PublicKeyInfo signerKey, List<string> notes)
    {
        System.Numerics.BigInteger? baseNo = baseCrl.Number;
        var usable = new List<CertificateRevocationList>();
        foreach (CertificateRevocationList d in data.Crls)
        {
            if (!d.IsDelta || !d.Issuer.Matches(baseCrl.Issuer))
            {
                continue;
            }

            // A delta CRL whose numbering cannot be decoded is skipped on its own; it does not make the base CRL unusable.
            System.Numerics.BigInteger? dNo;
            System.Numerics.BigInteger? dBase;
            try
            {
                dNo = d.Number;
                dBase = d.BaseNumber;
            }
            catch (X509ParseException)
            {
                notes.Add("a delta CRL has an extension that cannot be decoded");
                continue;
            }

            if (baseNo is null || dNo is null || dBase is null || dBase > baseNo || dNo <= baseNo)
            {
                continue;
            }

            if (!SameScope(baseCrl, d))
            {
                continue;
            }

            if (d.ThisUpdate > DataTime || d.NextUpdate is not { } n || n < DataTime)
            {
                notes.Add("a delta CRL is not current");
                continue;
            }

            if (d.Extensions.Any(e => e.Critical && !KnownCrlExtensions.Contains(e.Oid)) || CriticalEntryExtension(d) is not null || !VerifyCrl(d, signerKey).IsValid
                || PkiSignaturePolicy(d.SignatureAlgorithm, signerKey, "delta CRL") is not null)
            {
                notes.Add("a delta CRL failed its checks");
                continue;
            }

            usable.Add(d);
        }

        return usable;
    }

    // What one list's entry for the certificate, or the lack of one, says.
    private Finding StatusOf(RevokedCertificate? entry)
    {
        string src = "CRL";
        if (entry is null)
        {
            return new Finding(RevocationStatus.Good, "not listed", "RFC 5280 §6.3.3", src);
        }

        // RFC 5280 §6.3.3 (i)-(j): a certificate found on the CRL takes the entry's status whatever its reason. The CRL's reason scope
        // (onlySomeReasons) only decides which reasons the CRL speaks for when it does NOT list the certificate.
        RevocationReason? reason = entry.Reason;
        DateTimeOffset when = entry.RevocationDate;
        if (_o.RevocationModel == RevocationModel.PastTime && when > _o.ReferenceTime && !CompromiseReason(reason))
        {
            return new Finding(RevocationStatus.Good, $"revoked at {when:u}, after the reference time, for a reason that does not reach back (past-time model)", "ETSI EN 319 102-1 §5.6.2.1", src);
        }

        string why = $"listed on a CRL as revoked at {when:u}" + (reason is { } r ? $", reason {r}" : string.Empty);
        return new Finding(RevocationStatus.Revoked, why, "RFC 5280 §6.3.3", src, when, reason);
    }

    // Whether a later list with this entry, or none, for a certificate that does not count as revoked shows that an earlier hold ended. In the past-time
    // model an entry dated after the reference time may carry any reason. A new certificateHold begins only after the earlier one ended; a revocation for
    // good can follow a hold that was never lifted.
    private static bool EndsAHold(RevokedCertificate? entry) => entry is null || entry.Reason is RevocationReason.CertificateHold or RevocationReason.RemoveFromCrl;

    private static bool CompromiseReason(RevocationReason? r) =>
        r is null or RevocationReason.Unspecified or RevocationReason.KeyCompromise or RevocationReason.CACompromise or RevocationReason.AACompromise;

    private static RevokedCertificate? FindEntry(CertView v, CertificateRevocationList crl)
    {
        if (!crl.IsIndirect)
        {
            // Serial numbers are integers (a negative one is legal in a CRL), so "FF" and "00FF" are different numbers.
            RevokedCertificate? hit = crl.Find(v.Cert.SerialNumber.Span);
            if (hit is null || hit.SerialNumberValue == v.Cert.SerialNumberValue)
            {
                return hit;
            }

            return crl.Entries.FirstOrDefault(e => e.SerialNumberValue == v.Cert.SerialNumberValue);
        }

        DistinguishedName current = crl.Issuer;
        foreach (RevokedCertificate e in crl.Entries)
        {
            if (e.CertificateIssuer is { } names)
            {
                foreach (GeneralName g in names)
                {
                    if (g.Kind == GeneralNameKind.DirectoryName)
                    {
                        try
                        {
                            current = g.DirectoryName ?? current;
                        }
                        catch (X509ParseException)
                        {
                        }

                        break;
                    }
                }
            }

            if (current.Matches(v.Cert.Issuer) && e.SerialNumberValue == v.Cert.SerialNumberValue)
            {
                return e;
            }
        }

        return null;
    }

    // ---------------------------------------------------------------- OCSP (RFC 6960)

    private Finding? CheckOcsp(CertView v, IssuerInfo issuer, Certificate[] path, TrustAnchor anchor, RevocationData data, List<string> notes, List<HeldAt> heldAgain,
        List<DateTimeOffset> answeredGood)
    {
        Finding? good = null;
        var seen = new HashSet<OcspBasicResponse>();
        int used = 0;
        foreach (OcspBasicResponse resp in data.OcspResponses)
        {
            if (!seen.Add(resp))
            {
                continue;
            }

            foreach (OcspSingleResponse s in resp.Responses)
            {
                if (!CertIdMatches(s.CertId, v.Cert, issuer))
                {
                    continue;
                }

                PublicKeyInfo? key = AuthoriseResponder(resp, v, issuer, path, anchor, data, out string? why);
                if (key is null)
                {
                    notes.Add("an OCSP response is not usable: " + why);
                    continue;
                }

                SignatureVerification sv = VerifyOcsp(resp, key);
                if (!sv.IsValid)
                {
                    notes.Add("an OCSP response signature does not verify: " + sv.Reason);
                    continue;
                }

                if (PkiSignaturePolicy(resp.SignatureAlgorithm, key, "OCSP response") is { } refused)
                {
                    notes.Add("an OCSP response is not usable: " + refused);
                    continue;
                }

                // RFC 6960 §3.2 (5): thisUpdate must not be in the future; the response is current until nextUpdate.
                if (s.ThisUpdate > DataTime)
                {
                    notes.Add($"an OCSP response is not yet valid (thisUpdate {s.ThisUpdate:u})");
                    continue;
                }

                DateTimeOffset until = s.NextUpdate ?? s.ThisUpdate + _o.OcspMaxAge;
                if (until < DataTime)
                {
                    // Not relied on for the status, but a release of a hold has to be later than this.
                    if (s.Status == OcspCertStatus.Revoked && s.RevocationReason == RevocationReason.CertificateHold
                        && !(_o.RevocationModel == RevocationModel.PastTime && (s.RevocationTime ?? s.ThisUpdate) > _o.ReferenceTime))
                    {
                        heldAgain.Add(new HeldAt(s.ThisUpdate, null));
                    }

                    notes.Add($"an OCSP response is stale (valid until {until:u})");
                    continue;
                }

                // Only a current, verified answer about this certificate counts towards the limit.
                if (++used > _l.MaxRevocationObjectsPerCertificate)
                {
                    _limit = true;
                    return good;
                }

                switch (s.Status)
                {
                    case OcspCertStatus.Revoked:
                        DateTimeOffset when = s.RevocationTime ?? s.ThisUpdate;
                        if (_o.RevocationModel == RevocationModel.PastTime && when > _o.ReferenceTime && !CompromiseReason(s.RevocationReason))
                        {
                            good ??= new Finding(RevocationStatus.Good, $"revoked at {when:u}, after the reference time, for a reason that does not reach back (past-time model)", "ETSI EN 319 102-1 §5.6.2.1", "OCSP");
                            break;
                        }

                        return new Finding(RevocationStatus.Revoked, $"OCSP says revoked at {when:u}" + (s.RevocationReason is { } rr ? $", reason {rr}" : string.Empty), "RFC 6960 §2.2", "OCSP", when, s.RevocationReason);
                    case OcspCertStatus.Good:
                        if (!KeepsExpired(v, resp, s))
                        {
                            notes.Add("an OCSP response was issued after the certificate expired and has no archive cutoff that covers it");
                            break;
                        }

                        if (s.ThisUpdate <= _o.ReferenceTime)
                        {
                            answeredGood.Add(s.ThisUpdate);
                        }

                        if (_o.RevocationModel == RevocationModel.PastTime && s.ThisUpdate < _o.ReferenceTime)
                        {
                            notes.Add("an OCSP response predates the reference time");
                            break;
                        }

                        good ??= new Finding(RevocationStatus.Good, "OCSP says good", "RFC 6960 §2.2", "OCSP");
                        break;
                    default:
                        notes.Add("the OCSP responder does not know the certificate (status unknown)");
                        break;
                }
            }
        }

        return good;
    }

    private static bool CertIdMatches(OcspCertId id, Certificate cert, IssuerInfo issuer)
    {
        if (!SignatureAlgorithms.TryHash(id.HashAlgorithm.Oid, out HashAlgorithmName h))
        {
            return false;
        }

        ReadOnlySpan<byte> a = id.SerialNumber.Span;
        ReadOnlySpan<byte> b = cert.SerialNumber.Span;
        while (a.Length > 1 && a[0] == 0)
        {
            a = a[1..];
        }

        while (b.Length > 1 && b[0] == 0)
        {
            b = b[1..];
        }

        return a.SequenceEqual(b)
            && CryptographicOperations.HashData(h, cert.Issuer.Encoded.Span).AsSpan().SequenceEqual(id.IssuerNameHash.Span)
            && CryptographicOperations.HashData(h, issuer.Key.KeyBits.Span).AsSpan().SequenceEqual(id.IssuerKeyHash.Span);
    }

    private PublicKeyInfo? AuthoriseResponder(OcspBasicResponse resp, CertView subject, IssuerInfo issuer, Certificate[] path, TrustAnchor anchor, RevocationData data, out string? why)
    {
        why = null;
        OcspResponderId rid = resp.ResponderId;
        bool byIssuer = rid.Name is not null
            ? rid.Name.Matches(issuer.Name)
            : CryptographicOperations.HashData(HashAlgorithmName.SHA1, issuer.Key.KeyBits.Span).AsSpan().SequenceEqual(rid.KeyHash.Span);
        if (byIssuer)
        {
            return issuer.Key; // RFC 6960 §4.2.2.2 (1): signed by the CA that issued the certificate
        }

        foreach (Certificate t in _o.TrustedOcspResponders)
        {
            if (rid.Matches(t))
            {
                return t.PublicKey; // §4.2.2.2 (2): a responder the caller trusts directly
            }
        }

        // §4.2.2.2 (3): a delegated responder holds a certificate issued by the CA, with id-kp-OCSPSigning.
        // While a responder's own status is asked about, only the issuer and trusted responders answer.
        var candidates = new List<Certificate>();
        if (!_askingAboutResponder)
        {
            candidates.AddRange(resp.Certificates);
            candidates.AddRange(rid.Name is not null ? _st.PoolBySubject(rid.Name) : _st.PoolByKeyHash(rid.KeyHash.Span));
        }

        foreach (Certificate c in candidates)
        {
            if (!rid.Matches(c))
            {
                continue;
            }

            if (!VerifyCert(c, issuer.Key).IsValid)
            {
                why = "the responder certificate was not issued by the certificate's issuer";
                continue;
            }

            if (PkiSignaturePolicy(c.SignatureAlgorithm, issuer.Key, "responder certificate") is { } refusedCert)
            {
                why = refusedCert;
                continue;
            }

            CertView cv = View(c);
            if (cv.ExtendedKeyUsage is null || !cv.ExtendedKeyUsage.Purposes.Contains(KnownOids.OcspSigning))
            {
                why = "the responder certificate lacks id-kp-OCSPSigning";
                continue;
            }

            if (DataTime < c.NotBefore || DataTime > c.NotAfter)
            {
                why = "the responder certificate is not valid at the time the response is judged";
                continue;
            }

            if (cv.KeyUsage is { } ku && (ku.Usages & (KeyUsages.DigitalSignature | KeyUsages.NonRepudiation)) == 0)
            {
                why = "the responder certificate's keyUsage does not allow signatures";
                continue;
            }

            if (c.PublicKey.Equals(subject.Cert.PublicKey)
                && (c.Subject.Matches(subject.Cert.Subject) || subject.ExtendedKeyUsage?.Purposes.Contains(KnownOids.OcspSigning) == true))
            {
                why = "a delegated responder cannot answer about its own certificate";
                continue;
            }

            // RFC 6960 §4.2.2.2.1: without id-pkix-ocsp-nocheck the responder certificate's own status matters. Where the supplied data speaks to it, it
            // decides, with or without nocheck; where nothing does, the RFC leaves trusting it to the client, which we do and say so in the report.
            var own = new List<string>();
            _askingAboutResponder = true;
            Judgement status = Judge(cv, issuer, path, anchor, data, own);
            _askingAboutResponder = false;
            if (status.Pick is { Status: RevocationStatus.Revoked } r)
            {
                why = "the responder certificate is revoked: " + r.Reason;
                continue;
            }

            if (status.Doubt is { } doubt)
            {
                why = "the responder certificate's status is not settled: " + doubt;
                continue;
            }

            if (status.Pick is null && cv.Cert.Extensions.Find(KnownOids.OcspNoCheck) is null)
            {
                _revNotes.Add("the delegated OCSP responder certificate has no id-pkix-ocsp-nocheck and no supplied data gives its status; it is trusted as RFC 6960 §4.2.2.2.1 leaves to the client");
            }

            return c.PublicKey;
        }

        why ??= "the response is signed by a responder that is neither the issuer, a trusted responder nor a delegated responder";
        return null;
    }
}
