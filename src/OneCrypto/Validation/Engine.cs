using System.Linq;
using System.Collections.Immutable;
using System.Net;
using System.Runtime.CompilerServices;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Validation;

/// <summary>One validation run: builds candidate paths and validates each (RFC 5280 §6.1). Instances are single use.</summary>
internal sealed partial class Engine
{
    private readonly ValidationOptions _o;
    private readonly ValidationLimits _l;
    private readonly RunState _st;
    private readonly List<PathReport> _paths = [];
    private readonly List<RejectedCandidate> _rejected = [];
    private readonly List<IssuerLocation> _locations = [];
    private bool _limit;
    private bool _stop;
    private PathReport? _winner;

    private readonly int _depth;

    public Engine(ValidationOptions options, int depth = 0, RunState? state = null)
    {
        _depth = depth;
        _o = options;
        _l = options.Limits ?? ValidationLimits.Default;
        if (state is null)
        {
            state = new RunState();
            foreach (Certificate c in options.Intermediates)
            {
                state.AddToPool(c);
            }
        }

        _st = state;
    }

    /// <summary>True when this engine, or a CRL-signer validation it started, stopped at a work limit.</summary>
    public bool LimitReached => _limit;

    // The purpose every certificate's extKeyUsage must allow: the caller's, or serverAuth under the server-authentication profile (RFC 5280 §4.2.1.12).
    private string? RequiredEku => _o.RequiredExtendedKeyUsage ?? (_o.WebPki is { RequireServerAuth: true } ? KnownOids.ServerAuth : null);

    public DateTimeOffset RefTime => _o.ReferenceTime;

    // Certificate times have whole-second granularity (RFC 5280 §4.1.2.5), so the reference time is compared to them at that granularity.
    private DateTimeOffset RefSecond => new(_o.ReferenceTime.Ticks - (_o.ReferenceTime.Ticks % TimeSpan.TicksPerSecond), _o.ReferenceTime.Offset);

    // Set while an expired target is judged as of an earlier list or response.
    private DateTimeOffset? _earlierDataTime;

    public DateTimeOffset DataTime => _earlierDataTime ?? _o.RevocationDataTime ?? _o.ReferenceTime;

    public CertView View(Certificate c)
    {
        if (!_st.Views.TryGetValue(c, out CertView? v))
        {
            v = new CertView(c);
            _st.Views[c] = v;
        }

        return v;
    }

    // Null when a budget does not hold the check: that of this validation, or that of the call it is part of.
    private SignatureVerification? Charged<T>(T signed, PublicKeyInfo key, Func<T, PublicKeyInfo, bool, SignatureVerification> verify)
        where T : class
    {
        int units = SignatureBudget.Units(signed, key);
        if (!_st.Signatures.TryCharge(units, _l.MaxSignatureChecks))
        {
            return null;
        }

        if (CallBudget.Current is not { } call)
        {
            return verify(signed, key, _o.Policy.FipsMode);
        }

        if (!call.Verifications.TryGetValue((signed, key, _o.Policy.FipsMode), out SignatureVerification r))
        {
            if (!call.TryCharge(units))
            {
                return null;
            }

            r = verify(signed, key, _o.Policy.FipsMode);
            call.Verifications[(signed, key, _o.Policy.FipsMode)] = r;
        }

        return r;
    }

    private SignatureVerification Cached<T>(T signed, PublicKeyInfo key, Func<T, PublicKeyInfo, bool, SignatureVerification> verify)
        where T : class
    {
        if (_st.SigCache.TryGetValue((signed, key), out SignatureVerification cached))
        {
            return cached;
        }

        if (Charged(signed, key, verify) is not { } r)
        {
            _limit = true;
            return new(SignatureStatus.Malformed, string.Empty, "signature-check limit reached", "limit");
        }

        _st.SigCache[(signed, key)] = r;
        return r;
    }

    /// <summary>Verifies a signature once per certificate and key; the cost of real verifications is limited.</summary>
    public SignatureVerification VerifyCert(Certificate cert, PublicKeyInfo key) => Cached(cert, key, static (c, k, fips) => c.VerifySignature(k, fips));

    public SignatureVerification VerifyCrl(CertificateRevocationList crl, PublicKeyInfo key) => Cached(crl, key, static (c, k, fips) => c.VerifySignature(k, fips));

    public SignatureVerification VerifyOcsp(OcspBasicResponse resp, PublicKeyInfo key) => Cached(resp, key, static (c, k, fips) => c.VerifySignature(k, fips));

    // ------------------------------------------------------------------ path building

    public ValidationReport Run(Certificate target)
    {
        ImmutableArray<RuleResult> targetResults = [];
        var anchors = _o.TrustAnchors.Where(a => a is not null).ToList();
        if (anchors.Count == 0)
        {
            targetResults = [new RuleResult(ValidationRule.PathBuilding, RuleOutcome.Fail, "no trust anchors were supplied", "RFC 5280 §6.1.1 (d)")];
            return Assemble(target, targetResults);
        }

        // A target that is itself a trusted certificate needs no issuer (RFC 5937 §3: the anchor is the trust).
        TrustAnchor? self = anchors.Find(a => a.Certificate is not null && a.Certificate.Equals(target));
        if (self is not null)
        {
            Complete([target], self);
        }
        else
        {
            Extend([target], anchors);
        }

        Settle();

        if (_paths.Count == 0)
        {
            string detail = "no certification path from the target to a trust anchor was found";
            if (_rejected.Count > 0)
            {
                detail += $"; {_rejected.Count} candidate issuer(s) were refused, the first because {_rejected[0].Reason}";
            }

            RuleOutcome outcome = _limit ? RuleOutcome.Indeterminate : RuleOutcome.Fail;
            if (_limit)
            {
                detail += "; a work limit was reached";
            }

            targetResults = [new RuleResult(_limit ? ValidationRule.Limit : ValidationRule.PathBuilding, outcome, detail, "RFC 4158 §2; RFC 5280 §6.1")];
        }

        return Assemble(target, targetResults);
    }

    private ValidationReport Assemble(Certificate target, ImmutableArray<RuleResult> targetResults)
    {
        PathReport? selected = _winner;
        ValidationVerdict verdict;
        if (_winner is not null)
        {
            verdict = ValidationVerdict.Valid;
        }
        else if (_paths.Any(p => p.Verdict == ValidationVerdict.Indeterminate))
        {
            verdict = ValidationVerdict.Indeterminate;
            selected = _preferred is { Verdict: ValidationVerdict.Indeterminate } ? _preferred : _paths.First(p => p.Verdict == ValidationVerdict.Indeterminate);
        }
        else if (_paths.Count > 0 && _limit)
        {
            // A work limit stopped the search before every candidate was tried, so "no path validated" is not proof that none exists (RFC 4158 §3).
            // Saying Invalid here would let a pool full of decoys turn a genuine chain into a rejection.
            verdict = ValidationVerdict.Indeterminate;
            selected = _paths.OrderByDescending(p => p.DecidingIndex).First();
            targetResults = [.. targetResults, new RuleResult(ValidationRule.Limit, RuleOutcome.Indeterminate, "a work limit stopped the path search before a valid path was found; paths tried so far all failed", "RFC 4158 §3; RFC 5280 §6.1")];
        }
        else if (_paths.Count > 0)
        {
            verdict = ValidationVerdict.Invalid;
            selected = _preferred ?? _paths.OrderByDescending(p => p.DecidingIndex).First();
        }
        else
        {
            verdict = _limit ? ValidationVerdict.Indeterminate : ValidationVerdict.Invalid;
        }

        RevocationStatus summary = RevocationStatus.NotChecked;
        if (selected is not null)
        {
            summary = Summarise(selected);
        }

        // AIA caIssuers locations of the certificate that lacked an issuer are surfaced, never fetched (RFC 5280 §4.2.2.1).
        if (_winner is null)
        {
            foreach (CertView v in _dead)
            {
                foreach (string uri in v.AuthorityInfoAccess?.UrisFor(KnownOids.AdCaIssuers) ?? [])
                {
                    _locations.Add(new IssuerLocation(v.Cert, uri));
                }
            }
        }

        return new ValidationReport(
            verdict,
            selected,
            [.. _paths],
            [.. _rejected],
            [.. _locations],
            [.. _dead.Select(d => d.Cert)],
            targetResults,
            _limit,
            _o.ReferenceTime,
            summary,
            _o.RevocationRequired);
    }

    private static RevocationStatus Summarise(PathReport p)
    {
        bool any = false;
        bool unknown = false;
        bool revoked = false;
        foreach (CertificateReport c in p.Certificates)
        {
            switch (c.Revocation.Status)
            {
                case RevocationStatus.Revoked:
                    revoked = true;
                    any = true;
                    break;
                case RevocationStatus.Unknown:
                    unknown = true;
                    any = true;
                    break;
                case RevocationStatus.Good:
                    any = true;
                    break;
            }
        }

        return revoked ? RevocationStatus.Revoked : unknown ? RevocationStatus.Unknown : any ? RevocationStatus.Good : RevocationStatus.NotChecked;
    }

    private readonly List<CertView> _dead = [];

    private int Score(CertView subject, DistinguishedName? _, CertView cand)
    {
        // RFC 4158 §4.2: prefer a candidate whose subjectKeyIdentifier equals the subject's authorityKeyIdentifier,
        // then one valid at the reference time, so the likeliest path is tried first.
        int s = 0;
        ReadOnlyMemory<byte> aki = subject.AuthorityKeyIdentifier?.KeyIdentifier ?? default;
        ReadOnlyMemory<byte>? ski = cand.SubjectKeyIdentifier?.KeyIdentifier;
        if (!aki.IsEmpty && ski is { } k)
        {
            s += k.Span.SequenceEqual(aki.Span) ? 0 : 2;
        }
        else
        {
            s += 1;
        }

        if (cand.Cert.NotBefore > _o.ReferenceTime || cand.Cert.NotAfter < _o.ReferenceTime)
        {
            s += 4;
        }

        // RFC 5280 §6.1.4 (k), (n): a certificate that is not a CA, or whose keyUsage lacks keyCertSign, cannot issue. Such a candidate (typically a
        // decoy a message carries to use up the search budget) is tried after every candidate that can, so it never crowds out the real issuer.
        if (!cand.IsCa || (cand.KeyUsage is { } ku && (ku.Usages & KeyUsages.KeyCertSign) == 0))
        {
            s += 8;
        }

        return s;
    }

    private List<CertView> Candidates(CertView subject, IEnumerable<CertView> chain)
    {
        var list = new List<(int Score, CertView V)>();
        foreach (Certificate pc in _st.PoolBySubject(subject.Cert.Issuer))
        {
            CertView p = View(pc);

            // Loop detection (RFC 4158 §4.1): a certificate may appear once, and so may a subject and key pair (cross-certificates of one key make cycles).
            if (chain.Any(c => ReferenceEquals(c, p) || c.Cert.Equals(p.Cert)
                || (c.Cert.PublicKey.Equals(p.Cert.PublicKey) && c.Cert.Subject.Matches(p.Cert.Subject))))
            {
                continue;
            }

            list.Add((Score(subject, null, p), p));
        }

        return [.. list.OrderBy(x => x.Score).ThenByDescending(x => x.V.Cert.NotAfter).ThenBy(x => Convert.ToHexString(x.V.Cert.Encoded.Span.Slice(0, Math.Min(32, x.V.Cert.Encoded.Length))), StringComparer.Ordinal).Select(x => x.V)];
    }

    private bool Extend(List<Certificate> chain, List<TrustAnchor> anchors)
    {
        if (_stop)
        {
            return false;
        }

        if (++_st.Steps > _l.MaxSearchSteps)
        {
            _limit = true;
            _stop = true;
            return false;
        }

        CertView cur = View(chain[^1]);
        var matching = anchors.Where(a => cur.Cert.Issuer.Matches(a.Name)).ToList();
        // Try anchors whose key identifier matches first, and verifying signatures before failing ones.
        var ordered = matching
            .Select(a => (A: a, Sig: VerifyCert(cur.Cert, a.PublicKey).IsValid ? 0 : 1, Id: AnchorScore(cur, a)))
            .OrderBy(x => x.Sig).ThenBy(x => x.Id).Select(x => x.A).ToList();
        foreach (TrustAnchor a in ordered)
        {
            if (Complete(chain, a))
            {
                return true;
            }

            if (_stop)
            {
                return false;
            }
        }

        if (chain.Count >= _l.MaxPathLength)
        {
            _limit = true;
            return false;
        }

        // Cheaper keys first, otherwise in order of preference: certificates of the issuer's name with dear keys then leave the budget to the others.
        int signatureLength = cur.Cert.Signature.Length;
        List<CertView> cands = [.. Candidates(cur, chain.Select(View)).OrderBy(c => SignatureBudget.Units(c.Cert.PublicKey, signatureLength, 0))];
        int tried = 0;
        bool any = false;
        foreach (CertView cand in cands)
        {
            if (anchors.Any(a => a.Certificate is not null && a.Certificate.Equals(cand.Cert)))
            {
                continue; // reached through the anchor loop
            }

            if (++tried > _l.MaxCandidatesPerCertificate)
            {
                _limit = true;
                break;
            }

            SignatureVerification sv = VerifyCert(cur.Cert, cand.Cert.PublicKey);
            if (!sv.IsValid)
            {
                if (_rejected.Count < 64)
                {
                    _rejected.Add(new RejectedCandidate(cur.Cert, cand.Cert, "its key does not verify the signature: " + (sv.Reason.Length > 0 ? sv.Reason : sv.Status.ToString())));
                }

                continue;
            }

            any = true;
            chain.Add(cand.Cert);
            bool ok = Extend(chain, anchors);
            chain.RemoveAt(chain.Count - 1);
            if (ok)
            {
                return true;
            }

            if (_stop)
            {
                return false;
            }
        }

        if (!any && matching.Count == 0)
        {
            _dead.Add(cur);
        }

        return false;
    }

    private static int AnchorScore(CertView subject, TrustAnchor a)
    {
        ReadOnlyMemory<byte> aki = subject.AuthorityKeyIdentifier?.KeyIdentifier ?? default;
        if (aki.IsEmpty || a.Certificate is null)
        {
            return 1;
        }

        try
        {
            SubjectKeyIdentifier? ski = a.Certificate.Extensions.Get<SubjectKeyIdentifier>();
            if (ski is null)
            {
                return 1;
            }

            return ski.KeyIdentifier.Span.SequenceEqual(aki.Span) ? 0 : 2;
        }
        catch (X509ParseException)
        {
            return 1;
        }
    }

    private bool Complete(List<Certificate> chainFromTarget, TrustAnchor anchor)
    {
        if (_st.Validated >= _l.MaxPathsValidated)
        {
            _limit = true;
            _stop = true;
            return false;
        }

        _st.Validated++;
        PathReport report = ValidatePath(anchor, chainFromTarget);
        if (_paths.Count < _l.MaxReportedPaths)
        {
            _paths.Add(report);
        }

        Harvest(report);
        if (report.Verdict == ValidationVerdict.Valid)
        {
            // A path is taken at once unless the revocation data may say more about its certificates on another path: then the search goes on.
            bool explore = OtherPathsMayTell(report);
            if (!explore && _candidates.Count == 0 && !report.Certificates.Any(c => _revoked.ContainsKey(c.Certificate) || _doubted.ContainsKey(c.Certificate)))
            {
                _winner = report;
                _stop = true;
                return true;
            }

            _candidates.Add((report, explore));
        }

        return false;
    }

    // ------------------------------------------------------------------ what one path learns holds for all

    private readonly Dictionary<Certificate, RevocationReport> _revoked = [];
    private readonly Dictionary<Certificate, RevocationReport> _doubted = [];
    private readonly List<(PathReport Path, bool Explored)> _candidates = [];
    private PathReport? _preferred;

    // Revocation belongs to the certificate, not to the path it was read on: a list whose signer one anchor vouches for and another does not is
    // usable on the first path only, and what it says stands on both.
    private void Harvest(PathReport report)
    {
        foreach (CertificateReport c in report.Certificates)
        {
            RevocationReport r = c.Revocation;
            if (r.Status == RevocationStatus.Revoked)
            {
                // The earliest revocation is kept, so the order in which paths are tried does not show.
                if (!_revoked.TryGetValue(c.Certificate, out RevocationReport? held) || r.RevocationTime < held.RevocationTime)
                {
                    _revoked[c.Certificate] = r;
                }
            }
            else if (r.Contradicted && (!_doubted.TryGetValue(c.Certificate, out RevocationReport? held) || (held.OnlyUnread && !r.OnlyUnread)))
            {
                _doubted[c.Certificate] = r;
            }
        }
    }

    private bool OtherPathsMayTell(PathReport report) => _o.Revocation is not null && report.Certificates.Any(c => !c.IsTrustAnchor
        && (Named(View(c.Certificate)) || (c.Revocation.Status != RevocationStatus.Good && SpokenOf(View(c.Certificate)))));

    // Picks among the paths that validated on their own, after applying to every path what any of them learnt.
    private void Settle()
    {
        if (_winner is not null || (_revoked.Count == 0 && _doubted.Count == 0 && _candidates.Count == 0))
        {
            return;
        }

        for (int i = 0; i < _paths.Count; i++)
        {
            PathReport before = _paths[i];
            PathReport after = Apply(before);
            _paths[i] = after;
            int at = _candidates.FindIndex(c => ReferenceEquals(c.Path, before));
            if (at >= 0)
            {
                _candidates[at] = (after, _candidates[at].Explored);
            }
        }

        PathReport? undecided = null;
        for (int i = 0; i < _candidates.Count; i++)
        {
            (PathReport path, bool explored) = _candidates[i];
            PathReport settled = Apply(path);
            if (settled.Verdict == ValidationVerdict.Valid && explored && _limit)
            {
                // Another path may have said more, and the search stopped before it was read.
                settled = With(settled, settled.Certificates, [.. settled.PathResults,
                    new RuleResult(ValidationRule.Limit, RuleOutcome.Indeterminate, "a work limit stopped the search before all the revocation data was read on every path", "RFC 4158 §3; RFC 5280 §6.3.3")]);
            }

            int at = _paths.FindIndex(p => ReferenceEquals(p, path));
            if (at >= 0)
            {
                _paths[at] = settled;
            }

            if (settled.Verdict == ValidationVerdict.Valid)
            {
                _winner = settled;
                return;
            }

            if (undecided is null || (undecided.Verdict == ValidationVerdict.Invalid && settled.Verdict == ValidationVerdict.Indeterminate))
            {
                undecided = settled;
            }
        }

        _preferred = undecided;
    }

    private PathReport Apply(PathReport path)
    {
        bool changed = false;
        var certificates = new List<CertificateReport>(path.Certificates.Length);
        foreach (CertificateReport c in path.Certificates)
        {
            RevocationReport? take = null;
            if (c.Revocation.Status != RevocationStatus.Revoked)
            {
                if (_revoked.TryGetValue(c.Certificate, out RevocationReport? revoked))
                {
                    take = revoked;
                }
                else if (!c.Revocation.Contradicted && _doubted.TryGetValue(c.Certificate, out RevocationReport? doubted)
                    && !(doubted.OnlyUnread && c.Revocation.Status == RevocationStatus.Good))
                {
                    take = doubted;
                }
            }

            if (take is null)
            {
                certificates.Add(c);
                continue;
            }

            changed = true;
            var results = new CertResults();
            results.List.AddRange(c.Results.Where(static r => r.Rule != ValidationRule.Revocation));
            AddRevocationResult(results, take, false);
            certificates.Add(new CertificateReport(c.Certificate, c.Index, c.IsTrustAnchor, [.. results.List], take));
        }

        return changed ? With(path, [.. certificates], path.PathResults) : path;
    }

    public static bool TryParseIp(string s, out byte[] bytes)
    {
        bytes = [];
        if (s.Length == 0 || !IPAddress.TryParse(s, out IPAddress? ip))
        {
            return false;
        }

        bytes = ip.GetAddressBytes();
        return true;
    }
}
