using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Wire.Xml;

/// <summary>The outcome of one check.</summary>
public enum XmlCheckStatus
{
    /// <summary>The check passed.</summary>
    Passed = 0,
    /// <summary>The check passed but the policy flags the algorithm (for example SHA-1 on data from before its cutoff).</summary>
    Warning = 1,
    /// <summary>The check failed; the signature is not valid.</summary>
    Failed = 2,
}

/// <summary>One rule the verifier applied, with the specification clause it comes from.</summary>
/// <param name="Rule">A short stable name, such as <c>reference-digest</c> or <c>signature-value</c>.</param>
/// <param name="Status">The outcome.</param>
/// <param name="Reason">What was found.</param>
/// <param name="Reference">The clause, such as <c>XML Signature §3.2.2</c>.</param>
public sealed record XmlCheck(string Rule, XmlCheckStatus Status, string Reason, string Reference);

/// <summary>What the caller supplies to verify an XML signature. Nothing in the document chooses the key.</summary>
public sealed class XmlVerifyOptions
{
    /// <summary>The moment the policy judges algorithms at. Required: there is no wall-clock default.</summary>
    public required DateTimeOffset ReferenceTime { get; init; }

    /// <summary>The algorithm policy. Default <see cref="CryptoPolicy.Standard"/>.</summary>
    public CryptoPolicy Policy { get; init; } = CryptoPolicy.Standard;

    /// <summary>Public keys the signature may verify under; each is tried when its type fits the SignatureMethod.</summary>
    public IReadOnlyList<PublicKeyInfo> Keys { get; init; } = [];

    /// <summary>Certificates whose keys the signature may verify under. Whether the certificate is trusted is a separate question for the path validator.</summary>
    public IReadOnlyList<Certificate> Certificates { get; init; } = [];

    /// <summary>
    /// Also try the certificates in the signature's KeyInfo. Off by default: KeyInfo is attacker-controlled, so a valid result then says only that
    /// somebody signed with the key the document carries. Use it only when something else (a chain, a pinned digest) vouches for that certificate.
    /// </summary>
    public bool UseKeyInfoCertificates { get; init; }

    /// <summary>Resolves detached references; without it every non-same-document reference is unresolved and the signature is not valid.</summary>
    public XmlReferenceResolver? Resolver { get; init; }

    /// <summary>
    /// Nodes the application is about to rely on. The report fails unless each one lies under a node the signature covers: pass the element you read the
    /// signed content from, taken from your own parse of the document, and wrapping attacks that move the signed copy aside fail here.
    /// </summary>
    public IReadOnlyList<XmlNode> RequiredSignedNodes { get; init; } = [];
}

/// <summary>The verdict on one XML signature: per reference, per rule and the nodes that were covered.</summary>
public sealed class XmlSignatureReport
{
    internal XmlSignatureReport(XmlSignature? signature, IReadOnlyList<XmlReferenceReport> references, IReadOnlyList<XmlCheck> checks, byte[] signedInfoCanonical,
        SignatureSpec? spec, PublicKeyInfo? signerKey, Certificate? signerCertificate)
    {
        Signature = signature;
        References = references;
        Checks = checks;
        SignedInfoCanonical = signedInfoCanonical;
        Spec = spec;
        SignerKey = signerKey;
        SignerCertificate = signerCertificate;
    }

    /// <summary>The parsed signature, or null when it was malformed (then <see cref="Checks"/> says how).</summary>
    public XmlSignature? Signature { get; }

    /// <summary>One entry per reference, in order.</summary>
    public IReadOnlyList<XmlReferenceReport> References { get; }

    /// <summary>Every rule applied, with its outcome.</summary>
    public IReadOnlyList<XmlCheck> Checks { get; }

    /// <summary>The canonical SignedInfo octets the signature value was checked over.</summary>
    public byte[] SignedInfoCanonical { get; }

    /// <summary>The signature scheme the SignatureMethod names, when it is one this library knows.</summary>
    public SignatureSpec? Spec { get; }

    /// <summary>The key the signature value verified under, or null when none did.</summary>
    public PublicKeyInfo? SignerKey { get; }

    /// <summary>The certificate that key came from, when it was supplied as one.</summary>
    public Certificate? SignerCertificate { get; }

    /// <summary>
    /// True when no check failed: the signature value verifies under a supplied key, every reference resolved to one node and its digest matches, and so does
    /// every entry of every <c>ds:Manifest</c> a reference signs. A failed <c>manifest-digest</c> check means a listed part changed; a failed
    /// <c>manifest-resolved</c> check means a listed part could not be checked, which its reason names.
    /// </summary>
    public bool IsValid => SignerKey is not null && Checks.All(static c => c.Status != XmlCheckStatus.Failed);

    /// <summary>The nodes the reference digests cover (the document node for a whole-document reference).</summary>
    public IEnumerable<XmlNode> SignedNodes => References.Where(static r => r.Target is not null).Select(static r => r.Target!);

    /// <summary>
    /// True when <paramref name="node"/> lies under a node one of the references covers and is not inside a subtree a transform removed from it. Meaningful
    /// only for a valid report.
    /// </summary>
    public bool IsCovered(XmlNode node)
    {
        ArgumentNullException.ThrowIfNull(node);
        foreach (XmlReferenceReport r in References)
        {
            if (r.Resolved && r.DigestMatches && r.Target is not null && node.IsSelfOrDescendantOf(r.Target) && !r.Excluded.Any(x => node.IsSelfOrDescendantOf(x)))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>The first check with this rule name, or null.</summary>
    public XmlCheck? Find(string rule) => Checks.FirstOrDefault(c => c.Rule == rule);
}

/// <summary>
/// Verifies XML signatures (XML Signature Syntax and Processing 1.1, §3.2). It canonicalises SignedInfo, checks every reference digest over the bytes the
/// transforms produce from the original document (those of SignedInfo and of every manifest it signs), and checks the signature value under a key the caller supplies. It reads no URL and no file.
/// </summary>
public static class XmlSignatureVerifier
{
    /// <summary>Verifies every <c>ds:Signature</c> in a document.</summary>
    /// <param name="xml">The document.</param>
    /// <param name="options">The caller's keys, reference time and policy.</param>
    /// <param name="limits">Parse limits, or null for the defaults.</param>
    /// <exception cref="XmlSignatureParseException">The document is not well-formed or breaks a limit or hardening rule.</exception>
    public static IReadOnlyList<XmlSignatureReport> VerifyAll(ReadOnlyMemory<byte> xml, XmlVerifyOptions options, XmlLimits? limits = null) =>
        VerifyAll(XmlTree.Parse(xml, limits), options);

    /// <summary>Verifies every <c>ds:Signature</c> in a parsed document. A signature that is malformed yields a report with a failed <c>structure</c> check rather than an exception.</summary>
    public static IReadOnlyList<XmlSignatureReport> VerifyAll(XmlTree tree, XmlVerifyOptions options)
    {
        ArgumentNullException.ThrowIfNull(tree);
        ArgumentNullException.ThrowIfNull(options);
        List<XmlSignatureReport> reports = [];
        XmlDigestBudget budget = new();
        int count = 0;
        foreach (XmlNode s in tree.Document.Descendants(XmlAlgorithms.Ds, "Signature"))
        {
            if (++count > tree.Limits.MaxSignatures)
            {
                reports.Add(Malformed("more signatures than the limit"));
                break;
            }

            reports.Add(Verify(tree, s, options, budget));
        }

        return reports;
    }

    /// <summary>Verifies one signature element of a parsed document.</summary>
    public static XmlSignatureReport Verify(XmlTree tree, XmlNode signatureElement, XmlVerifyOptions options)
    {
        ArgumentNullException.ThrowIfNull(tree);
        ArgumentNullException.ThrowIfNull(signatureElement);
        ArgumentNullException.ThrowIfNull(options);
        return Verify(tree, signatureElement, options, new XmlDigestBudget());
    }

    private static XmlSignatureReport Verify(XmlTree tree, XmlNode signatureElement, XmlVerifyOptions options, XmlDigestBudget budget)
    {
        XmlSignature sig;
        try
        {
            sig = XmlSignature.Parse(signatureElement, tree.Limits);
        }
        catch (XmlSignatureParseException e)
        {
            return Malformed(e.Message);
        }

        return Verify(tree, sig, options, budget);
    }

    /// <summary>Verifies one parsed signature.</summary>
    public static XmlSignatureReport Verify(XmlTree tree, XmlSignature sig, XmlVerifyOptions options)
    {
        ArgumentNullException.ThrowIfNull(tree);
        ArgumentNullException.ThrowIfNull(sig);
        ArgumentNullException.ThrowIfNull(options);
        return Verify(tree, sig, options, new XmlDigestBudget());
    }

    internal static XmlSignatureReport Verify(XmlTree tree, XmlSignature sig, XmlVerifyOptions options, XmlDigestBudget budget)
    {
        List<XmlCheck> checks = [];
        const string Dsig = "XML Signature §3.2.2";

        // §3.2.1: every reference is dereferenced, transformed and digested.
        List<XmlReferenceReport> refs = [];
        for (int i = 0; i < sig.References.Count; i++)
        {
            XmlReferenceReport r = XmlReferenceProcessor.Process(tree, sig, i, sig.References[i], options.Resolver, budget);
            refs.Add(r);
            string where = "reference " + i + (sig.References[i].Uri is { } u ? " (" + (u.Length > 40 ? u[..40] + "..." : u) + ")" : string.Empty);
            if (!r.Resolved)
            {
                checks.Add(new XmlCheck("reference-resolved", XmlCheckStatus.Failed, where + ": " + r.UnresolvedReason, "XML Signature §4.4.3"));
                continue;
            }

            checks.Add(new XmlCheck("reference-resolved", XmlCheckStatus.Passed, where + " resolved" + (r.Target is { } t ? " to " + (t.Kind == XmlNodeKind.Document ? "the document" : t.Path) : " to detached data"), "XML Signature §4.4.3"));
            checks.Add(r.DigestMatches
                ? new XmlCheck("reference-digest", XmlCheckStatus.Passed, where + ": the digest matches", Dsig)
                : new XmlCheck("reference-digest", XmlCheckStatus.Failed, where + ": the digest does not match the data", Dsig));
            CheckDigestPolicy(options, r.Hash, where, checks);
        }

        // §5.1: the parts a signed manifest lists. One that cannot be checked is told apart from one that changed by the rule's name.
        foreach (XmlManifestEntry e in XmlManifestProcessor.Process(tree, sig, refs, options.Resolver, budget))
        {
            if (e.UncheckedReason is not null)
            {
                checks.Add(new XmlCheck(XmlManifestProcessor.ResolvedRule, XmlCheckStatus.Failed, e.Description + " was not checked: " + e.UncheckedReason, XmlManifestProcessor.Clause));
                continue;
            }

            checks.Add(e.DigestMatches
                ? new XmlCheck(XmlManifestProcessor.DigestRule, XmlCheckStatus.Passed, e.Description + ": the digest matches", XmlManifestProcessor.Clause)
                : new XmlCheck(XmlManifestProcessor.DigestRule, XmlCheckStatus.Failed, e.Description + ": the digest does not match the data", XmlManifestProcessor.Clause));
            CheckDigestPolicy(options, e.Hash, e.Description, checks);
        }

        // §3.2.2: SignedInfo is canonicalised and the signature value is checked over it.
        byte[] signedInfo = [];
        if (!XmlCanonicalizer.TryFromUri(sig.CanonicalizationMethod, out C14nMethod c14n))
        {
            checks.Add(new XmlCheck("canonicalization-method", XmlCheckStatus.Failed, "the canonicalisation method " + Short(sig.CanonicalizationMethod) + " is not supported", "XML Signature §6.5"));
        }
        else
        {
            try
            {
                signedInfo = XmlCanonicalizer.Canonicalize(new XmlNodeSet(sig.SignedInfo, includesComments: true), c14n, sig.CanonicalizationPrefixes);
            }
            catch (XmlSignatureParseException e)
            {
                checks.Add(new XmlCheck("canonicalization", XmlCheckStatus.Failed, e.Message, "XML Signature §6.5"));
            }
        }

        SignatureSpec? spec = ResolveSpec(sig);
        PublicKeyInfo? signer = null;
        Certificate? signerCert = null;
        if (spec is null)
        {
            checks.Add(new XmlCheck("signature-algorithm", XmlCheckStatus.Failed, "the signature method " + Short(sig.SignatureMethod) + " is not supported", "XML Signature §6.4"));
        }
        else if (signedInfo.Length > 0)
        {
            List<(PublicKeyInfo Key, Certificate? Cert)> candidates = [];
            foreach (PublicKeyInfo k in options.Keys)
            {
                candidates.Add((k, null));
            }

            foreach (Certificate c in options.Certificates)
            {
                candidates.Add((c.PublicKey, c));
            }

            if (options.UseKeyInfoCertificates)
            {
                foreach (Certificate c in sig.KeyInfoCertificates)
                {
                    candidates.Add((c.PublicKey, c));
                }
            }

            string lastReason = candidates.Count == 0 ? "no key was supplied (KeyInfo is not trusted to choose one)" : "no supplied key fits the signature method";
            foreach ((PublicKeyInfo key, Certificate? cert) in candidates)
            {
                if (!spec.FitsKey(key))
                {
                    continue;
                }

                SignatureVerification v = spec.Verify(key, signedInfo, sig.SignatureValue);
                if (v.IsValid)
                {
                    signer = key;
                    signerCert = cert;
                    break;
                }

                lastReason = v.Reason;
            }

            checks.Add(signer is not null
                ? new XmlCheck("signature-value", XmlCheckStatus.Passed, "the signature value verifies under the supplied key (" + spec + ")", Dsig)
                : new XmlCheck("signature-value", XmlCheckStatus.Failed, lastReason, Dsig));
            if (signer is not null)
            {
                PolicyReport pr = options.Policy.CheckSignature(spec, signer, CryptoUse.Verify, options.ReferenceTime);
                foreach (PolicyDecision d in pr.Findings)
                {
                    checks.Add(new XmlCheck("policy-signature", d.Verdict == PolicyVerdict.Rejected ? XmlCheckStatus.Failed : XmlCheckStatus.Warning, d.Reason, d.Reference));
                }
            }
        }

        XmlSignatureReport report = new(sig, refs, checks, signedInfo, spec, signer, signerCert);
        foreach (XmlNode n in options.RequiredSignedNodes)
        {
            bool covered = report.IsCovered(n);
            checks.Add(new XmlCheck("coverage", covered ? XmlCheckStatus.Passed : XmlCheckStatus.Failed,
                covered ? n.Path + " is covered by the signature" : n.Path + " is not under anything this signature covers (a wrapped or moved element?)", "XML Signature §8.1.3"));
        }

        return report;
    }

    private static void CheckDigestPolicy(XmlVerifyOptions options, HashAlgorithmName? hash, string where, List<XmlCheck> checks)
    {
        if (hash is { } h)
        {
            PolicyDecision d = options.Policy.CheckHash(h, CryptoUse.SignatureHash, options.ReferenceTime);
            if (d.Verdict != PolicyVerdict.Accepted)
            {
                checks.Add(new XmlCheck("policy-digest", d.Verdict == PolicyVerdict.Rejected ? XmlCheckStatus.Failed : XmlCheckStatus.Warning, where + ": " + d.Reason, d.Reference));
            }
        }
    }

    private static XmlSignatureReport Malformed(string reason) =>
        new(null, [], [new XmlCheck("structure", XmlCheckStatus.Failed, reason, "XML Signature §4")], [], null, null, null);

    private static string Short(string s) => s.Length <= 80 ? s : s[..80] + "...";

    private static SignatureSpec? ResolveSpec(XmlSignature sig)
    {
        HashAlgorithmName? pssDigest = null;
        if (sig.SignatureMethod == XmlAlgorithms.RsaPssGeneric)
        {
            // RFC 9231 §2.3.10: the generic identifier carries RSAPSSParams; its DigestMethod names the hash.
            XmlNode? dm = sig.SignatureMethodElement.Descendants(XmlAlgorithms.Ds, "DigestMethod").FirstOrDefault();
            if (dm?.GetAttribute("Algorithm") is { } alg && XmlAlgorithms.TryDigest(alg, out HashAlgorithmName h))
            {
                pssDigest = h;
            }
        }

        return XmlAlgorithms.TrySignature(sig.SignatureMethod, pssDigest, out SignatureSpec spec) ? spec : null;
    }
}
