using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Tsp;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.Wire.Cms;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Cades;

/// <summary>
/// Raises CAdES signatures to B-T, B-LT and B-LTA (ETSI EN 319 122-1 §6.3), including signatures made by other producers, and renews archive time-stamps.
/// The signed parts, the received encodings of every attribute and everything an earlier archive time-stamp covers are kept byte for byte (§5.5.3: the
/// augmentation shall preserve the binary encoding of what contributes to the message imprint).
/// </summary>
public static class CadesAugmenter
{
    /// <summary>Augments a SignedData message to <see cref="CadesAugmentOptions.Level"/> for every signer.</summary>
    /// <param name="signature">The SignedData, as received.</param>
    /// <param name="options">The level, the time-stamp function and what to collect.</param>
    /// <param name="cancellationToken">Cancels the calls to the time-stamp function and the sources.</param>
    /// <returns>The augmented message; the same instance when it already has everything asked for.</returns>
    /// <exception cref="CadesException">An argument is missing, a time-stamp is refused, a chain cannot be built, content is needed and absent, a signer lacks signed content-type or message-digest attributes, or at B-LT and above revocation data is missing for a certificate below the trust anchor.</exception>
    public static async ValueTask<SignedData> AugmentAsync(SignedData signature, CadesAugmentOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(signature);
        ArgumentNullException.ThrowIfNull(options);
        if (options.Level == CadesLevel.None)
        {
            throw new CadesException(CadesError.InvalidArgument, "The level to reach cannot be None.");
        }

        if (options.Level >= CadesLevel.LongTerm && options.ValidationData is null)
        {
            throw new CadesException(CadesError.InvalidArgument, $"Level {options.Level} needs validation data options (trust anchors and a reference time).");
        }

        // EN 319 122-1 §6.3: only a signature over its attributes has a baseline level to reach.
        foreach (SignerInfo signer in signature.Signers)
        {
            if (signer.SignedAttributes is null || signer.FindSigned(CmsOids.ContentType) is null || signer.FindSigned(CmsOids.MessageDigest) is null)
            {
                throw new CadesException(CadesError.UnsupportedSignature, "A signer has no signed content-type and message-digest attributes, so it is not a CAdES signature (RFC 5652 §5.3).");
            }
        }

        var given = new DetachedContent(options.DetachedContent, options.DetachedContentDigests, options.DetachedContentSupplied);
        if (given.Supplied && signature.HasEncapsulatedContent && !given.Matches(signature.EncapsulatedContent))
        {
            throw new CadesException(CadesError.InvalidArgument, DetachedContent.Differs);
        }

        SignedData cms = signature;
        int count = cms.Signers.Count;
        if (options.Level >= CadesLevel.Timestamped)
        {
            for (int i = 0; i < count; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (cms.Signers[i].FindUnsigned(CmsOids.SignatureTimeStampToken) is not null)
                {
                    continue;
                }

                // RFC 3161 §2.4.1, EN 319 122-1 §5.3: the imprint is the hash of the signature value octets (the content of the OCTET STRING).
                byte[] imprint = AdesDigest.Hash(options.TimestampHash, cms.Signers[i].Signature.Span);
                SignedData token = await RequestTokenAsync(imprint, options.TimestampHash, options, cancellationToken).ConfigureAwait(false);
                cms = cms.WithUnsignedAttribute(i, CmsAttributeEntry.Create(CmsOids.SignatureTimeStampToken, token.Encoded.ToArray()));
            }
        }

        if (options.Level >= CadesLevel.LongTerm)
        {
            for (int i = 0; i < count; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                bool archiveNext = options.Level == CadesLevel.LongTermArchive && (options.RenewArchiveTimeStamp || !HasArchive(cms.Signers[i]));
                if (CadesReader.LevelOf(cms, cms.Signers[i]) >= CadesLevel.LongTerm && !archiveNext)
                {
                    continue;
                }

                // EN 319 122-1 §5.5.3 s): everything needed to validate must be in the signature before an archive time-stamp covers it.
                cms = await AddValidationDataAsync(cms, i, options.ValidationData!, cancellationToken).ConfigureAwait(false);
            }
        }

        if (options.Level == CadesLevel.LongTermArchive)
        {
            for (int i = 0; i < count; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (HasArchive(cms.Signers[i]) && !options.RenewArchiveTimeStamp)
                {
                    continue;
                }

                cms = await AddArchiveTimeStampAsync(cms, i, options, cancellationToken).ConfigureAwait(false);
            }
        }

        return cms;
    }

    /// <summary>
    /// Augments a detached signature whose content is a stream, hashing it once and in constant memory for the archive time-stamp (EN 319 122-1 §5.5.3 step 2). The
    /// stream is read when the level asks for an archive time-stamp, or when the message carries content, which the stream has to equal.
    /// </summary>
    /// <param name="signature">The detached SignedData.</param>
    /// <param name="content">The signed data, read from its start.</param>
    /// <param name="options">The level, the time-stamp function and what to collect; its <see cref="CadesAugmentOptions.DetachedContent"/> is ignored.</param>
    /// <param name="cancellationToken">Cancels the read and the calls to the time-stamp function and the sources.</param>
    public static async ValueTask<SignedData> AugmentDetachedAsync(SignedData signature, Stream content, CadesAugmentOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(signature);
        ArgumentNullException.ThrowIfNull(content);
        ArgumentNullException.ThrowIfNull(options);
        Dictionary<HashAlgorithmName, byte[]>? digests = null;
        // The stream is needed for the archive time-stamp, and to compare with content the message carries itself.
        if (options.Level == CadesLevel.LongTermArchive || signature.HasEncapsulatedContent)
        {
            digests = await CadesStreaming.HashAsync(content, [options.TimestampHash], cancellationToken).ConfigureAwait(false);
        }

        return await AugmentAsync(signature, new CadesAugmentOptions
        {
            Level = options.Level,
            Timestamp = options.Timestamp,
            TimestampHash = options.TimestampHash,
            ValidationData = options.ValidationData,
            RenewArchiveTimeStamp = options.RenewArchiveTimeStamp,
            Policy = options.Policy,
            DetachedContentDigests = digests,
        }, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Augments encoded SignedData; see <see cref="AugmentAsync(SignedData, CadesAugmentOptions, CancellationToken)"/>.</summary>
    /// <param name="signature">The SignedData octets.</param>
    /// <param name="options">The level, the time-stamp function and what to collect.</param>
    /// <param name="cancellationToken">Cancels the calls to the time-stamp function and the sources.</param>
    /// <exception cref="CadesException">The input is not SignedData, or see the other overload.</exception>
    public static async ValueTask<byte[]> AugmentAsync(ReadOnlyMemory<byte> signature, CadesAugmentOptions options, CancellationToken cancellationToken = default)
    {
        if (!SignedData.TryParse(signature, out SignedData? cms, null, allowTrailingZeros: true) || cms is null)
        {
            throw new CadesException(CadesError.UnsupportedSignature, "The input is not a CMS SignedData message.");
        }

        SignedData result = await AugmentAsync(cms, options, cancellationToken).ConfigureAwait(false);
        return ReferenceEquals(result, cms) ? signature.ToArray() : result.Encoded.ToArray();
    }

    /// <summary>Synchronous twin of <see cref="AugmentAsync(SignedData, CadesAugmentOptions, CancellationToken)"/>; the functions and sources in the options are awaited on the calling thread.</summary>
    /// <param name="signature">The SignedData, as received.</param>
    /// <param name="options">The level, the time-stamp function and what to collect.</param>
    /// <exception cref="CadesException">See the asynchronous overload.</exception>
    public static SignedData Augment(SignedData signature, CadesAugmentOptions options) =>
        AugmentAsync(signature, options).AsTask().GetAwaiter().GetResult();

    internal static bool HasArchive(SignerInfo si) => si.FindUnsigned(CadesOids.ArchiveTimeStampV3) is not null || si.FindUnsigned(CadesOids.ArchiveTimeStampV2) is not null;

    // ---- time-stamps --------------------------------------------------------------------------------------------------------

    internal static async ValueTask<SignedData> RequestTokenAsync(byte[] imprint, HashAlgorithmName hash, CadesAugmentOptions options, CancellationToken ct)
    {
        if (options.Timestamp is null)
        {
            throw new CadesException(CadesError.NoTimestampFunction, "This level needs a time-stamp function in the options.");
        }

        TimeStampRequest request = TimeStampRequest.Create(new TimeStampRequestOptions
        {
            Hash = hash,
            MessageImprint = imprint,
            Nonce = TimeStampRequest.NewNonce(),
            CertReq = true,
        });
        byte[] answer = await options.Timestamp(request, ct).ConfigureAwait(false);
        TimeStampReport report = TimeStampVerifier.Verify(request, answer, new TimeStampVerifyOptions { Policy = options.Policy });
        CmsCheck? refused = report.Checks.FirstOrDefault(static c => c.Rule is "status" or "token" or "message-imprint" or "nonce" or "single-signer" or "signature"
            && c.Status is CmsCheckStatus.Failed or CmsCheckStatus.Unsupported);
        if (refused is not null || report.Token is null)
        {
            throw new CadesException(CadesError.TimestampRefused, "The time-stamp answer was refused: " + (refused is null ? "no token" : refused.Rule + ": " + refused.Reason));
        }

        return report.Token;
    }

    // ---- B-LT ---------------------------------------------------------------------------------------------------------------

    private sealed class Needs
    {
        public List<Certificate> Certificates { get; } = [];

        public List<CertificateRevocationList> Crls { get; } = [];

        public List<OcspBasicResponse> Ocsp { get; } = [];
    }

    private static async ValueTask<SignedData> AddValidationDataAsync(SignedData cms, int index, CadesValidationData vd, CancellationToken ct)
    {
        Needs needs = await CollectAsync(cms, index, vd, ct).ConfigureAwait(false);
        if (vd.Form == CadesValidationForm.SignedDataFields)
        {
            var revocation = new List<ReadOnlyMemory<byte>>();
            revocation.AddRange(needs.Crls.Select(static c => c.Encoded));
            revocation.AddRange(needs.Ocsp.Select(static o => (ReadOnlyMemory<byte>)CadesAttributes.OcspRevocationChoice(o)));
            return cms.WithValidationData(needs.Certificates, revocation);
        }

        SignedData result = cms;
        SignerInfo si = cms.Signers[index];
        if (needs.Certificates.Count > 0 && si.FindUnsigned(CadesOids.CertificateValues) is null)
        {
            result = result.WithUnsignedAttribute(index, CadesAttributes.CertificateValues(needs.Certificates));
        }

        if ((needs.Crls.Count > 0 || needs.Ocsp.Count > 0) && si.FindUnsigned(CadesOids.RevocationValues) is null)
        {
            result = result.WithUnsignedAttribute(index, CadesAttributes.RevocationValues(needs.Crls.Select(static c => c.Encoded), needs.Ocsp.Select(static o => o.Encoded)));
        }

        return result;
    }

    private static async ValueTask<Needs> CollectAsync(SignedData cms, int index, CadesValidationData vd, CancellationToken ct)
    {
        if (vd.TrustAnchors.Count == 0)
        {
            throw new CadesException(CadesError.NoChain, "Collecting validation data needs trust anchors: the chain of each certificate is found from them.");
        }

        SignerInfo si = cms.Signers[index];
        var pool = new List<Certificate>(vd.Intermediates);
        pool.AddRange(cms.Certificates);
        CadesAttributes.ReadCertificateValues(si, pool);

        var targets = new List<(Certificate Cert, DateTimeOffset At, bool Tsa)>();
        DateTimeOffset signerAt = vd.ReferenceTime;
        List<SignedData> tokens = Tokens(cms, si, out DateTimeOffset? signatureStampTime);
        foreach (SignedData token in tokens)
        {
            pool.AddRange(token.Certificates);
        }

        foreach (SignedData token in tokens)
        {
            if (TokenInfo(token, pool) is { } t)
            {
                targets.Add((t.Cert, t.GenTime, true));
            }
        }

        if (signatureStampTime is { } st && st < signerAt)
        {
            signerAt = st;
        }

        // The signer's certificate is found by the identifier in the SignerInfo (RFC 5652 §5.3), never by verifying: the content may be detached and absent here.
        Certificate? signerCert = pool.FirstOrDefault(si.Identifier.Matches);
        if (signerCert is null)
        {
            throw new CadesException(CadesError.NoChain, "The signer's certificate is not in the signature or among the supplied certificates.");
        }

        targets.Insert(0, (signerCert, signerAt, false));
        return await CollectTargetsAsync(targets, pool, Held([cms, .. tokens]), vd, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Makes a stand-alone time-stamp token carry what is needed to validate it: its authority's chain and the revocation values for that chain at the token's own
    /// time, in the SignedData <c>certificates</c> and <c>crls</c> fields (EN 319 162-1 §A.7 point 2: the token applied to the last ASiCArchiveManifest
    /// "shall include the full information required for its validation"). The signed part is untouched, so the token stays valid.
    /// </summary>
    internal static async ValueTask<SignedData> CompleteTokenAsync(SignedData token, CadesValidationData vd, CancellationToken ct)
    {
        if (vd.TrustAnchors.Count == 0)
        {
            throw new CadesException(CadesError.NoChain, "Collecting validation data needs trust anchors: the chain of each certificate is found from them.");
        }

        var pool = new List<Certificate>(vd.Intermediates);
        pool.AddRange(token.Certificates);
        if (TokenInfo(token, pool) is not { } t)
        {
            throw new CadesException(CadesError.NoChain, "The time-stamp token's authority certificate cannot be found.");
        }

        Needs needs = await CollectTargetsAsync([(t.Cert, t.GenTime, true)], pool, Held([token]), vd, ct).ConfigureAwait(false);
        var revocation = new List<ReadOnlyMemory<byte>>();
        revocation.AddRange(needs.Crls.Select(static c => c.Encoded));
        revocation.AddRange(needs.Ocsp.Select(static o => (ReadOnlyMemory<byte>)CadesAttributes.OcspRevocationChoice(o)));
        return token.WithValidationData(needs.Certificates, revocation);
    }

    // The revocation data a signature and its tokens already carry counts towards what a level needs.
    private static RevocationData Held(IEnumerable<SignedData> messages)
    {
        var crls = new List<CertificateRevocationList>();
        var ocsp = new List<OcspBasicResponse>();
        foreach (SignedData message in messages)
        {
            foreach (SignerInfo signer in message.Signers)
            {
                CadesAttributes.ReadRevocation(message, signer, crls, ocsp);
            }
        }

        return new RevocationData { Crls = crls, OcspResponses = ocsp };
    }

    private static async ValueTask<Needs> CollectTargetsAsync(List<(Certificate Cert, DateTimeOffset At, bool Tsa)> targets, List<Certificate> pool, RevocationData held, CadesValidationData vd, CancellationToken ct)
    {
        var needs = new Needs();
        foreach ((Certificate cert, DateTimeOffset at, bool tsa) in targets)
        {
            ct.ThrowIfCancellationRequested();
            ValidationReport result = await PathValidator.ValidateAsync(cert, new ValidationOptions
            {
                TrustAnchors = vd.TrustAnchors,
                Intermediates = pool,
                ReferenceTime = at,
                Policy = vd.Policy,
                RequiredExtendedKeyUsage = tsa ? KnownOids.TimeStamping : null,
                CertificateSource = vd.CertificateSource,
            }, ct).ConfigureAwait(false);
            if (result.SelectedPath is not { } path)
            {
                throw new CadesException(CadesError.NoChain, $"No path from {cert.Subject} to a trust anchor was found at {at:u}: {result.DecidingRule?.Reason ?? "no issuer"}.");
            }

            for (int i = 0; i < path.Certificates.Length; i++)
            {
                CertificateReport cr = path.Certificates[i];
                if (cr.IsTrustAnchor)
                {
                    if (vd.IncludeAnchors && !needs.Certificates.Contains(cr.Certificate))
                    {
                        needs.Certificates.Add(cr.Certificate);
                    }

                    continue;
                }

                if (!needs.Certificates.Contains(cr.Certificate))
                {
                    needs.Certificates.Add(cr.Certificate);
                }

                Certificate? issuer = i == 0 ? path.AnchorCertificate : path.Certificates[i - 1].Certificate;
                if (issuer is not null)
                {
                    await AddRevocationAsync(needs, cr.Certificate, issuer, vd, ct).ConfigureAwait(false);
                    if (!RevocationCoverage.Has(cr.Certificate, issuer, needs.Crls, needs.Ocsp) && !RevocationCoverage.Has(cr.Certificate, issuer, held.Crls, held.OcspResponses))
                    {
                        throw new CadesException(CadesError.NoChain, RevocationCoverage.Missing(cr.Certificate));
                    }
                }
            }
        }

        return needs;
    }

    /// <summary>The time-stamp tokens a signer carries (content, signature and archive time-stamps), and the time of the first signature time-stamp.</summary>
    internal static List<SignedData> Tokens(SignedData cms, SignerInfo si, out DateTimeOffset? signatureStampTime)
    {
        signatureStampTime = null;
        var list = new List<SignedData>();
        var attrs = new List<CmsAttributeEntry>();
        attrs.AddRange((si.SignedAttributes ?? []).Where(static a => a.Oid == CadesOids.ContentTimeStamp));
        attrs.AddRange((si.UnsignedAttributes ?? []).Where(static a => a.Oid is CmsOids.SignatureTimeStampToken or CadesOids.ArchiveTimeStampV3));
        foreach (CmsAttributeEntry attr in attrs)
        {
            foreach (ReadOnlyMemory<byte> v in attr.Values)
            {
                if (SignedData.TryParse(v, out SignedData? token, null, allowTrailingZeros: true) && token is not null)
                {
                    list.Add(token);
                    if (attr.Oid == CmsOids.SignatureTimeStampToken && token.HasEncapsulatedContent && token.EncapsulatedContentType == CmsOids.TstInfo
                        && TstInfo.TryParse(token.EncapsulatedContent, out TstInfo? info) && info is not null
                        && (signatureStampTime is null || info.GenTime < signatureStampTime))
                    {
                        signatureStampTime = info.GenTime;
                    }
                }
            }
        }

        return list;
    }

    private static (Certificate Cert, DateTimeOffset GenTime)? TokenInfo(SignedData token, List<Certificate> pool)
    {
        if (!token.HasEncapsulatedContent || token.EncapsulatedContentType != CmsOids.TstInfo)
        {
            return null;
        }

        TstInfo info;
        try
        {
            info = TstInfo.FromSignedData(token);
        }
        catch (TimeStampParseException)
        {
            return null;
        }

        SignedDataReport report = token.Verify(new SignedDataVerifyOptions { ExtraCertificates = pool });
        return report.Signers.Count > 0 && report.Signers[0].Certificate is { } cert ? (cert, info.GenTime) : null;
    }

    private static async ValueTask AddRevocationAsync(Needs needs, Certificate cert, Certificate issuer, CadesValidationData vd, CancellationToken ct)
    {
        var candidates = new List<RevocationData>();
        if (vd.Revocation is { } supplied)
        {
            candidates.Add(supplied);
        }

        if (vd.RevocationSource is { } source)
        {
            List<string> crlUris = [];
            List<string> ocspUris = [];
            try
            {
                crlUris = [.. cert.Extensions.Get<CrlDistributionPoints>()?.Points.Select(static p => p.Name?.FullName).Where(static n => n is not null).SelectMany(static n => n!)
                    .Where(static n => n.Kind == GeneralNameKind.Uri).Select(static n => n.Value!) ?? []];
                ocspUris = [.. cert.Extensions.Get<AuthorityInfoAccess>()?.UrisFor(KnownOids.AdOcsp) ?? []];
            }
            catch (X509ParseException)
            {
                // A certificate whose locations cannot be read is asked about with none.
            }

            candidates.Add(await source.GetRevocationDataAsync(cert, issuer, crlUris, ocspUris, ct).ConfigureAwait(false));
        }

        foreach (RevocationData data in candidates)
        {
            foreach (CertificateRevocationList crl in data.Crls)
            {
                if (crl.Issuer.Matches(issuer.Subject) && !needs.Crls.Contains(crl))
                {
                    needs.Crls.Add(crl);
                }
            }

            foreach (OcspBasicResponse r in data.OcspResponses)
            {
                if (r.Responses.Any(s => s.CertId.Matches(cert, issuer)) && !needs.Ocsp.Contains(r))
                {
                    needs.Ocsp.Add(r);
                }
            }
        }
    }

    // ---- B-LTA --------------------------------------------------------------------------------------------------------------

    private static async ValueTask<SignedData> AddArchiveTimeStampAsync(SignedData cms, int index, CadesAugmentOptions options, CancellationToken ct)
    {
        SignerInfo si = cms.Signers[index];
        HashAlgorithmName hash = options.TimestampHash;
        byte[] contentHash = CadesArchive.ContentHash(cms, si, hash, new DetachedContent(options.DetachedContent, options.DetachedContentDigests, options.DetachedContentSupplied));
        byte[] hashIndex = CadesArchive.HashIndex(cms, si, hash);
        byte[] imprint = CadesArchive.Imprint(cms, si, hash, contentHash, hashIndex);
        SignedData token = await RequestTokenAsync(imprint, hash, options, ct).ConfigureAwait(false);

        // EN 319 122-1 §5.5.3: the ats-hash-index-v3 that went into the imprint is also an unsigned attribute of the time-stamp token's own signer.
        SignedData withIndex = token.WithUnsignedAttribute(0, CmsAttributeEntry.Create(CadesOids.AtsHashIndexV3, hashIndex));
        return cms.WithUnsignedAttribute(index, CmsAttributeEntry.Create(CadesOids.ArchiveTimeStampV3, withIndex.Encoded.ToArray()));
    }
}
