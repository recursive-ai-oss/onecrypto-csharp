using System.Linq;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Wire.Cms;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Fixing;

/// <summary>Choices for <see cref="CmsFix.ReSign"/>.</summary>
public sealed class ReSignOptions
{
    /// <summary>The reference time for checking the original and for the new signature's signing time. Required: nothing here reads the clock.</summary>
    public required DateTimeOffset Now { get; init; }

    /// <summary>The content of a detached signature; required when the message carries none.</summary>
    public ReadOnlyMemory<byte> DetachedContent { get; init; }

    /// <summary>Drop the old signers and certificates and keep only the new signature (RFC 5652 §5.1 allows any number of signers; by default the old one stays beside the new).</summary>
    public bool Replace { get; init; }

    /// <summary>Sign even though the original does not verify. <see cref="ForceReason"/> must say why; it is copied into the report.</summary>
    public bool Force { get; init; }

    /// <summary>Why the original is re-signed although it does not verify; required with <see cref="Force"/>.</summary>
    public string? ForceReason { get; init; }

    /// <summary>Options for checking the original (chain, extra certificates); the reference time is <see cref="Now"/> unless set.</summary>
    public SignedDataVerifyOptions? Verify { get; init; }

    /// <summary>The policy for the new signature; null is <see cref="CryptoPolicy.Standard"/>.</summary>
    public CryptoPolicy? Policy { get; init; }

    /// <summary>
    /// Asks a time-stamping authority for a token over the new signature value (RFC 3161 imprint of the signature, RFC 5652 §11 / RFC 3126 signature-time-stamp attribute). Takes the
    /// signature octets and returns the token's <c>ContentInfo</c> DER. Null adds no timestamp; nothing here fetches.
    /// </summary>
    public Func<byte[], byte[]>? SignatureTimestamp { get; init; }
}

/// <summary>Choices for <see cref="CmsFix.ReEncrypt"/>.</summary>
public sealed class ReEncryptOptions
{
    /// <summary>The policy for the new message; null is <see cref="CryptoPolicy.Standard"/>.</summary>
    public CryptoPolicy? Policy { get; init; }

    /// <summary>Write AuthEnvelopedData (RFC 5083, AES-256-GCM) even when the original was EnvelopedData. An authenticated original stays authenticated either way.</summary>
    public bool ForceAuthenticated { get; init; }

    /// <summary>Limits and legacy switches for opening the original.</summary>
    public CmsDecryptOptions? Decrypt { get; init; }

    /// <summary>The reference time for policy checks of the original.</summary>
    public DateTimeOffset? ReferenceTime { get; init; }
}

/// <summary>Moves signed and encrypted CMS messages (including S/MIME) to post-quantum keys.</summary>
public static partial class CmsFix
{
    /// <summary>
    /// Signs the content of a CMS SignedData again with a new key and certificate. The original is verified first and an invalid one is refused
    /// (<see cref="FixFailure.InvalidOriginal"/>) unless <see cref="ReSignOptions.Force"/> says otherwise. The content is the original octets, never a re-encoding.
    /// </summary>
    /// <remarks>
    /// By default the old signer stays beside the new one: the new SignerInfo, its digest algorithm and its certificates are added to the message (RFC 5652 §5.3), and the old
    /// SignerInfos are copied unchanged, so every old signature still verifies. With <see cref="ReSignOptions.Replace"/> the result has the new signer only. The result file is <c>message</c>.
    /// </remarks>
    /// <param name="message">The SignedData ContentInfo (DER or BER).</param>
    /// <param name="signer">The new signer's certificate (its key algorithm decides the signature algorithm).</param>
    /// <param name="key">The new signing key.</param>
    /// <param name="options">Options.</param>
    /// <exception cref="FixException">The input is not SignedData, the original does not verify, or the content is missing.</exception>
    public static FixResult ReSign(ReadOnlyMemory<byte> message, Certificate signer, ISigningKey key, ReSignOptions options)
    {
        ArgumentNullException.ThrowIfNull(signer);
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(options);
        CryptoPolicy policy = options.Policy ?? CryptoPolicy.Standard;
        if (options.Force && string.IsNullOrWhiteSpace(options.ForceReason))
        {
            throw new FixException(FixFailure.MissingInput, "Re-signing an original that does not verify needs a stated reason.");
        }

        if (!SignedData.TryParse(message, out SignedData? old, null) || old is null)
        {
            throw new FixException(FixFailure.UnsupportedInput, "The input is not a CMS SignedData message.");
        }

        ReadOnlyMemory<byte> content = old.HasEncapsulatedContent ? old.EncapsulatedContent : options.DetachedContent;
        if (!old.HasEncapsulatedContent && options.DetachedContent.IsEmpty)
        {
            throw new FixException(FixFailure.MissingInput, "The signature is detached; give the signed content.");
        }

        var result = new FixResult("re-sign");

        // Verify first and fail closed (RFC 5652 §5.4): a signature that does not verify is not carried forward as if it did.
        SignedDataVerifyOptions vo = options.Verify ?? new SignedDataVerifyOptions();
        if (vo.ReferenceTime is null)
        {
            vo = CloneWithTime(vo, options.Now);
        }

        SignedDataReport before = old.HasEncapsulatedContent ? old.Verify(vo) : old.Verify(content.Span, vo);
        // Re-signing replaces algorithms and certificates; it needs a sound signature, not settled revocation of the old certificate.
        if (before.Outcome is not (VerificationOutcome.Valid or VerificationOutcome.RevocationUnknown))
        {
            string why = Describe(before);
            if (!options.Force)
            {
                throw new FixException(FixFailure.InvalidOriginal, "The original signature does not verify, so it is not re-signed: " + why);
            }

            result.Add(FixAction.Skipped, "original-check", $"Forced. The original did not verify ({why}). Reason given: {options.ForceReason}");
        }

        var signerSpec = new CmsSignerSpec
        {
            Certificate = signer,
            Key = key,
            SigningTime = options.Now,
        };
        SignedData fresh = SignedData.Create(content.Span, [signerSpec], new SignedDataOptions
        {
            ContentType = old.EncapsulatedContentType,
            Detached = !old.HasEncapsulatedContent,
            Policy = policy,
        });
        if (options.SignatureTimestamp is { } stamp)
        {
            byte[] token = stamp(fresh.Signers[0].Signature.ToArray());
            fresh = fresh.WithUnsignedAttribute(0, CmsAttributeEntry.Create(CmsOids.SignatureTimeStampToken, token));
            result.Add(FixAction.Written, "timestamp", "A signature time-stamp token covers the new signature (RFC 3161).");
        }

        byte[] output;
        if (options.Replace)
        {
            output = fresh.Encoded.ToArray();
            result.Add(FixAction.Skipped, "old-signature", $"Removed: the {old.Signers.Count} original signer(s) are not in the output (--replace).");
        }
        else
        {
            output = Merge(old, fresh);
            result.Add(FixAction.Kept, "old-signature", $"The {old.Signers.Count} original signer(s) are copied unchanged beside the new one.");
        }

        // The message we hand back has to verify under our own verifier: the new signer always, the old ones as before.
        SignedData parsed = SignedData.Parse(output);
        SignedDataReport after = parsed.HasEncapsulatedContent ? parsed.Verify(vo) : parsed.Verify(content.Span, vo);
        if (after.Signers.Count == 0 || after.Signers[^1].Outcome is not (VerificationOutcome.Valid or VerificationOutcome.RevocationUnknown))
        {
            throw new FixException(FixFailure.InvalidOriginal, "The new signature did not verify: " + Describe(after));
        }

        string alg = signer.PublicKey.KeyAlgorithm.ToString();
        result.AddFile("message", output, $"The message with a new {alg} signature by '{signer.Subject}'" + (old.HasEncapsulatedContent ? " (content attached)." : " (detached)."));
        return result;
    }

    /// <summary>Adds the new SignerInfo, digest algorithm and certificates of <paramref name="fresh"/> to <paramref name="old"/> (RFC 5652 §5.1) and leaves everything else as it was.</summary>
    private static byte[] Merge(SignedData old, SignedData fresh)
    {
        var digests = new List<byte[]>();
        foreach (AlgorithmIdentifier a in old.DigestAlgorithms.Concat(fresh.DigestAlgorithms))
        {
            if (!digests.Any(d => d.AsSpan().SequenceEqual(a.Encoded.Span)))
            {
                digests.Add(a.Encoded.ToArray());
            }
        }

        var certs = new List<byte[]>();
        foreach (ReadOnlyMemory<byte> c in old.CertificateElements.Concat(fresh.CertificateElements))
        {
            if (!certs.Any(d => d.AsSpan().SequenceEqual(c.Span)))
            {
                certs.Add(c.ToArray());
            }
        }

        var parts = new List<byte[]>
        {
            DerWriter.SignedInteger(Math.Max(old.Version, fresh.Version)),
            DerWriter.SetOf(digests),
            EncapsulatedContent.Encode(old.EncapsulatedContentType, old.EncapsulatedContent.Span, old.HasEncapsulatedContent),
        };
        if (certs.Count > 0)
        {
            parts.Add(DerWriter.Retag(DerWriter.SetOf(certs), 0xA0));
        }

        if (old.RevocationElements.Count > 0)
        {
            parts.Add(DerWriter.Retag(DerWriter.SetOf(old.RevocationElements.Select(static r => r.ToArray())), 0xA1));
        }

        var infos = old.Signers.Select(static s => s.Encoded.ToArray()).Concat(fresh.Signers.Select(static s => s.Encoded.ToArray())).ToList();
        parts.Add(DerWriter.Set([.. infos]));
        return DerWriter.Sequence(DerWriter.Oid(CmsOids.SignedData), DerWriter.Context(0, DerWriter.Sequence([.. parts])));
    }

    private static SignedDataVerifyOptions CloneWithTime(SignedDataVerifyOptions o, DateTimeOffset now) => new()
    {
        ExtraCertificates = o.ExtraCertificates,
        AnyOfKeyUsages = o.AnyOfKeyUsages,
        RequiredExtendedKeyUsage = o.RequiredExtendedKeyUsage,
        Limits = o.Limits,
        Policy = o.Policy,
        Chain = o.Chain,
        ReferenceTime = now,
    };

    private static string Describe(SignedDataReport r)
    {
        var bad = new List<string>();
        foreach (CmsCheck c in r.Checks.Where(static c => c.Status is CmsCheckStatus.Failed or CmsCheckStatus.Unsupported))
        {
            bad.Add($"{c.Rule}: {c.Reason}");
        }

        foreach (SignerReport s in r.Signers)
        {
            foreach (CmsCheck c in s.Checks.Where(static c => c.Status is CmsCheckStatus.Failed or CmsCheckStatus.Unsupported))
            {
                bad.Add($"{c.Rule}: {c.Reason}");
            }
        }

        return r.Signers.Count == 0 ? "the message has no signer" : bad.Count == 0 ? "unknown reason" : string.Join("; ", bad.Take(4));
    }
}
