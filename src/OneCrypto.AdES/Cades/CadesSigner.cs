using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Wire.Cms;

namespace RecursiveAI.OneCrypto.AdES.Cades;

/// <summary>
/// Creates CAdES baseline signatures (ETSI EN 319 122-1 §6): B-B with content-type, message-digest, signing-certificate-v2 and signing-time, then B-T, B-LT and
/// B-LTA through <see cref="CadesAugmenter"/>. Signing goes through <see cref="CmsSignerSpec"/>, so any key behind the key interfaces works, RSA PKCS #1 and PSS,
/// ECDSA, Ed25519, Ed448 and ML-DSA included, and the first phase can be separated from the second (<see cref="Prepare"/>).
/// </summary>
public static class CadesSigner
{
    /// <summary>Signs <paramref name="content"/> and, above <see cref="CadesLevel.Basic"/>, time-stamps it and collects validation data.</summary>
    /// <param name="content">The signed data.</param>
    /// <param name="signer">The certificate and key. Its signing time and additional attributes are replaced by the options'.</param>
    /// <param name="options">The level, signing time, optional attributes and what the higher levels need.</param>
    /// <param name="cancellationToken">Cancels the calls to the time-stamp function and the sources.</param>
    /// <returns>The SignedData message (definite-length DER, content attached unless <see cref="CadesSignOptions.Detached"/>).</returns>
    /// <exception cref="CadesException">The options are unusable, the time-stamp is refused, a chain cannot be built, or at B-LT and above revocation data is missing for a certificate below the trust anchor.</exception>
    /// <exception cref="ArgumentException">The signer's algorithm combination cannot be written.</exception>
    public static async ValueTask<SignedData> SignAsync(ReadOnlyMemory<byte> content, CmsSignerSpec signer, CadesSignOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(signer);
        ArgumentNullException.ThrowIfNull(options);
        CheckOptions(options);
        SignedData basic = SignedData.Create(content.Span, [Specify(signer, options)], CmsOptions(options));
        return await Raise(basic, content, options, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Signs a detached CAdES signature over a stream. The content is read once, from its current position, through the hashes the signature and its archive
    /// time-stamp need, so memory stays constant however large it is; the message carries no content.
    /// </summary>
    /// <param name="content">The signed data. It is read to its end and not closed.</param>
    /// <param name="signer">The certificate and key.</param>
    /// <param name="options">The level, signing time, optional attributes and what the higher levels need. <see cref="CadesSignOptions.Detached"/> is implied.</param>
    /// <param name="cancellationToken">Cancels the read and the calls to the time-stamp function and the sources.</param>
    /// <returns>The detached SignedData message.</returns>
    /// <exception cref="CadesException">The options are unusable, the time-stamp is refused, a chain cannot be built, or at B-LT and above revocation data is missing for a certificate below the trust anchor.</exception>
    public static async ValueTask<SignedData> SignDetachedAsync(Stream content, CmsSignerSpec signer, CadesSignOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(content);
        ArgumentNullException.ThrowIfNull(signer);
        ArgumentNullException.ThrowIfNull(options);
        CheckOptions(options);
        CmsSignerSpec spec = Specify(signer, options);
        HashAlgorithmName signHash = SignedData.HashAlgorithmFor(spec, options.Policy);
        List<HashAlgorithmName> wanted = [signHash];
        if (options.Level == CadesLevel.LongTermArchive)
        {
            wanted.Add(options.TimestampHash);
        }

        Dictionary<HashAlgorithmName, byte[]> digests = await CadesStreaming.HashAsync(content, wanted, cancellationToken).ConfigureAwait(false);
        SignedData basic = SignedData.CreateDetachedFromDigest(digests[signHash], signHash, [spec], CmsOptions(options.AsDetached()));
        if (options.Level == CadesLevel.Basic)
        {
            return basic;
        }

        return await CadesAugmenter.AugmentAsync(basic, new CadesAugmentOptions
        {
            Level = options.Level,
            Timestamp = options.Timestamp,
            TimestampHash = options.TimestampHash,
            ValidationData = options.ValidationData,
            Policy = options.Policy,
            DetachedContentDigests = digests,
        }, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Synchronous twin of <see cref="SignAsync"/>.</summary>
    /// <param name="content">The signed data.</param>
    /// <param name="signer">The certificate and key.</param>
    /// <param name="options">Choices.</param>
    /// <exception cref="CadesException">See <see cref="SignAsync"/>.</exception>
    public static SignedData Sign(ReadOnlyMemory<byte> content, CmsSignerSpec signer, CadesSignOptions options) =>
        SignAsync(content, signer, options).AsTask().GetAwaiter().GetResult();

    /// <summary>
    /// First phase of a two-phase B-B signature: builds the signed attributes and returns the state to sign elsewhere and finish later with
    /// <see cref="PreparedSignedData.Complete(System.ReadOnlySpan{byte})"/>. Raise the finished signature with <see cref="CadesAugmenter"/>.
    /// </summary>
    /// <param name="content">The signed data.</param>
    /// <param name="signer">The certificate, and the signature scheme; it needs no key.</param>
    /// <param name="options">Choices; the level must be <see cref="CadesLevel.Basic"/>.</param>
    /// <exception cref="CadesException">The options are unusable.</exception>
    public static PreparedSignedData Prepare(ReadOnlyMemory<byte> content, CmsSignerSpec signer, CadesSignOptions options)
    {
        ArgumentNullException.ThrowIfNull(signer);
        ArgumentNullException.ThrowIfNull(options);
        CheckOptions(options);
        if (options.Level != CadesLevel.Basic)
        {
            throw new CadesException(CadesError.InvalidArgument, "A prepared signature is B-B; augment the finished signature to reach a higher level.");
        }

        return SignedData.Prepare(content.Span, [Specify(signer, options)], options.SigningTime, CmsOptions(options));
    }

    private static void CheckOptions(CadesSignOptions options)
    {
        if (options.Level == CadesLevel.None)
        {
            throw new CadesException(CadesError.InvalidArgument, "The level to reach cannot be None.");
        }

        if (options.Level >= CadesLevel.Timestamped && options.Timestamp is null)
        {
            throw new CadesException(CadesError.NoTimestampFunction, $"Level {options.Level} needs a time-stamp function.");
        }

        if (options.Level >= CadesLevel.LongTerm && options.ValidationData is null)
        {
            throw new CadesException(CadesError.InvalidArgument, $"Level {options.Level} needs validation data options (trust anchors and a reference time).");
        }
    }

    private static CmsSignerSpec Specify(CmsSignerSpec signer, CadesSignOptions options)
    {
        if (!signer.SignedAttributes)
        {
            throw new CadesException(CadesError.InvalidArgument, "A CAdES signature signs attributes (EN 319 122-1 §6.3); a signer that signs the content directly cannot make one.");
        }

        if (signer.SigningCertificate != EssSigningCertificate.V2)
        {
            throw new CadesException(CadesError.InvalidArgument, "The baseline asks for the signing-certificate-v2 attribute (EN 319 122-1 §5.2.2.3, requirement i).");
        }

        // EN 319 122-1 §6.3: signing-time shall be present, so it comes from the options and never from a clock.
        return signer.With(options.SigningTime, CadesAttributes.For(options));
    }

    private static SignedDataOptions CmsOptions(CadesSignOptions options) => new()
    {
        ContentType = options.ContentType,
        Detached = options.Detached,
        Certificates = options.Certificates,
        Policy = options.Policy,
    };

    private static async ValueTask<SignedData> Raise(SignedData basic, ReadOnlyMemory<byte> content, CadesSignOptions options, CancellationToken ct)
    {
        if (options.Level == CadesLevel.Basic)
        {
            return basic;
        }

        return await CadesAugmenter.AugmentAsync(basic, new CadesAugmentOptions
        {
            Level = options.Level,
            Timestamp = options.Timestamp,
            TimestampHash = options.TimestampHash,
            ValidationData = options.ValidationData,
            DetachedContent = options.Detached ? content : default,
            Policy = options.Policy,
        }, ct).ConfigureAwait(false);
    }
}
