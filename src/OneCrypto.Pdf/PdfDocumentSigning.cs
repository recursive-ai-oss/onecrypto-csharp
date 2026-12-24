using System.Security.Cryptography;
using OnePdf;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Validation;

namespace RecursiveAI.OneCrypto.Pdf;

/// <summary>
/// The happy path for PDF signatures, as calls on OnePDF's <see cref="PdfDocument"/>: sign at PAdES B-LTA (the signature, a signature time-stamp, the
/// validation data in the document security store and a document time-stamp) and validate every signature in a file.
/// Algorithms come from the signer's key and the <see cref="CryptoPolicy"/>, never from a parameter here.
/// Drop to <see cref="PadesSigner"/>, <see cref="PadesAugmenter"/> and <see cref="PadesVerifier"/> to choose the level, the digest, RSA-PSS, the field or the appearance.
/// </summary>
/// <remarks>
/// <see cref="Validate"/> reports what the PDF says and what the validator proves (signature, chain, revocation, time-stamps, later modifications) and never claims a
/// qualified electronic signature under eIDAS. That verdict needs the EU Trusted Lists and ETSI TS 119 615: <see cref="PdfEtsiValidation.ValidateEtsi"/> returns it, through the AdES package.
/// </remarks>
public static class PdfDocumentSigning
{
    /// <summary>
    /// Signs the document at PAdES B-LTA in one call: the signature, a time-stamp on it from <paramref name="timestamp"/>, then the validation data gathered from
    /// <paramref name="validation"/> (which may ask its sources after the time-stamp), and a document time-stamp over all of it.
    /// </summary>
    /// <param name="document">A document opened with <see cref="PdfOpenOptions.AllowEditing"/>.</param>
    /// <param name="output">A writable stream; nothing is written when the call fails before signing.</param>
    /// <param name="signer">The signer's certificate, key and chain.</param>
    /// <param name="timestamp">The time-stamp authority function. With the <c>.Online</c> package: <c>new TsaClient(fetcher, authorityUrl).GetTimestampAsync</c>.</param>
    /// <param name="validation">Trust anchors, the revocation data you hold and any sources to ask, and the reference time.</param>
    /// <param name="policy">Judges the signature and time-stamp algorithms; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock for the signing time; the system clock when null.</param>
    /// <param name="cancellationToken">Cancels the call and the lookups.</param>
    /// <returns>What was written: the field, the level reached and the number of revisions.</returns>
    /// <exception cref="PadesException">The document cannot take the signature, the time-stamp is refused, or the validation data is incomplete; <see cref="PadesException.Reason"/> says which.</exception>
    /// <exception cref="PdfSigningException">OnePDF refused the field, or a certification or field lock of a signature in the file forbids the signature (<see cref="PdfSigningError.CertificationForbidsChanges"/>; nothing is written).</exception>
    public static PadesSignResult SignLta(this PdfDocument document, Stream output, PkiIdentity signer, PadesTimestampFunction timestamp, PadesValidationData validation, CryptoPolicy? policy = null, TimeProvider? time = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(signer);
        return document.SignPadesArchive(output, signer.SigningKey ?? throw new ArgumentException("The identity's key cannot sign.", nameof(signer)), signer.Certificate, signer.Chain,
            Options(timestamp, policy, time), validation, cancellationToken);
    }

    /// <summary>Asynchronous twin of <see cref="SignLta"/>; the time-stamp function and the validation sources run asynchronously.</summary>
    /// <param name="document">A document opened with <see cref="PdfOpenOptions.AllowEditing"/>.</param>
    /// <param name="output">A writable stream.</param>
    /// <param name="signer">The signer's certificate, key and chain.</param>
    /// <param name="timestamp">The time-stamp authority function.</param>
    /// <param name="validation">Trust anchors, the revocation data you hold and any sources to ask, and the reference time.</param>
    /// <param name="policy">Judges the signature and time-stamp algorithms; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock for the signing time; the system clock when null.</param>
    /// <param name="cancellationToken">Cancels the call and the lookups.</param>
    /// <returns>What was written.</returns>
    public static ValueTask<PadesSignResult> SignLtaAsync(this PdfDocument document, Stream output, PkiIdentity signer, PadesTimestampFunction timestamp, PadesValidationData validation, CryptoPolicy? policy = null, TimeProvider? time = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(signer);
        return document.SignPadesArchiveAsync(output, signer.SigningKey ?? throw new ArgumentException("The identity's key cannot sign.", nameof(signer)), signer.Certificate, signer.Chain,
            Options(timestamp, policy, time), validation, cancellationToken);
    }

    /// <summary>
    /// Validates every signature and document time-stamp in the file against the trust anchors you name, at the time you name. Offline: revocation data comes only
    /// from the file, and a chain without any is reported with <see cref="VerificationOutcome.RevocationUnknown"/>, never as valid.
    /// </summary>
    /// <param name="document">The document.</param>
    /// <param name="trusted">The trust anchors, for example a dev CA's root.</param>
    /// <param name="policy">Judges every algorithm at the instant it is judged at; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock for the reference time; the system clock when null.</param>
    /// <param name="cancellationToken">Checked between signatures.</param>
    /// <returns>One report per signature: <see cref="PadesSignatureReport.Outcome"/> (valid only when revocation is settled), level, chain, time-stamps and a check per rule.</returns>
    public static PadesReport Validate(this PdfDocument document, IEnumerable<Certificate> trusted, CryptoPolicy? policy = null, TimeProvider? time = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(trusted);
        return document.VerifyPades(new PadesVerifyOptions
        {
            TrustAnchors = [.. trusted.Select(TrustAnchor.FromCertificate)],
            ReferenceTime = (time ?? TimeProvider.System).GetUtcNow(),
            Policy = policy ?? CryptoPolicy.Standard,
        }, cancellationToken);
    }

    private static PadesSignOptions Options(PadesTimestampFunction timestamp, CryptoPolicy? policy, TimeProvider? time)
    {
        ArgumentNullException.ThrowIfNull(timestamp);
        policy ??= CryptoPolicy.Standard;
        DateTimeOffset now = (time ?? TimeProvider.System).GetUtcNow();
        HashAlgorithmName hash = HashFor(policy, now);
        return new PadesSignOptions { Timestamp = timestamp, Policy = policy, ReferenceTime = now, Hash = hash, TimestampHash = hash };
    }

    // The digest the policy accepts for new signatures: SHA-256 where it does, SHA-384 or SHA-512 where it does not (CNSA 2.0).
    private static HashAlgorithmName HashFor(CryptoPolicy policy, DateTimeOffset now)
    {
        foreach (HashAlgorithmName h in new[] { HashAlgorithmName.SHA256, HashAlgorithmName.SHA384, HashAlgorithmName.SHA512 })
        {
            if (policy.CheckHash(h, CryptoUse.Sign, now).Verdict != PolicyVerdict.Rejected)
            {
                return h;
            }
        }

        return HashAlgorithmName.SHA512;
    }
}
