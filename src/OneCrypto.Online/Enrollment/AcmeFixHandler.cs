using System.Text;
using RecursiveAI.OneCrypto.Fixing;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Scanning;

namespace RecursiveAI.OneCrypto.Online.Enrollment;

/// <summary>Where the <see cref="AcmeFixHandler"/> orders from and how it answers the CA's challenge.</summary>
public sealed class AcmeFixOptions
{
    /// <summary>The CA's ACME directory URL. Required.</summary>
    public required Uri Directory { get; init; }

    /// <summary>
    /// A web server's document root. The <c>http-01</c> challenge file is written to <c>.well-known/acme-challenge/&lt;token&gt;</c> under it and removed afterwards.
    /// Required to order; a dry run does not need it.
    /// </summary>
    public string? WebRoot { get; init; }

    /// <summary>An address for the CA's notices, or null.</summary>
    public string? ContactEmail { get; init; }

    /// <summary>True once a person has read the CA's terms of service.</summary>
    public bool AgreeToTerms { get; init; }

    /// <summary>Sends the requests; null uses the default guarded transport.</summary>
    public Fetcher? Fetcher { get; init; }
}

/// <summary>
/// The reissue fix for a certificate whose new copy comes from an ACME CA instead of a CA the caller holds: orders the same DNS names and addresses, answers
/// <c>http-01</c> through a web root, and writes the chain and the new private key. The key follows the request's policy; the CA's refusal of a post-quantum key
/// falls back to ECDSA P-256 and the report says so. Nothing is ordered unless the request applies.
/// </summary>
public sealed class AcmeFixHandler : IFixHandler
{
    private const long MaxSmallFile = 64L << 20;
    private readonly AcmeFixOptions _options;

    /// <summary>Creates the handler.</summary>
    /// <param name="options">The CA and the challenge answer.</param>
    public AcmeFixHandler(AcmeFixOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        _options = options;
    }

    /// <inheritdoc/>
    public bool TryFix(FixRequest request, out FixResult? result)
    {
        try
        {
            return TryReissue(request, out result);
        }
        catch (EnrollmentException e)
        {
            throw new FixException(FixFailure.UnsupportedInput, $"'{request.Path}': the ACME order failed: {e.Message}", e);
        }
    }

    private bool TryReissue(FixRequest request, out FixResult? result)
    {
        ArgumentNullException.ThrowIfNull(request);
        result = null;
        if (request.Verb != FixVerb.Reissue)
        {
            return false;
        }

        var info = new FileInfo(request.Path);
        if (info.Length > MaxSmallFile)
        {
            throw new FixException(FixFailure.UnsupportedInput, $"'{request.Path}' is larger than {MaxSmallFile >> 20} MiB, more than this fix reads into memory.");
        }

        if (!Crypto.TryLoad(File.ReadAllBytes(request.Path), out LoadedItems? items, out _, request.Password) || items is null || items.Certificates.Count == 0)
        {
            return false;
        }

        using (items)
        {
            Certificate old = items.Certificates[0];
            if (old.BasicConstraints?.IsCA == true)
            {
                throw new FixException(FixFailure.UnsupportedInput, "An ACME CA issues end-entity certificates; this one is a CA certificate.");
            }

            IReadOnlyList<AcmeIdentifier> names = Acme.NamesOf(old);
            if (names.Count == 0)
            {
                throw new FixException(FixFailure.UnsupportedInput, "The certificate has no DNS name or IP address in its subject alternative names, which is all an ACME order can name.");
            }

            string list = string.Join(", ", names.Select(static n => n.Value));
            var res = new FixResult("reissue");
            if (!request.Apply)
            {
                res.Add(FixAction.Written, "certificate", $"Would order a certificate for {list} from {_options.Directory} and write the chain and its new private key.");
                result = res;
                return true;
            }

            if (_options.WebRoot is not { Length: > 0 } root || !Directory.Exists(root))
            {
                throw new FixException(FixFailure.MissingInput, "Ordering through ACME needs the web root that serves /.well-known/acme-challenge/ (--acme-webroot DIR).");
            }

            AcmeChallengeResponder responder = AcmeChallengeResponder.Http01(
                (s, ct) => WriteChallenge(root, s, ct),
                (s, ct) => RemoveChallenge(root, s));
            AcmeIssuedCertificate issued = Acme.GetCertificateAsync(
                _options.Directory, [.. names.Select(static n => n.Value)], responder, _options.ContactEmail, _options.AgreeToTerms, _options.Fetcher, request.Policy ?? CryptoPolicy.Standard)
                .AsTask().GetAwaiter().GetResult();
            using (issued)
            {
                res.AddFile("private-key", Encoding.ASCII.GetBytes(issued.PrivateKeyPem), $"A new {issued.KeyAlgorithm} private key (unencrypted PKCS #8): store it as carefully as the one it replaces.");
                res.AddFile("certificate", Encoding.ASCII.GetBytes(issued.CertificatePem), $"The certificate chain for {list} from {_options.Directory}, valid {issued.Chain.EndEntity.NotBefore:u} to {issued.Chain.EndEntity.NotAfter:u}.");
                if (issued.KeyFallbackReason is { } why)
                {
                    res.Add(FixAction.Skipped, "post-quantum-key", $"The key is {issued.KeyAlgorithm}: {why}.");
                }

                res.Add(FixAction.Kept, "old-certificate", "The old certificate and key are unchanged. Revoke them once the new certificate is deployed.");
            }

            result = res;
            return true;
        }
    }

    // RFC 8555 §8.3: the token is base64url text. A CA-supplied token is checked before it becomes a file name, so a hostile server cannot write outside the web root.
    internal static string TokenPath(string root, AcmeChallengeSolution s)
    {
        string token = s.Challenge.Token;
        if (token.Length is 0 or > 256 || !token.All(static c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
        {
            throw new EnrollmentException(EnrollmentFailure.MalformedResponse, "the CA's challenge token is not base64url text");
        }

        return Path.Combine(root, ".well-known", "acme-challenge", token);
    }

    private static async ValueTask WriteChallenge(string root, AcmeChallengeSolution s, CancellationToken ct)
    {
        string path = TokenPath(root, s);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        await File.WriteAllTextAsync(path, s.HttpBody, Encoding.ASCII, ct).ConfigureAwait(false);
    }

    private static ValueTask RemoveChallenge(string root, AcmeChallengeSolution s)
    {
        File.Delete(TokenPath(root, s));
        return ValueTask.CompletedTask;
    }
}
