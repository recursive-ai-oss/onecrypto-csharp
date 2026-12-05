using System.Net;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Online;
using RecursiveAI.OneCrypto.Online.Enrollment;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto;

/// <summary>An issued certificate with the keys that go with it, from <see cref="Acme.GetCertificateAsync"/>.</summary>
public sealed class AcmeIssuedCertificate : IDisposable
{
    private readonly string _certificateKeyPem;
    private readonly ECDsa _accountKey;

    internal AcmeIssuedCertificate(AcmeCertificateChain chain, string certificateKeyPem, string keyAlgorithm, string? keyFallbackReason, ECDsa accountKey, Uri accountUrl)
    {
        Chain = chain;
        _certificateKeyPem = certificateKeyPem;
        KeyAlgorithm = keyAlgorithm;
        KeyFallbackReason = keyFallbackReason;
        _accountKey = accountKey;
        AccountUrl = accountUrl;
    }

    /// <summary>The certificate chain the CA sent.</summary>
    public AcmeCertificateChain Chain { get; }

    /// <summary>The certificate chain as PEM, ready to write to a file.</summary>
    public string CertificatePem => Chain.Pem;

    /// <summary>The certificate's private key as an unencrypted PKCS #8 PEM. Treat it as a secret.</summary>
    public string PrivateKeyPem => _certificateKeyPem;

    /// <summary>The algorithm of the certificate's key: <c>ECDSA P-256</c>, or the post-quantum algorithm the policy chose and the CA accepted.</summary>
    public string KeyAlgorithm { get; }

    /// <summary>Why the key is classical although the policy asked for a post-quantum one (what the CA answered), or null when the policy's key was used or none was asked for.</summary>
    public string? KeyFallbackReason { get; }

    /// <summary>The account's private key as an unencrypted PKCS #8 PEM, to renew or revoke later without a new account.</summary>
    public string AccountKeyPem => _accountKey.ExportPkcs8PrivateKeyPem();

    /// <summary>The account URL at the CA.</summary>
    public Uri AccountUrl { get; }

    /// <summary>Releases the keys.</summary>
    public void Dispose()
    {
        _accountKey.Dispose();
    }
}

/// <summary>
/// ACME in one call. The CA, the names and a way to answer the challenge are all it takes: the keys are made here (ECDSA P-256), the account is created or found, and the terms
/// of service are agreed only if <c>agreeToTerms</c> says so.
/// </summary>
public static class Acme
{
    /// <summary>The Let's Encrypt production directory.</summary>
    public static Uri LetsEncrypt { get; } = new("https://acme-v02.api.letsencrypt.org/directory");

    /// <summary>The Let's Encrypt staging directory: same protocol, certificates no browser trusts, far higher rate limits. Use it to try things.</summary>
    public static Uri LetsEncryptStaging { get; } = new("https://acme-staging-v02.api.letsencrypt.org/directory");

    /// <summary>Gets a certificate for <paramref name="names"/>.</summary>
    /// <param name="directory">The CA's directory URL, for example <see cref="LetsEncrypt"/>.</param>
    /// <param name="names">DNS names (wildcards need a DNS responder) or IP addresses.</param>
    /// <param name="responder">Answers the challenges: <see cref="AcmeChallengeResponder.Http01"/> or <see cref="AcmeChallengeResponder.Dns01"/>.</param>
    /// <param name="contactEmail">An address for the CA's notices, or null.</param>
    /// <param name="agreeToTerms">True once a person has read the CA's terms of service; some CAs refuse an account without it.</param>
    /// <param name="fetcher">Sends the requests; null uses the default guarded transport.</param>
    /// <param name="policy">
    /// Null (the default) asks for an ECDSA P-256 certificate key, which every CA accepts. A policy asks first for the key it would choose for new data (composite ML-DSA under
    /// <c>Standard</c>, ML-DSA-87 under <c>Cnsa2</c>); if the CA refuses that key the same names are ordered again with ECDSA P-256 and
    /// <see cref="AcmeIssuedCertificate.KeyFallbackReason"/> says why. The account key is always ECDSA P-256.
    /// </param>
    /// <param name="cancellationToken">Cancels the issuance.</param>
    /// <returns>The chain and the keys. The caller disposes it.</returns>
    /// <exception cref="EnrollmentException">The CA refused or the exchange failed.</exception>
    public static async ValueTask<AcmeIssuedCertificate> GetCertificateAsync(Uri directory, IReadOnlyList<string> names, AcmeChallengeResponder responder, string? contactEmail = null, bool agreeToTerms = false, Fetcher? fetcher = null, CryptoPolicy? policy = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(names);
        var accountEc = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        try
        {
            using ISigningKey accountKey = PrivateKey.FromECDsa(accountEc);
            using var client = new AcmeClient(directory, accountKey, new AcmeOptions { Fetcher = fetcher });
            AcmeAccount account = await client.NewAccountAsync(
                new AcmeAccountRequest { Contacts = contactEmail is null ? [] : ["mailto:" + contactEmail], TermsOfServiceAgreed = agreeToTerms },
                cancellationToken).ConfigureAwait(false);
            (AcmeCertificateResult result, string pem, string algorithm, string? reason) = await ObtainAsync(client, [.. names.Select(Identify)], responder, null, policy, cancellationToken).ConfigureAwait(false);
            return new AcmeIssuedCertificate(result.Chain, pem, algorithm, reason, accountEc, account.Location);
        }
        catch
        {
            accountEc.Dispose();
            throw;
        }
    }

    /// <summary>Renews a certificate: a new order that names the old one as replaced (RFC 9773), with the account that issued it.</summary>
    /// <param name="directory">The CA's directory URL.</param>
    /// <param name="accountKeyPem">The account key (<see cref="AcmeIssuedCertificate.AccountKeyPem"/>).</param>
    /// <param name="accountUrl">The account URL (<see cref="AcmeIssuedCertificate.AccountUrl"/>).</param>
    /// <param name="current">The certificate to renew; its names are requested again.</param>
    /// <param name="responder">Answers the challenges.</param>
    /// <param name="fetcher">Sends the requests; null uses the default guarded transport.</param>
    /// <param name="policy">As for <see cref="GetCertificateAsync"/>: null asks for ECDSA P-256, a policy asks for its post-quantum key first.</param>
    /// <param name="cancellationToken">Cancels the issuance.</param>
    public static async ValueTask<AcmeIssuedCertificate> RenewAsync(Uri directory, string accountKeyPem, Uri accountUrl, Certificate current, AcmeChallengeResponder responder, Fetcher? fetcher = null, CryptoPolicy? policy = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(current);
        var accountEc = ECDsa.Create();
        try
        {
            accountEc.ImportFromPem(accountKeyPem);
            using ISigningKey accountKey = PrivateKey.FromECDsa(accountEc);
            using var client = new AcmeClient(directory, accountKey, new AcmeOptions { Fetcher = fetcher });
            client.UseAccount(accountUrl);
            IReadOnlyList<AcmeIdentifier> ids = NamesOf(current);
            string? replaces = current.AuthorityKeyIdentifier is { KeyIdentifier.IsEmpty: false } ? AcmeClient.CertificateId(current) : null;
            (AcmeCertificateResult result, string pem, string algorithm, string? reason) = await ObtainAsync(client, ids, responder, replaces, policy, cancellationToken).ConfigureAwait(false);
            return new AcmeIssuedCertificate(result.Chain, pem, algorithm, reason, accountEc, accountUrl);
        }
        catch
        {
            accountEc.Dispose();
            throw;
        }
    }

    /// <summary>Revokes a certificate with the account that issued it.</summary>
    /// <param name="directory">The CA's directory URL.</param>
    /// <param name="accountKeyPem">The account key.</param>
    /// <param name="accountUrl">The account URL.</param>
    /// <param name="certificate">The certificate to revoke.</param>
    /// <param name="reason">The reason; null sends none.</param>
    /// <param name="fetcher">Sends the requests; null uses the default guarded transport.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    public static async ValueTask RevokeAsync(Uri directory, string accountKeyPem, Uri accountUrl, Certificate certificate, AcmeRevocationReason? reason = null, Fetcher? fetcher = null, CancellationToken cancellationToken = default)
    {
        using var accountEc = ECDsa.Create();
        accountEc.ImportFromPem(accountKeyPem);
        using ISigningKey accountKey = PrivateKey.FromECDsa(accountEc);
        using var client = new AcmeClient(directory, accountKey, new AcmeOptions { Fetcher = fetcher });
        client.UseAccount(accountUrl);
        await client.RevokeCertificateAsync(certificate, reason, null, cancellationToken).ConfigureAwait(false);
    }

    // The CA decides whether a post-quantum certificate key is acceptable; a refusal of the request itself (RFC 8555 §7.4 badCSR, or a malformed finalize) means "not this key".
    private static async ValueTask<(AcmeCertificateResult Result, string Pem, string Algorithm, string? Reason)> ObtainAsync(
        AcmeClient client, IReadOnlyList<AcmeIdentifier> ids, AcmeChallengeResponder responder, string? replaces, CryptoPolicy? policy, CancellationToken cancellationToken)
    {
        string? reason = null;
        if (policy is { FipsMode: false } && policy.NewSignatureSuite != PostQuantumSignatureSuite.Classical)
        {
            (ISigningKey key, string pem, string algorithm) = NewPostQuantumKey(policy.NewSignatureSuite);
            using (key)
            {
                try
                {
                    AcmeCertificateResult pq = await client.ObtainCertificateAsync(ids, key, responder, replaces, cancellationToken).ConfigureAwait(false);
                    return (pq, pem, algorithm, null);
                }
                catch (EnrollmentException e) when (e.Failure == EnrollmentFailure.Rejected && IsKeyRefusal(e))
                {
                    reason = $"the CA refused a {algorithm} key ({e.ProblemType ?? "HTTP " + e.HttpStatus}: {e.Detail ?? e.Message})";
                }
            }
        }
        else if (policy is { FipsMode: true })
        {
            reason = "FIPS mode keeps post-quantum key generation on the platform, which has no certificate-key path here";
        }

        using ECDsa ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ISigningKey classical = PrivateKey.FromECDsa(ec);
        AcmeCertificateResult result = await client.ObtainCertificateAsync(ids, classical, responder, replaces, cancellationToken).ConfigureAwait(false);
        return (result, ec.ExportPkcs8PrivateKeyPem(), "ECDSA P-256", reason);
    }

    private static bool IsKeyRefusal(EnrollmentException e) =>
        e.ProblemType is { } t && (t.EndsWith(":badCSR", StringComparison.Ordinal) || t.EndsWith(":malformed", StringComparison.Ordinal) || t.EndsWith(":badPublicKey", StringComparison.Ordinal));

    private static (ISigningKey Key, string Pem, string Algorithm) NewPostQuantumKey(PostQuantumSignatureSuite suite)
    {
        if (suite == PostQuantumSignatureSuite.MlDsa87)
        {
            var k = MlDsaPrivateKey.Generate(MlDsaParameterSet.MlDsa87);
            using PrivateKeyInfo info = PrivateKeyInfo.FromMlDsaPrivateKey(k);
            return (PrivateKey.FromMlDsaPrivateKey(k, ownsKey: true), info.ToPem(), "ML-DSA-87");
        }

        var c = CompositeMlDsaPrivateKey.Generate(CompositeMlDsaSet.MlDsa65Ed25519);
        using PrivateKeyInfo ci = PrivateKeyInfo.FromCompositeMlDsaPrivateKey(c);
        return (PrivateKey.FromCompositeMlDsa(c, ownsKey: true), ci.ToPem(), "ML-DSA-65 with Ed25519");
    }

    internal static IReadOnlyList<AcmeIdentifier> NamesOf(Certificate c)
    {
        var list = new List<AcmeIdentifier>();
        foreach (GeneralName n in c.SubjectAlternativeName?.Names ?? [])
        {
            if (n.Kind == GeneralNameKind.DnsName && n.Value is { Length: > 0 } dns)
            {
                list.Add(AcmeIdentifier.Dns(dns));
            }
            else if (n.Kind == GeneralNameKind.IPAddress && n.IPAddressBytes.Length is 4 or 16)
            {
                list.Add(AcmeIdentifier.Ip(new IPAddress(n.IPAddressBytes.Span).ToString()));
            }
        }

        return list;
    }

    private static AcmeIdentifier Identify(string name) => IPAddress.TryParse(name, out _) ? AcmeIdentifier.Ip(name) : AcmeIdentifier.Dns(name);
}
