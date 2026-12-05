using System.Net;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Online;
using RecursiveAI.OneCrypto.Online.Enrollment;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto;

/// <summary>An issued certificate with the keys that go with it, from <see cref="Acme.GetCertificateAsync"/>.</summary>
public sealed class AcmeIssuedCertificate : IDisposable
{
    private readonly ECDsa _certificateKey;
    private readonly ECDsa _accountKey;

    internal AcmeIssuedCertificate(AcmeCertificateChain chain, ECDsa certificateKey, ECDsa accountKey, Uri accountUrl)
    {
        Chain = chain;
        _certificateKey = certificateKey;
        _accountKey = accountKey;
        AccountUrl = accountUrl;
    }

    /// <summary>The certificate chain the CA sent.</summary>
    public AcmeCertificateChain Chain { get; }

    /// <summary>The certificate chain as PEM, ready to write to a file.</summary>
    public string CertificatePem => Chain.Pem;

    /// <summary>The certificate's private key as an unencrypted PKCS #8 PEM. Treat it as a secret.</summary>
    public string PrivateKeyPem => _certificateKey.ExportPkcs8PrivateKeyPem();

    /// <summary>The account's private key as an unencrypted PKCS #8 PEM, to renew or revoke later without a new account.</summary>
    public string AccountKeyPem => _accountKey.ExportPkcs8PrivateKeyPem();

    /// <summary>The account URL at the CA.</summary>
    public Uri AccountUrl { get; }

    /// <summary>Releases the keys.</summary>
    public void Dispose()
    {
        _certificateKey.Dispose();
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
    /// <param name="cancellationToken">Cancels the issuance.</param>
    /// <returns>The chain and the keys. The caller disposes it.</returns>
    /// <exception cref="EnrollmentException">The CA refused or the exchange failed.</exception>
    public static async ValueTask<AcmeIssuedCertificate> GetCertificateAsync(Uri directory, IReadOnlyList<string> names, AcmeChallengeResponder responder, string? contactEmail = null, bool agreeToTerms = false, Fetcher? fetcher = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(names);
        var accountEc = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var certificateEc = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        try
        {
            using ISigningKey accountKey = PrivateKey.FromECDsa(accountEc);
            using ISigningKey certificateKey = PrivateKey.FromECDsa(certificateEc);
            using var client = new AcmeClient(directory, accountKey, new AcmeOptions { Fetcher = fetcher });
            AcmeAccount account = await client.NewAccountAsync(
                new AcmeAccountRequest { Contacts = contactEmail is null ? [] : ["mailto:" + contactEmail], TermsOfServiceAgreed = agreeToTerms },
                cancellationToken).ConfigureAwait(false);
            AcmeCertificateResult result = await client.ObtainCertificateAsync([.. names.Select(Identify)], certificateKey, responder, null, cancellationToken).ConfigureAwait(false);
            return new AcmeIssuedCertificate(result.Chain, certificateEc, accountEc, account.Location);
        }
        catch
        {
            accountEc.Dispose();
            certificateEc.Dispose();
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
    /// <param name="cancellationToken">Cancels the issuance.</param>
    public static async ValueTask<AcmeIssuedCertificate> RenewAsync(Uri directory, string accountKeyPem, Uri accountUrl, Certificate current, AcmeChallengeResponder responder, Fetcher? fetcher = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(current);
        var accountEc = ECDsa.Create();
        accountEc.ImportFromPem(accountKeyPem);
        var certificateEc = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        try
        {
            using ISigningKey accountKey = PrivateKey.FromECDsa(accountEc);
            using ISigningKey certificateKey = PrivateKey.FromECDsa(certificateEc);
            using var client = new AcmeClient(directory, accountKey, new AcmeOptions { Fetcher = fetcher });
            client.UseAccount(accountUrl);
            IReadOnlyList<AcmeIdentifier> ids = NamesOf(current);
            string? replaces = current.AuthorityKeyIdentifier is { KeyIdentifier.IsEmpty: false } ? AcmeClient.CertificateId(current) : null;
            AcmeCertificateResult result = await client.ObtainCertificateAsync(ids, certificateKey, responder, replaces, cancellationToken).ConfigureAwait(false);
            return new AcmeIssuedCertificate(result.Chain, certificateEc, accountEc, accountUrl);
        }
        catch
        {
            accountEc.Dispose();
            certificateEc.Dispose();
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

    internal static IReadOnlyList<AcmeIdentifier> NamesOf(Certificate c)
    {
        var list = new List<AcmeIdentifier>();
        foreach (GeneralName n in c.SubjectAlternativeName?.Names ?? [])
        {
            if (n.Kind == GeneralNameKind.DnsName)
            {
                list.Add(AcmeIdentifier.Dns(n.ToString()));
            }
        }

        return list;
    }

    private static AcmeIdentifier Identify(string name) => IPAddress.TryParse(name, out _) ? AcmeIdentifier.Ip(name) : AcmeIdentifier.Dns(name);
}
