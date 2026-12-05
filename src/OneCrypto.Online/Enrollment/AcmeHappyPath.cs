using System.Net;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Online.Enrollment;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Online.Enrollment;

/// <summary>
/// What the caller does to prove control of a name: put the challenge material where the CA will look, and take it away again. The library never opens a socket for this.
/// </summary>
public abstract class AcmeChallengeResponder
{
    /// <summary>The challenge types this responder can answer, most preferred first. A wildcard name only ever uses <c>dns-01</c> (RFC 8555 §8.3).</summary>
    public abstract IReadOnlyList<string> ChallengeTypes { get; }

    /// <summary>Publishes the material for <paramref name="solution"/> and returns once the CA can see it.</summary>
    /// <param name="solution">What to serve or publish.</param>
    /// <param name="cancellationToken">Cancels the work.</param>
    public abstract ValueTask PresentAsync(AcmeChallengeSolution solution, CancellationToken cancellationToken);

    /// <summary>Removes what <see cref="PresentAsync"/> published. Called after the authorization settled, successfully or not; default does nothing.</summary>
    /// <param name="solution">The same solution.</param>
    /// <param name="cancellationToken">Cancels the work.</param>
    public virtual ValueTask CleanUpAsync(AcmeChallengeSolution solution, CancellationToken cancellationToken) => ValueTask.CompletedTask;

    /// <summary>A responder for <c>http-01</c>: the callback serves <see cref="AcmeChallengeSolution.HttpBody"/> at <see cref="AcmeChallengeSolution.HttpPath"/> on port 80 of the name.</summary>
    /// <param name="present">Starts serving.</param>
    /// <param name="cleanUp">Stops serving; null for nothing.</param>
    public static AcmeChallengeResponder Http01(Func<AcmeChallengeSolution, CancellationToken, ValueTask> present, Func<AcmeChallengeSolution, CancellationToken, ValueTask>? cleanUp = null) =>
        new DelegateResponder(["http-01"], present, cleanUp);

    /// <summary>A responder for <c>dns-01</c>: the callback publishes the TXT record <see cref="AcmeChallengeSolution.DnsRecordName"/> = <see cref="AcmeChallengeSolution.DnsRecordValue"/> and returns once it resolves.</summary>
    /// <param name="present">Publishes the record.</param>
    /// <param name="cleanUp">Removes it; null for nothing.</param>
    public static AcmeChallengeResponder Dns01(Func<AcmeChallengeSolution, CancellationToken, ValueTask> present, Func<AcmeChallengeSolution, CancellationToken, ValueTask>? cleanUp = null) =>
        new DelegateResponder(["dns-01"], present, cleanUp);

    private sealed class DelegateResponder(IReadOnlyList<string> types, Func<AcmeChallengeSolution, CancellationToken, ValueTask> present, Func<AcmeChallengeSolution, CancellationToken, ValueTask>? cleanUp) : AcmeChallengeResponder
    {
        public override IReadOnlyList<string> ChallengeTypes => types;

        public override ValueTask PresentAsync(AcmeChallengeSolution solution, CancellationToken cancellationToken) => present(solution, cancellationToken);

        public override ValueTask CleanUpAsync(AcmeChallengeSolution solution, CancellationToken cancellationToken) => cleanUp is null ? ValueTask.CompletedTask : cleanUp(solution, cancellationToken);
    }
}

public sealed partial class AcmeClient
{
    /// <summary>
    /// Runs a whole issuance: an order for <paramref name="identifiers"/>, every authorization answered through <paramref name="responder"/>, a CSR for <paramref name="certificateKey"/>, finalization and download.
    /// Needs an account (<see cref="NewAccountAsync"/> or <see cref="UseAccount"/>).
    /// </summary>
    /// <param name="identifiers">The names (and addresses) for the certificate; the first DNS name becomes the subject common name.</param>
    /// <param name="certificateKey">The certificate's key. RSA, ECDSA, Ed25519 and the post-quantum signature keys all work as far as the CA accepts them.</param>
    /// <param name="responder">Answers the challenges.</param>
    /// <param name="replaces">The <see cref="CertificateId"/> of the certificate this renews (RFC 9773 §5), or null.</param>
    /// <param name="cancellationToken">Cancels the issuance.</param>
    public async ValueTask<AcmeCertificateResult> ObtainCertificateAsync(IReadOnlyList<AcmeIdentifier> identifiers, ISigningKey certificateKey, AcmeChallengeResponder responder, string? replaces = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(identifiers);
        ArgumentNullException.ThrowIfNull(certificateKey);
        ArgumentNullException.ThrowIfNull(responder);
        AcmeOrder order = await NewOrderAsync(identifiers, replaces: replaces, cancellationToken: cancellationToken).ConfigureAwait(false);
        foreach (Uri authUrl in order.Authorizations)
        {
            AcmeAuthorization auth = await GetAuthorizationAsync(authUrl, cancellationToken).ConfigureAwait(false);
            if (!IsForRequestedIdentifier(auth, identifiers))
            {
                // The identifier goes into a DNS record name or a path of the caller's responder: it has to be one the caller asked for, not whatever the server wrote.
                throw new EnrollmentException(EnrollmentFailure.VerificationFailed, $"the server returned an authorization for {auth.Identifier.Type} \"{auth.Identifier.Value}\", which was not requested");
            }

            if (auth.Status == "valid")
            {
                continue;
            }

            // RFC 8555 §8.3: a wildcard authorization can only be proven by dns-01.
            AcmeChallenge? challenge = null;
            foreach (string type in responder.ChallengeTypes.Where(t => !auth.Wildcard || t == "dns-01"))
            {
                challenge = auth.Challenges.FirstOrDefault(c => c.Type == type);
                if (challenge is not null)
                {
                    break;
                }
            }

            if (challenge is null)
            {
                throw new EnrollmentException(EnrollmentFailure.NotSupported, $"the CA offers no challenge this responder answers for {auth.Identifier.Value} (offered: {string.Join(", ", auth.Challenges.Select(static c => c.Type))})");
            }

            AcmeChallengeSolution solution = Solve(auth, challenge);
            await responder.PresentAsync(solution, cancellationToken).ConfigureAwait(false);
            try
            {
                await AnswerChallengeAsync(challenge, cancellationToken).ConfigureAwait(false);
                await WaitForAuthorizationAsync(authUrl, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                await responder.CleanUpAsync(solution, CancellationToken.None).ConfigureAwait(false);
            }
        }

        order = await WaitForOrderAsync(order.Url, ["ready", "valid"], cancellationToken).ConfigureAwait(false);
        CertificateSigningRequest csr = AcmeCsr.Create(identifiers, certificateKey);
        order = await FinalizeAsync(order, csr, cancellationToken).ConfigureAwait(false);
        return await DownloadCertificateAsync(order, certificateKey.PublicKey, cancellationToken).ConfigureAwait(false);
    }
}

public sealed partial class AcmeClient
{
    // RFC 8555 §7.1.4: the identifier of a wildcard authorization is the base domain, with "wildcard": true; the order names it as "*." plus that domain.
    internal static bool IsForRequestedIdentifier(AcmeAuthorization auth, IReadOnlyList<AcmeIdentifier> requested)
    {
        foreach (AcmeIdentifier want in requested)
        {
            if (!string.Equals(want.Type, auth.Identifier.Type, StringComparison.Ordinal))
            {
                continue;
            }

            string name = auth.Wildcard ? "*." + auth.Identifier.Value : auth.Identifier.Value;
            if (string.Equals(want.Value, name, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (want.Type == "ip" && IPAddress.TryParse(want.Value, out IPAddress? a) && IPAddress.TryParse(auth.Identifier.Value, out IPAddress? b) && a.Equals(b))
            {
                return true;
            }
        }

        return false;
    }
}

internal static class AcmeCsr
{
    internal static CertificateSigningRequest Create(IReadOnlyList<AcmeIdentifier> identifiers, ISigningKey key)
    {
        var names = new List<GeneralName>();
        foreach (AcmeIdentifier id in identifiers)
        {
            names.Add(id.Type == "ip" && IPAddress.TryParse(id.Value, out IPAddress? ip) ? GeneralName.FromIPAddress(ip.GetAddressBytes()) : GeneralName.Dns(id.Value));
        }

        string? cn = identifiers.FirstOrDefault(static i => i.Type == "dns" && !i.Value.StartsWith('*'))?.Value;
        DistinguishedName subject = cn is not null && cn.Length <= 64 ? DistinguishedName.Parse("CN=" + cn) : DistinguishedName.Parse(string.Empty);
        return CertificateSigningRequestBuilder.Create(
            new CertificateSigningRequestOptions { Subject = subject, Extensions = [Extension.Create(new SubjectAlternativeName(names), critical: false)] },
            X509Signer.FromKey(key));
    }
}

