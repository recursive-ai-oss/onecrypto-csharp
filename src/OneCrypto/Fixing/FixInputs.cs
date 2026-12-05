using System.Linq;
using System.Text;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Fixing;

/// <summary>Loading the certificates, keys and CA a request names.</summary>
internal static class FixInputs
{
    public sealed class AuthorityScope(CertificateAuthority authority, LoadedItems keys) : IDisposable
    {
        public CertificateAuthority Authority { get; } = authority;

        public void Dispose() => keys.Dispose();
    }

    // The CA's signer uses the loaded key, so the key stays alive until the scope is disposed.
    public static AuthorityScope? LoadAuthority(FixRequest r)
    {
        if (r.CaCertificate is null && r.CaKey is null)
        {
            return null;
        }

        if (r.CaCertificate is null || r.CaKey is null)
        {
            throw new FixException(FixFailure.MissingInput, "Issuing needs both --ca (the CA certificate) and --ca-key (its private key).");
        }

        Certificate cert = LoadCertificate(r.CaCertificate, r);
        LoadedItems keyItems = Crypto.Load(r.CaKey, r.Password);
        ISigningKey? signing = keyItems.PrivateKeys.FirstOrDefault(static p => p.Signing is not null)?.Signing;
        if (signing is null)
        {
            keyItems.Dispose();
            throw new FixException(FixFailure.MissingInput, $"'{r.CaKey}' holds no signing key.");
        }

        try
        {
            return new AuthorityScope(new CertificateAuthority(cert, X509Signer.FromKey(signing), new CertificateAuthorityOptions { Policy = r.Policy ?? CryptoPolicy.Standard }), keyItems);
        }
        catch (ArgumentException e)
        {
            // RFC 5280 §4.2.1.9: only a certificate with basicConstraints cA can issue.
            keyItems.Dispose();
            throw new FixException(FixFailure.MissingInput, $"'{r.CaCertificate}' cannot act as a CA: {e.Message}", e);
        }
    }

    public static Certificate LoadCertificate(string path, FixRequest r)
    {
        using LoadedItems items = Crypto.Load(path, r.Password);
        return items.Certificates.Count > 0 ? items.Certificates[0] : throw new FixException(FixFailure.MissingInput, $"'{path}' holds no certificate.");
    }
}

/// <summary>
/// The identity a re-signed artefact is signed with: the certificate and key the caller supplied, or, when none were supplied, a new key and a certificate for the old signer's
/// subject (issued by the CA when one was given, otherwise self-signed). Used by every re-sign fix, so CMS and PDF behave alike.
/// </summary>
public sealed class FixSignerIdentity : IDisposable
{
    private readonly FixKey? _generated;
    private readonly LoadedItems? _keyItems;
    private readonly FixResult _notes;

    private FixSignerIdentity(Certificate certificate, ISigningKey key, FixKey? generated, LoadedItems? keyItems, FixResult notes)
    {
        Certificate = certificate;
        Key = key;
        _generated = generated;
        _keyItems = keyItems;
        _notes = notes;
    }

    /// <summary>The signer's certificate.</summary>
    public Certificate Certificate { get; }

    /// <summary>The signing key.</summary>
    public ISigningKey Key { get; }

    /// <summary>Chooses the identity for <paramref name="request"/>.</summary>
    /// <param name="request">The request: <see cref="FixRequest.SignerCertificate"/> and <see cref="FixRequest.SignerKey"/> (both or neither), and the CA when one issues.</param>
    /// <param name="target">The algorithm of a generated key.</param>
    /// <param name="prior">The old signer's certificate, whose subject, usages and names a generated certificate carries over.</param>
    /// <exception cref="FixException">An input is missing or unusable.</exception>
    public static FixSignerIdentity Resolve(FixRequest request, FixTarget target, Certificate? prior)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(target);
        var notes = new FixResult("re-sign");
        if (request.SignerCertificate is not null && request.SignerKey is not null)
        {
            Certificate cert = FixInputs.LoadCertificate(request.SignerCertificate, request);
            LoadedItems items = Crypto.Load(request.SignerKey, request.Password);
            ISigningKey? key = items.PrivateKeys.FirstOrDefault(static p => p.Signing is not null)?.Signing;
            if (key is null)
            {
                items.Dispose();
                throw new FixException(FixFailure.MissingInput, $"'{request.SignerKey}' holds no signing key.");
            }

            return new FixSignerIdentity(cert, key, null, items, notes);
        }

        if (request.SignerCertificate is not null || request.SignerKey is not null)
        {
            throw new FixException(FixFailure.MissingInput, "Give both --signer-cert and --signer-key, or neither.");
        }

        // No signer given: a new key and certificate for the old signer's subject, so the signature can move in one command.
        if (prior is null)
        {
            throw new FixException(FixFailure.MissingInput, "The original carries no signer certificate to take the subject from; give --signer-cert and --signer-key.");
        }

        FixKey generated = FixKeys.Generate(target);
        try
        {
            using FixInputs.AuthorityScope? scope = FixInputs.LoadAuthority(request);
            CertificateAuthority? ca = scope?.Authority;
            FixResult issued = CertificateFix.Reissue(prior, target, new ReissueOptions { Authority = ca, Now = request.Now, Policy = request.Policy, Key = generated, SelfSigned = true });
            Certificate cert = Certificate.FromPem(Encoding.ASCII.GetString(issued.Files["certificate"]));
            notes.AddFile("signer-private-key", issued.Files["private-key"], $"The new {target.Name} signing key.");
            notes.AddFile("signer-certificate", issued.Files["certificate"], ca is null
                ? "Its certificate, self-signed: whoever verifies the new signature has to trust it directly or be given a CA-issued one."
                : $"Its certificate, issued by '{ca.Certificate.Subject}'.");
            return new FixSignerIdentity(cert, generated.Signing!, generated, null, notes);
        }
        catch
        {
            generated.Dispose();
            throw;
        }
    }

    /// <summary>Adds the new key and certificate (when this fix generated them) to the result's files and report.</summary>
    public void AddTo(FixResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        foreach (FixItem i in _notes.Items)
        {
            result.Add(i.Action, i.Artefact, i.Description);
        }

        foreach ((string role, byte[] file) in _notes.Files)
        {
            result.AddFile2(role, file);
        }
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        _generated?.Dispose();
        _keyItems?.Dispose();
    }
}
