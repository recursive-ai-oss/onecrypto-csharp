using System.Linq;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Tsp;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;
using RecursiveAI.OneCrypto.AdES.Cades;

namespace RecursiveAI.OneCrypto.AdES.Tests;

/// <summary>The kinds of signing key the round trips cover.</summary>
public enum KeyKind
{
    Rsa2048,
    P256,
    P384,
    Ed25519,
    Ed448,
    MlDsa65,
}

/// <summary>A signer: certificate, key and the chain to embed.</summary>
internal sealed record TestSigner(Certificate Certificate, ISigningKey Key, IReadOnlyList<Certificate> Chain);

/// <summary>
/// A throwaway PKI built with the library itself (root, intermediate, signers of each key kind, a time-stamp authority), the revocation
/// data for it, and a one-page PDF to sign. Generated fresh in every run: nothing here is a real key.
/// </summary>
internal sealed class AdesKit
{
    private static readonly Lazy<AdesKit> Instance = new(() => new AdesKit());

    private readonly Dictionary<string, TestSigner> _signers = [];

    private AdesKit() : this(rsaOnly: false)
    {
    }

    /// <summary>A PKI whose certificates point at <paramref name="baseUrl"/> for CRLs, OCSP and nothing else, so a validator that fetches finds them on a local server.</summary>
    public static AdesKit CreateServing(string baseUrl) => new(rsaOnly: false, baseUrl);

    /// <summary>With <paramref name="rsaOnly"/>, every key in the chain (root, intermediate, time-stamp authority) is RSA, so no ECDSA signature appears anywhere in a file signed under it.</summary>
    private AdesKit(bool rsaOnly, string? baseUrl = null)
    {
        Now = DateTimeOffset.UtcNow;
        RsaOnly = rsaOnly;
        var rootKey = RSA.Create(3072);
        var opts = baseUrl is null
            ? new CertificateAuthorityOptions { CrlUrls = ["http://pki.example.test/ca.crl"], OcspUrls = ["http://ocsp.example.test/"] }
            : new CertificateAuthorityOptions { CrlUrls = [baseUrl + "/inter.crl"], OcspUrls = [baseUrl + "/ocsp"] };
        var rootOpts = baseUrl is null ? opts : new CertificateAuthorityOptions { CrlUrls = [baseUrl + "/root.crl"] };
        Root = CertificateAuthority.CreateRoot(DistinguishedName.Create((KnownOids.CommonName, "Test Root")), X509Signer.FromRsa(rootKey, HashAlgorithmName.SHA256), Now.AddDays(-900), TimeSpan.FromDays(3650), rootOpts);
        AsymmetricAlgorithm interKey = rsaOnly ? RSA.Create(3072) : ECDsa.Create(ECCurve.NamedCurves.nistP384);
        InterSigner = rsaOnly ? X509Signer.FromRsa((RSA)interKey, HashAlgorithmName.SHA256) : X509Signer.FromECDsa((ECDsa)interKey);
        Certificate inter = Root.Issue(PublicKeyInfo.FromAsymmetricAlgorithm(interKey), DistinguishedName.Create((KnownOids.CommonName, "Test Intermediate")),
            new CertificateIssueOptions { Profile = CertificateProfile.Intermediate, NotBefore = Now.AddDays(-800), Validity = TimeSpan.FromDays(1800) });
        Intermediate = new CertificateAuthority(inter, InterSigner, opts);
        LiveSource = new InMemoryRevocationSource(TimeSpan.FromDays(2));
        LiveResponder = new OcspResponder(new OcspResponderOptions { Issuer = Intermediate.Certificate, ResponderCertificate = Intermediate.Certificate, Signer = InterSigner, Source = LiveSource });
        AsymmetricAlgorithm tsaKey = rsaOnly ? RSA.Create(2048) : ECDsa.Create(ECCurve.NamedCurves.nistP256);
        TsaSigner = rsaOnly ? X509Signer.FromRsa((RSA)tsaKey, HashAlgorithmName.SHA256) : X509Signer.FromECDsa((ECDsa)tsaKey);
        TsaCertificate = Intermediate.Issue(PublicKeyInfo.FromAsymmetricAlgorithm(tsaKey), DistinguishedName.Create((KnownOids.CommonName, "Test Time-Stamp Authority")),
            new CertificateIssueOptions { Profile = CertificateProfile.TimeStamping, NotBefore = Now.AddDays(-700), Validity = TimeSpan.FromDays(900) });
        Authority = new TimeStampAuthority(new TimeStampAuthorityOptions
        {
            Certificate = TsaCertificate,
            Signer = TsaSigner,
            DefaultPolicy = "1.2.3.4.5",
            ChainCertificates = [inter],
        }, new CounterTimeStampSerialSource(1000));
    }

    /// <summary>The OCSP responder behind <see cref="LiveSource"/>, for a local server.</summary>
    public OcspResponder LiveResponder { get; }

    /// <summary>Serial numbers the live responder answers "good" for; register each certificate a test issues.</summary>
    public InMemoryRevocationSource LiveSource { get; }

    public static AdesKit Shared => Instance.Value;

    /// <summary>A separate PKI whose root, intermediate and time-stamp authority keys are all RSA.</summary>
    public static AdesKit CreateRsaOnly() => new(rsaOnly: true);

    /// <summary>The instant the PKI was generated; "now" for the tests, so they never read the clock again.</summary>
    public DateTimeOffset Now { get; }

    public CertificateAuthority Root { get; }

    public CertificateAuthority Intermediate { get; }

    public bool RsaOnly { get; }

    public X509Signer InterSigner { get; }

    public X509Signer TsaSigner { get; }

    public Certificate TsaCertificate { get; }

    public TimeStampAuthority Authority { get; }

    public TrustAnchor Anchor => TrustAnchor.FromCertificate(Root.Certificate);

    public Certificate[] Chain => [Intermediate.Certificate];

    /// <summary>A signer of the kind, valid from 400 days ago for almost two years unless told otherwise.</summary>
    public TestSigner Signer(KeyKind kind, string? name = null, DateTimeOffset? notBefore = null, TimeSpan? validity = null, CertificateProfile? profile = null)
    {
        string id = $"{kind}/{name}/{notBefore}/{validity}/{profile?.Name}";
        lock (_signers)
        {
            if (_signers.TryGetValue(id, out TestSigner? have))
            {
                return have;
            }

            ISigningKey key = kind switch
            {
                KeyKind.Rsa2048 => PrivateKey.FromRsa(RSA.Create(2048), ownsKey: true),
                KeyKind.P256 => PrivateKey.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP256), ownsKey: true),
                KeyKind.Ed25519 => PrivateKey.FromEd25519(Primitives.Ed25519PrivateKey.Generate(), ownsKey: true),
                KeyKind.Ed448 => PrivateKey.FromEd448(Primitives.Ed448PrivateKey.Generate(), ownsKey: true),
                KeyKind.MlDsa65 => PrivateKey.FromMlDsaPrivateKey(RecursiveAI.OneCrypto.Primitives.MlDsaPrivateKey.Generate(RecursiveAI.OneCrypto.Primitives.MlDsaParameterSet.MlDsa65), ownsKey: true),
                _ => PrivateKey.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP384), ownsKey: true),
            };
            Certificate cert = Intermediate.Issue(key.PublicKey, DistinguishedName.Create((KnownOids.CommonName, name ?? $"Test Signer {kind}")), new CertificateIssueOptions
            {
                Profile = profile ?? CertificateProfile.SMime,
                NotBefore = notBefore ?? Now.AddDays(-400),
                Validity = validity ?? TimeSpan.FromDays(700),
                SubjectAlternativeNames = [GeneralName.Email("signer@example.test")],
            });
            return _signers[id] = new TestSigner(cert, key, Chain);
        }
    }

    /// <summary>A time-stamp function backed by the library's own authority, stamping at <paramref name="at"/>.</summary>
    public CadesTimestampFunction Tsa(Func<DateTimeOffset> at, Action<TimeStampRequest>? seen = null) => (request, ct) =>
    {
        seen?.Invoke(request);
        return ValueTask.FromResult(Authority.Handle(request.Encoded, at()).Encoded.ToArray());
    };

    public CadesTimestampFunction Tsa(DateTimeOffset at) => Tsa(() => at);

    /// <summary>CRLs from the intermediate (for its certificates) and the root (for the intermediate), dated at <paramref name="thisUpdate"/>, listing <paramref name="revoked"/>.</summary>
    public RevocationData Crls(DateTimeOffset thisUpdate, params Certificate[] revoked)
    {
        CertificateRevocationList inter = Intermediate.IssueCrl(new CrlIssueOptions
        {
            ThisUpdate = thisUpdate,
            NextUpdate = thisUpdate.AddDays(30),
            Number = 7,
            Revoked = [.. revoked.Select(r => new RevokedCertificateInfo(r.SerialNumberValue, thisUpdate.AddDays(-1), RevocationReason.Superseded))],
        });
        CertificateRevocationList root = Root.IssueCrl(new CrlIssueOptions { ThisUpdate = thisUpdate, NextUpdate = thisUpdate.AddDays(30), Number = 3 });
        return new RevocationData { Crls = [inter, root] };
    }

    /// <summary>An OCSP response from the intermediate for each certificate (good).</summary>
    public RevocationData Ocsp(DateTimeOffset at, params Certificate[] certificates)
    {
        var source = new InMemoryRevocationSource(TimeSpan.FromDays(2));
        foreach (Certificate c in certificates)
        {
            source.SetGood(c.SerialNumber.Span);
        }

        var responder = new OcspResponder(new OcspResponderOptions { Issuer = Intermediate.Certificate, ResponderCertificate = Intermediate.Certificate, Signer = InterSigner, Source = source });
        OcspRequest request = OcspRequestBuilder.Create(new OcspRequestOptions { Requests = [.. certificates.Select(c => OcspCertId.Create(c, Intermediate.Certificate))] });
        return new RevocationData { OcspResponses = [responder.Handle(request.Encoded, at).BasicResponse!] };
    }

    public static RevocationData Merge(params RevocationData[] parts) => new()
    {
        Crls = [.. parts.SelectMany(static p => p.Crls)],
        OcspResponses = [.. parts.SelectMany(static p => p.OcspResponses)],
    };

    public CadesValidationData Validation(DateTimeOffset at, RevocationData? revocation) => new()
    {
        TrustAnchors = [Anchor],
        Intermediates = Chain,
        ReferenceTime = at,
        Revocation = revocation,
    };

    public CadesVerifyOptions Verify(DateTimeOffset at, RevocationData? revocation = null, byte[]? detached = null) => new()
    {
        DetachedContent = detached ?? default,
        TrustAnchors = [Anchor],
        Intermediates = Chain,
        ReferenceTime = at,
        Revocation = revocation,
    };
}
