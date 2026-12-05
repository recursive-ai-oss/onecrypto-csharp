using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Policy;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.HappyPath.Tests;

public class PkiTests
{
    private static T Ext<T>(Certificate c) where T : class, IExtensionValue<T> => c.TryGetExtension(out T? v) ? v! : throw new InvalidOperationException(typeof(T).Name);

    private static readonly FixedTime Now = new(DateTimeOffset.UtcNow);

    [Fact]
    public void ADevCaAndATlsServerCertificateValidateAndTheKeysFollowThePolicy()
    {
        using PkiIdentity ca = Pki.CreateCa("Dev CA", time: Now);
        using PkiIdentity server = Pki.IssueTlsServer(ca, ["localhost", "127.0.0.1"], time: Now);

        Assert.True(ca.Certificate.BasicConstraints is { IsCA: true });
        Assert.Equal(KeyAlgorithm.CompositeMlDsa, ca.Certificate.PublicKey.KeyAlgorithm);
        Assert.Equal(KeyAlgorithm.CompositeMlDsa, server.Certificate.PublicKey.KeyAlgorithm);
        Assert.Equal([ca.Certificate], server.Chain);
        Assert.Contains("localhost", server.Certificate.Subject.ToString());

        SubjectAlternativeName san = Ext<SubjectAlternativeName>(server.Certificate);
        Assert.Equal([GeneralNameKind.DnsName, GeneralNameKind.IPAddress], san.Names.Select(static n => n.Kind));

        ValidationReport report = Pki.Validate(server.Certificate, [ca.Certificate], time: Now);
        Assert.Equal(ValidationVerdict.Valid, report.Verdict);
        Assert.False(Pki.Validate(server.Certificate, [], time: Now).IsValid);
    }

    [Fact]
    public void Cnsa2MakesMlDsa87WithNoOtherChange()
    {
        using PkiIdentity ca = Pki.CreateCa("Dev CA", CryptoPolicy.Cnsa2, Now);
        using PkiIdentity server = Pki.IssueTlsServer(ca, "localhost", CryptoPolicy.Cnsa2, Now);
        using PkiIdentity recipient = Pki.IssueEncryption(ca, "r@example.org", CryptoPolicy.Cnsa2, Now);
        Assert.Equal(KnownOids.MlDsa87, ca.Certificate.PublicKey.Algorithm.Oid);
        Assert.Equal(KnownOids.MlDsa87, server.Certificate.PublicKey.Algorithm.Oid);
        Assert.Equal(KeyAlgorithm.MlKem, recipient.Certificate.PublicKey.KeyAlgorithm);
        Assert.Equal(KnownOids.MlDsa87, server.Certificate.SignatureAlgorithm.Oid);
        Assert.Equal(ValidationVerdict.Valid, Pki.Validate(server.Certificate, [ca.Certificate], policy: CryptoPolicy.Cnsa2, time: Now).Verdict);
    }

    [Fact]
    public void PermissiveMakesClassicalKeysThatPlatformsAccept()
    {
        using PkiIdentity ca = Pki.CreateCa("Dev CA", CryptoPolicy.Permissive, Now);
        using PkiIdentity server = Pki.IssueTlsServer(ca, "localhost", CryptoPolicy.Permissive, Now);
        Assert.Equal(KeyAlgorithm.EllipticCurve, server.Certificate.PublicKey.KeyAlgorithm);
        Assert.NotNull(X509CertificateLoader.LoadCertificate(server.Certificate.Encoded.Span).GetECDsaPublicKey());
    }

    [Fact]
    public void ThePfxRoundTripsKeyChainAndCertificate()
    {
        using PkiIdentity ca = Pki.CreateCa("Dev CA", time: Now);
        using PkiIdentity signer = Pki.IssueSigner(ca, "s@example.org", time: Now);
        byte[] pfx = signer.ToPkcs12("pw");
        using PkiIdentity back = PkiIdentity.FromPkcs12(pfx, "pw");
        Assert.Equal(signer.Certificate, back.Certificate);
        Assert.Equal([ca.Certificate], back.Chain);
        Assert.NotNull(back.SigningKey);
        Assert.Throws<CryptoLoadException>(() => PkiIdentity.FromPkcs12(pfx, "wrong"));
        // The PEM pair loads through Crypto.Load.
        using LoadedItems pem = Crypto.Load(System.Text.Encoding.ASCII.GetBytes(signer.PrivateKeyToPem()));
        Assert.Single(pem.PrivateKeys);
    }

    [Fact]
    public void ACsrAndAnIssuedCertificateAgreeWithTheLayeredIssuer()
    {
        using PkiIdentity ca = Pki.CreateCa("Dev CA", time: Now);
        CertificateSigningRequest csr = Pki.CreateCsr("web.example.org", ["web.example.org", "www.example.org"], out PrivateKeyInfo key, time: Now);
        using (key)
        {
            Assert.True(csr.VerifySignature().IsValid);
            Certificate viaHappyPath = Pki.Issue(ca, csr, PkiCertificateKind.TlsServer, time: Now);

            var layered = new CertificateAuthority(ca.Certificate, X509Signer.FromKey(ca.SigningKey!));
            Certificate viaLayers = layered.Issue(csr, new CertificateIssueOptions { Profile = CertificateProfile.TlsServer, NotBefore = Now.GetUtcNow(), Validity = CertificateProfile.TlsServer.MaxValidityAt(Now.GetUtcNow()) });

            Assert.Equal(viaLayers.Subject.ToString(), viaHappyPath.Subject.ToString());
            Assert.Equal(viaLayers.NotAfter, viaHappyPath.NotAfter);
            Assert.Equal(viaLayers.PublicKey, viaHappyPath.PublicKey);
            Assert.Equal(Ext<SubjectAlternativeName>(viaLayers).Names.Select(static n => n.Value), Ext<SubjectAlternativeName>(viaHappyPath).Names.Select(static n => n.Value));
            Assert.Equal(Ext<ExtendedKeyUsage>(viaLayers).Purposes, Ext<ExtendedKeyUsage>(viaHappyPath).Purposes);
        }
    }

    [Fact]
    public void RevokeMakesACrlTheValidatorUses()
    {
        using PkiIdentity ca = Pki.CreateCa("Dev CA", time: Now);
        using PkiIdentity server = Pki.IssueTlsServer(ca, "localhost", time: Now);
        using PkiIdentity other = Pki.IssueTlsServer(ca, "other.test", time: Now);
        CertificateRevocationList crl = Pki.Revoke(ca, [server.Certificate], RevocationReason.KeyCompromise, time: Now);
        Assert.Single(crl.Entries);
        Assert.Equal(server.Certificate.SerialNumberValue, crl.Entries.First().SerialNumberValue);

        ValidationReport revoked = PathValidator.Validate(server.Certificate, new ValidationOptions { TrustAnchors = [TrustAnchor.FromCertificate(ca.Certificate)], ReferenceTime = Now.GetUtcNow(), Revocation = new RevocationData { Crls = [crl] } });
        ValidationReport fine = PathValidator.Validate(other.Certificate, new ValidationOptions { TrustAnchors = [TrustAnchor.FromCertificate(ca.Certificate)], ReferenceTime = Now.GetUtcNow(), Revocation = new RevocationData { Crls = [crl] } });
        Assert.False(revoked.IsValid);
        Assert.True(fine.IsValid, fine.Verdict.ToString());

        using PkiIdentity foreign = Pki.CreateCa("Another CA", time: Now);
        Assert.Throws<ArgumentException>(() => Pki.Revoke(foreign, [server.Certificate], time: Now));
    }
}
