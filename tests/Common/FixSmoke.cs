using System.Security.Cryptography;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Fixing;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.Smoke;

/// <summary>
/// One fix per verb in an app that has to be trimmed and AOT-compiled, all in memory: a classical root is reissued on ML-DSA, a signed message gains an ML-DSA signature
/// beside the old one, a message to an RSA recipient is re-encrypted to an ML-KEM recipient (through the bounded pipe and its reader thread), and an RSA SSH key is rotated to Ed25519.
/// </summary>
internal static class FixSmoke
{
    private static readonly DateTimeOffset Now = new(2026, 12, 4, 12, 0, 0, TimeSpan.Zero);

    public static bool Run()
    {
        using var caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateAuthority ca = CertificateAuthority.CreateRoot(DistinguishedName.Parse("CN=Smoke Root"), X509Signer.FromECDsa(caKey), Now.AddDays(-30), TimeSpan.FromDays(3650));

        // reissue
        FixResult reissued = CertificateFix.Reissue(ca.Certificate, FixTarget.MlDsa65, new ReissueOptions { Now = Now });
        Certificate newRoot = Certificate.FromPem(System.Text.Encoding.ASCII.GetString(reissued.Files["certificate"]));
        if (newRoot.PublicKey.KeyAlgorithm != KeyAlgorithm.MlDsa || !newRoot.IsSelfSigned || newRoot.Subject.ToString() != ca.Certificate.Subject.ToString())
        {
            return false;
        }

        // re-sign: an attached signature by an ECDSA signer, then a second signer on ML-DSA
        using var sigKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Certificate sigCert = ca.Issue(X509Signer.FromECDsa(sigKey).PublicKey, DistinguishedName.Parse("CN=Smoke Signer"), new CertificateIssueOptions
        {
            Profile = CertificateProfile.SMime,
            NotBefore = Now.AddDays(-1),
            Validity = TimeSpan.FromDays(100),
            SubjectAlternativeNames = [GeneralName.Email("smoke@example.test")],
        });
        SignedData signed = SignedData.Create("smoke"u8, [new CmsSignerSpec { Certificate = sigCert, Key = PrivateKey.FromECDsa(sigKey), SigningTime = Now }]);
        using var mlDsa = FixKeys.Generate(FixTarget.MlDsa65);
        FixResult withNew = CertificateFix.Reissue(sigCert, FixTarget.MlDsa65, new ReissueOptions { Now = Now, Key = mlDsa, SelfSigned = true });
        Certificate newSigner = Certificate.FromPem(System.Text.Encoding.ASCII.GetString(withNew.Files["certificate"]));
        FixResult resigned = CmsFix.ReSign(signed.Encoded, newSigner, mlDsa.Signing!, new ReSignOptions { Now = Now, VerifyCertificates = [sigCert] });
        SignedData both = SignedData.Parse(resigned.Files["message"]);
        if (both.Signers.Count != 2 || !both.Verify(new SignedDataVerifyOptions { ReferenceTime = Now }).IsValid)
        {
            return false;
        }

        // re-encrypt: RSA recipient to ML-KEM recipient
        using RSA rsa = RSA.Create(2048);
        Certificate rsaCert = ca.Issue(X509Signer.FromRsa(rsa, HashAlgorithmName.SHA256).PublicKey, DistinguishedName.Parse("CN=Smoke Recipient"), new CertificateIssueOptions
        {
            Profile = new CertificateProfile { Name = "smoke-encryption", KeyUsages = KeyUsages.KeyEncipherment, MaxValidity = TimeSpan.FromDays(200), AllowedSubjectAlternativeNames = [GeneralNameKind.Rfc822Name] },
            NotBefore = Now.AddDays(-1),
            Validity = TimeSpan.FromDays(100),
            SubjectAlternativeNames = [GeneralName.Email("recipient@example.test")],
        });
        EnvelopedData enveloped = EnvelopedData.Create("secret"u8, [CmsRecipient.KeyTransport(rsaCert)]);
        using var kem = FixKeys.Generate(FixTarget.MlKem768);
        FixResult kemCertResult = CertificateFix.Reissue(rsaCert, FixTarget.MlKem768, new ReissueOptions { Now = Now, Authority = ca, Key = kem });
        Certificate kemCert = Certificate.FromPem(System.Text.Encoding.ASCII.GetString(kemCertResult.Files["certificate"]));
        using var input = new MemoryStream(enveloped.Encoded.ToArray());
        using var output = new MemoryStream();
        using (CmsDecryptionKey old = CmsDecryptionKey.FromRsa(rsa, rsaCert))
        {
            CmsFix.ReEncrypt(input, output, old, [kemCert]);
        }

        using CmsDecryptionKey fresh = CmsDecryptionKey.FromKey(kem.Decryption!, kemCert);
        if (!EnvelopedData.Parse(output.ToArray()).Decrypt(fresh).AsSpan().SequenceEqual("secret"u8))
        {
            return false;
        }

        // rotate
        using RSA sshRsa = RSA.Create(2048);
        SshPublicKey oldKey = SshPublicKey.FromPublicKeyInfo(X509Signer.FromRsa(sshRsa, HashAlgorithmName.SHA256).PublicKey);
        FixResult rotated = SshFix.Rotate(oldKey, FixTarget.Ed25519);
        return rotated.Files.ContainsKey("private-key") && System.Text.Encoding.ASCII.GetString(rotated.Files["public-key"]).StartsWith("ssh-ed25519 ", StringComparison.Ordinal);
    }
}
