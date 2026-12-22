using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Ssh;
using static OneCrypto.Tests.Ssh.SshFixtures;

namespace OneCrypto.Tests.Ssh;

public class SshVerifyTests
{
    private static readonly string[] s_rsa = ["ssh-rsa", "rsa-sha2-256", "rsa-sha2-512"];

    private static byte[] Blob(string algorithm, byte[] signature) => Wire(algorithm, signature);

    [Theory]
    [InlineData("rsa-sha2-256")]
    [InlineData("rsa-sha2-512")]
    [InlineData("ssh-rsa")]
    public void RsaVerifiesOnlyUnderAnAllowedName(string algorithm)
    {
        using RSA rsa = RSA.Create(2048);
        ISigningKey key = PrivateKey.FromRsa(rsa);
        using ISigningKey owned = key;
        SshPublicKey pub = SshPublicKey.FromPublicKeyInfo(key.PublicKey);
        HashAlgorithmName hash = algorithm == "rsa-sha2-256" ? HashAlgorithmName.SHA256 : algorithm == "rsa-sha2-512" ? HashAlgorithmName.SHA512 : HashAlgorithmName.SHA1;

        // Find a signature with a leading zero byte, which some senders drop.
        byte[] data = new byte[4], signature;
        int i = 0;
        do
        {
            BitConverter.TryWriteBytes(data, i++);
            signature = rsa.SignData(data, hash, RSASignaturePadding.Pkcs1);
        }
        while (signature[0] != 0 && i < 4000);

        foreach (byte[] sent in new[] { signature, signature[1..] })
        {
            if (sent.Length == signature.Length || signature[0] == 0)
            {
                Assert.Equal(SshSignatureStatus.Valid, pub.VerifySignature(data, Blob(algorithm, sent), [algorithm]).Status);
            }
        }

        string[] others = s_rsa.Where(a => a != algorithm).ToArray();
        Assert.Equal(SshSignatureStatus.UnsupportedAlgorithm, pub.VerifySignature(data, Blob(algorithm, signature), others).Status);
        Assert.Equal(SshSignatureStatus.UnsupportedAlgorithm, pub.VerifySignature(data, Blob(algorithm, signature), []).Status);
        Assert.Equal(SshSignatureStatus.Invalid, pub.VerifySignature("other"u8, Blob(algorithm, signature), [algorithm]).Status);
    }

    [Theory]
    [InlineData("ed25519")]
    [InlineData("p256")]
    [InlineData("p384")]
    [InlineData("p521")]
    public void TheNameMustFitTheKey(string kind)
    {
        (ISigningKey key, SshPublicKey pub) = Signer(kind);
        using ISigningKey owned = key;
        SshCertificate cert = new SshCertificateBuilder(Public(), SshCertificateType.Host) { ValidForAnyPrincipal = true, NeverExpires = true }.Sign(key);
        string name = pub.TypeName;
        Assert.Equal(SshSignatureStatus.Valid, pub.VerifySignature(cert.SignedData.Span, cert.Signature.Span, [name]).Status);

        // The same bytes under another key type's name, even when that name is allowed.
        var r = new SshReader(cert.Signature.Span);
        r.ReadString();
        byte[] relabelled = Blob("rsa-sha2-256", r.ReadString().ToArray());
        Assert.Equal(SshSignatureStatus.UnsupportedAlgorithm, pub.VerifySignature(cert.SignedData.Span, relabelled, [name, "rsa-sha2-256"]).Status);
        Assert.Equal(SshSignatureStatus.Invalid, pub.VerifySignature(cert.SignedData.Span, new byte[3], [name]).Status);
    }
}
