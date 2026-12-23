using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.Wire.Ssh;
using static OneCrypto.Tests.Ssh.SshFixtures;

namespace OneCrypto.Tests.Ssh;

/// <summary>What the shared signature path takes for certificates, which SSH signature files go through too.</summary>
public class SshSharedVerificationTests
{
    /// <summary>A sender may drop the leading zero of an RSA signature; <c>ssh-keygen</c> 10.6 takes it, a padded one it refuses.</summary>
    [Fact]
    public void AnRsaCaSignatureMayLackItsLeadingZeroButNotCarryAnExtraOne()
    {
        using RSA rsa = RSA.Create(2048);
        RSAParameters p = rsa.ExportParameters(false);
        using var w = new SshWriter();
        w.WriteString("ssh-rsa");
        w.WriteMpint(p.Exponent);
        w.WriteMpint(p.Modulus);
        SshPublicKey ca = SshPublicKey.Parse(w.Written);

        byte[] data = [];
        byte[] signature = [];
        for (int i = 0; i < 20000 && (signature.Length == 0 || signature[0] != 0); i++)
        {
            data = Encoding.ASCII.GetBytes("message " + i);
            signature = rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }

        Assert.Equal(0, signature[0]);
        SshSignatureStatus Verify(byte[] s) => ca.Verify(data, Wire("rsa-sha2-256", s));
        Assert.Equal(SshSignatureStatus.Valid, Verify(signature));
        Assert.Equal(SshSignatureStatus.Valid, Verify(signature[1..]));
        Assert.Equal(SshSignatureStatus.Invalid, Verify([0, .. signature]));
    }
}
