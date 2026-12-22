using System.Security.Cryptography;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Wire.Ssh;
using static OneCrypto.Tests.Ssh.SshFixtures;

namespace OneCrypto.Tests.Ssh;

public class SshDsaTests
{
    private static readonly CryptoPolicy s_legacy = CryptoPolicy.Standard with { AllowSshDss = true };

    private static PrivateKeyInfo NewKey()
    {
        using DSA dsa = DSA.Create(1024);
        return PrivateKeyInfo.Parse(dsa.ExportPkcs8PrivateKey());
    }

    [Theory]
    [InlineData("")]
    [InlineData("pass phrase")]
    public void KeysRoundTripAndSignaturesNeedTheLegacySwitch(string passphrase)
    {
        using PrivateKeyInfo key = NewKey();
        SshPrivateKey file = SshPrivateKey.Create(key, "dsa", passphrase);
        using SshPrivateKeyContents contents = SshPrivateKey.FromPem(file.ToPem()).Open(passphrase);
        SshPublicKey pub = contents.PublicKey;
        Assert.Equal((SshKeyType.Dsa, "ssh-dss", 1024), (pub.Type, pub.TypeName, pub.KeySizeBits));
        Assert.Equal(pub, SshPublicKey.ParseAuthorizedKey(pub.ToAuthorizedKey()));
        Assert.Equal(pub, SshPublicKey.FromPublicKeyInfo(pub.ToPublicKeyInfo()));

        byte[] sig = SshDsa.Sign(contents.PrivateKey!, "data"u8, s_legacy);
        Assert.Equal(55, sig.Length);
        Assert.Equal(SshSignatureStatus.Valid, pub.VerifySignature("data"u8, sig, ["ssh-dss"], s_legacy).Status);
        Assert.Equal(SshSignatureStatus.Invalid, pub.VerifySignature("datb"u8, sig, ["ssh-dss"], s_legacy).Status);
        Assert.Equal(SshSignatureStatus.UnsupportedAlgorithm, pub.VerifySignature("data"u8, sig, ["ssh-dss"]).Status);
        Assert.Throws<PolicyViolationException>(() => SshDsa.Sign(contents.PrivateKey!, "data"u8, CryptoPolicy.Standard));
        Assert.Throws<PolicyViolationException>(() => SshDsa.Sign(contents.PrivateKey!, "data"u8, CryptoPolicy.Strict));
    }

    [Fact]
    public void OnlyTheSshSizeIsAccepted()
    {
        using DSA dsa = DSA.Create(1024);
        DSAParameters p = dsa.ExportParameters(false);
        byte[] big = new byte[256];
        big[0] = 0x80;
        big[255] = 1;
        using var w = new SshWriter();
        w.WriteString("ssh-dss");
        w.WriteMpint(big);
        w.WriteMpint(p.Q);
        w.WriteMpint(p.G);
        w.WriteMpint(p.Y);
        Assert.Equal(SshError.Unsupported, Assert.Throws<SshParseException>(() => SshPublicKey.Parse(w.Written)).Error);
        Assert.False(SshPublicKey.TryParse(Wire("ssh-dss", p.P!, p.Q!, new byte[] { 1 }, p.Y!), out _));
    }

    /// <summary>OpenSSH no longer has DSA, so PuTTY's key tool stands in as the second reader and writer of the key files.</summary>
    [Fact]
    public void PuttygenReadsOurKeysAndWeReadItsKeys()
    {
        string? puttygen = ToolRunner.Find("puttygen");
        Assert.SkipWhen(puttygen is null, "puttygen is not installed");
        string dir = ToolRunner.TempDir("dsa");
        Write(dir, "empty", string.Empty);
        using PrivateKeyInfo key = NewKey();
        SshPrivateKey ours = SshPrivateKey.Create(key, "ours", string.Empty);
        Write(dir, "ours", ours.ToPem());
        (int code, string output) = ToolRunner.Run(puttygen!, dir, "ours", "-O", "public-openssh", "-o", "ours.pub");
        Assert.True(code == 0, output);
        Assert.Equal(ours.PublicKey, SshPublicKey.ParseAuthorizedKey(File.ReadAllText(Path.Combine(dir, "ours.pub"))));

        (code, output) = ToolRunner.Run(puttygen!, dir, "-t", "dsa", "-b", "1024", "--new-passphrase", "empty", "-O", "private-openssh-new", "-o", "theirs");
        Assert.True(code == 0, output);
        using SshPrivateKeyContents theirs = SshPrivateKey.FromPem(File.ReadAllText(Path.Combine(dir, "theirs"))).Open(string.Empty);
        byte[] sig = SshDsa.Sign(theirs.PrivateKey!, "data"u8, s_legacy);
        Assert.Equal(SshSignatureStatus.Valid, theirs.PublicKey.VerifySignature("data"u8, sig, ["ssh-dss"], s_legacy).Status);
    }
}
