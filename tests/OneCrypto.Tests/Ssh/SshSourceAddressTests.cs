using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace OneCrypto.Tests.Ssh;

// PROTOCOL.certkeys source-address. The verdicts are those of ssh-keygen -O source-address=, compared here when it is present.
public class SshSourceAddressTests
{
    [Theory]
    [InlineData("192.0.2.0/24")]
    [InlineData("192.0.2.1")]
    [InlineData("192.0.2.1/32,2001:db8::/32")]
    [InlineData("0.0.0.0/0")]
    [InlineData("::/0")]
    [InlineData("::1")]
    [InlineData("::1/128")]
    [InlineData("::ffff:192.0.2.0/120")]
    [InlineData("::1.2.3.4")]
    [InlineData("1:2:3:4:5:6:1.2.3.4")]
    [InlineData("1:2:3:4:5:6:7::")]
    [InlineData("2001:DB8::/032")]
    [InlineData("ffff::/16")]
    [InlineData("10.1")]
    [InlineData("10")]
    [InlineData("10.0/16")]
    [InlineData("010.0.0.0/8")]
    [InlineData("192.168.001.000/24")]
    [InlineData("1.2.65535")]
    [InlineData("4294967295")]
    [InlineData("0000000000000000000000000000000000000000001.2.3.4")]
    public void AddressOrRangeIsAccepted(string value)
    {
        Assert.True(SshCertificateOption.SourceAddress(value.Split(',')).TryReadText(out string? read));
        Assert.Equal(value, read);
        Agrees(value, accepted: true);
        Assert.True(Issue(SshCertificateOption.WithText("source-address", value)).CriticalOptions[0].TryReadText(out _));
    }

    [Theory]
    [InlineData("192.0.2.0/33")]
    [InlineData("192.0.2.1/24")]
    [InlineData("0.0.0.1/0")]
    [InlineData("::1/129")]
    [InlineData("2001:db8::1/32")]
    [InlineData("ff00::/7")]
    [InlineData("*")]
    [InlineData("192.0.2.*")]
    [InlineData("192.0.2.?")]
    [InlineData("!192.0.2.1")]
    [InlineData("host.example")]
    [InlineData("[::1]")]
    [InlineData("fe80::1%1")]
    [InlineData("192.0.2.0/")]
    [InlineData("/24")]
    [InlineData("192.0.2.0/+24")]
    [InlineData("1.2.3.4/32/1")]
    [InlineData("192.0.2.1 ")]
    [InlineData("192.0.2.1,*")]
    [InlineData("192.0.2.1,,192.0.2.2")]
    [InlineData("192.0.2.0/24,")]
    [InlineData("08.0.0.1")]
    [InlineData("256.0.0.1")]
    [InlineData("1.2.65536")]
    [InlineData("4294967296")]
    [InlineData("1..2")]
    [InlineData("1.2.3.4.5")]
    [InlineData("10.1/8")]
    [InlineData(":::")]
    [InlineData("1::2::3")]
    [InlineData("1:2:3:4:5:6:7")]
    [InlineData("1:2:3:4:5:6:7:8:9")]
    [InlineData("1::2:")]
    [InlineData("12345::")]
    [InlineData("::010.0.0.1")]
    [InlineData("::1.2.3")]
    [InlineData("00000000000000000000000000000000000000000001.2.3.4")]
    public void AnythingElseIsRefused(string value)
    {
        Agrees(value, accepted: false);
        if (!value.Contains(',', StringComparison.Ordinal))
        {
            Assert.Contains(value, Assert.Throws<ArgumentException>(() => SshCertificateOption.SourceAddress(value)).Message, StringComparison.Ordinal);
        }

        SshCertificateOption raw = SshCertificateOption.WithText("source-address", value);
        Assert.False(raw.TryReadText(out string? read));
        Assert.Null(read);
        Assert.Contains("source-address entry", Assert.Throws<InvalidOperationException>(() => Issue(raw)).Message, StringComparison.Ordinal);
    }

    private static SshCertificate Issue(SshCertificateOption option)
    {
        (ISigningKey ca, SshPublicKey caPublic) = SshFixtures.Signer("ed25519");
        using ISigningKey owned = ca;
        var b = new SshCertificateBuilder(caPublic, SshCertificateType.User)
        {
            KeyId = "id",
            ValidForAnyPrincipal = true,
            NeverExpires = true,
        };
        b.CriticalOptions.Add(option);
        return b.Sign(ca);
    }

    private static void Agrees(string value, bool accepted)
    {
        string? keygen = ToolRunner.Find("ssh-keygen");
        if (keygen is null || !OperatingSystem.IsLinux())
        {
            return;
        }

        string dir = Directory.CreateTempSubdirectory("sa").FullName;
        (int code, string output) = ToolRunner.Run(keygen, dir, "-q", "-t", "ed25519", "-N", "", "-f", "k");
        Assert.True(code == 0, output);
        (code, output) = ToolRunner.Run(keygen, dir, "-q", "-s", "k", "-I", "id", "-n", "p", "-O", "source-address=" + value, "k.pub");
        Assert.True(accepted == (code == 0), output);
    }
}
