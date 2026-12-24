using System.Text;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Scanning;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace OneCrypto.Tests.Ssh;

// A key id is bytes. ssh-keygen -I takes Latin-1 as readily as UTF-8.
public class SshLatin1KeyIdTests
{
    // "Ren" and the Latin-1 byte for e-acute.
    private const string Latin1 = "Ren\udce9";

    [Fact]
    public void ACertificateAndAListWithALatin1KeyIdAreRead()
    {
        string? keygen = ToolRunner.Find("ssh-keygen");
        Assert.SkipWhen(keygen is null || OperatingSystem.IsWindows(), "ssh-keygen and a POSIX shell are needed");
        string dir = ToolRunner.TempDir("latin1");
        (int code, string output) = ToolRunner.Run("/bin/sh", dir, "-c", $"'{keygen}' -q -t ed25519 -N '' -f ca && '{keygen}' -q -t ed25519 -N '' -f k && "
            + $"'{keygen}' -q -s ca -I \"$(printf 'Ren\\351')\" -n alice k.pub && printf 'id: Ren\\351\\n' > spec && '{keygen}' -q -k -f krl -s ca.pub spec");
        Assert.True(code == 0, output);

        string line = File.ReadAllText(Path.Combine(dir, "k-cert.pub"), Encoding.Latin1);
        SshCertificate cert = SshCertificate.ParseLine(line);
        Assert.Equal(Latin1, cert.KeyId);
        Assert.Equal(SshSignatureStatus.Valid, cert.VerifySignature());
        Assert.True(cert.Blob.Span.IndexOf(Encoding.Latin1.GetBytes("Ren\u00e9")) >= 0);

        SshKrl krl = SshKrl.Parse(File.ReadAllBytes(Path.Combine(dir, "krl")));
        Assert.Equal([Latin1], krl.CertificateSections.Single().KeyIds);
        Assert.Equal(SshRevocation.KeyId, krl.Check(cert));
        Assert.Equal(SshRevocation.KeyId, SshKrlBuilder.From(krl).Build().Check(cert));

        // A list made here from the id as read holds the same bytes.
        SshKrl made = new SshKrlBuilder().RevokeKeyId(cert.SignatureKey, cert.KeyId).Build();
        Assert.Equal(SshRevocation.KeyId, made.Check(cert));
        File.WriteAllBytes(Path.Combine(dir, "made"), made.Encoded.ToArray());
        (code, output) = ToolRunner.Run(keygen!, dir, "-Q", "-f", "made", "k-cert.pub");
        Assert.True(code == 1 && output.Contains("REVOKED", StringComparison.Ordinal), output);

        // The same name in UTF-8 is another id, and so is one with a replacement character.
        foreach (string other in (string[])["Ren\u00e9", "Ren\ufffd", "Ren"])
        {
            Assert.NotEqual(other, cert.KeyId);
            Assert.Equal(SshRevocation.NotRevoked, new SshKrlBuilder().RevokeKeyId(cert.SignatureKey, other).Build().Check(cert));
        }

        InventoryReport report = CryptoInventory.Scan([Path.Combine(dir, "k-cert.pub")]);
        Assert.NotEmpty(report.Assets);
        Assert.NotEmpty(CbomWriter.ToJson(report));
        using var json = new MemoryStream();
        InventoryReportWriter.WriteJson(report, json);
        Assert.NotEqual(0, json.Length);
        Assert.NotEmpty(InventoryReportWriter.ToMarkdown(report));
    }

    // Not theory data: the test runner does not carry lone surrogates through.
    [Fact]
    public void TextNoKeyIdReadsAsIsNotListed()
    {
        // The two bytes of e-acute in UTF-8 read as that letter, never as two escapes; U+DC41 would stand for an ASCII byte.
        foreach (string keyId in (string[])["\udcc3\udca9", "\udc41", "a\ud800"])
        {
            Assert.Throws<ArgumentException>(() => new SshKrlBuilder().RevokeKeyId(null, keyId));
        }
    }
}
