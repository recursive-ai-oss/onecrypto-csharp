using System.Security.Cryptography;
using System.Text;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Wire.Ssh;
using static OneCrypto.Tests.Ssh.SshFixtures;

namespace OneCrypto.Tests.Ssh;

/// <summary>Hostile revocation lists, signatures and keys that must be refused.</summary>
public class SshHostileInputTests
{
    private static byte[] Raw(params byte[][] parts) => [.. parts.SelectMany(p => p)];

    private static byte[] Section(byte type, params byte[][] contents) => Raw([type], Wire(Raw(contents)));

    private static byte[] List(params byte[][] sections) =>
        Raw("SSHKRL\n\0"u8.ToArray(), [0, 0, 0, 1], new byte[24], Wire(Array.Empty<byte>(), Array.Empty<byte>()), Raw(sections));

    private static byte[] CaSection(params byte[][] subsections) => Section(1, Wire(Array.Empty<byte>(), Array.Empty<byte>()), Raw(subsections));

    public static TheoryData<string, byte[]> UnreadableLists() => new()
    {
        { "serial 0 in a list", List(CaSection(Section(0x20, Wire(0UL)))) },
        { "range from 0", List(CaSection(Section(0x21, Wire(0UL, 9UL)))) },
        { "range backwards", List(CaSection(Section(0x21, Wire(9UL, 1UL)))) },
        { "range with trailing data", List(CaSection(Section(0x21, Wire(1UL, 9UL), [0]))) },
        { "short serial", List(CaSection(Section(0x20, [0, 0, 0, 1]))) },
        { "bitmap bit for serial 0", List(CaSection(Section(0x22, Wire(0UL, new byte[] { 0x21 })))) },
        { "negative bitmap", List(CaSection(Section(0x22, Wire(1UL, new byte[] { 0x80 })))) },
        { "bitmap past the last serial", List(CaSection(Section(0x22, Wire(ulong.MaxValue, new byte[] { 0x02 })))) },
        { "bitmap over 16384 bits", List(CaSection(Section(0x22, Wire(1UL, new byte[] { 1 }.Concat(new byte[2048]).ToArray())))) },
        { "unknown section", List(Section(9)) },
        { "unknown certificate subsection", List(CaSection(Section(0x24))) },
        { "critical extension", List(Section(255, Wire("x@y", (byte)1, Array.Empty<byte>()))) },
        { "trailing byte", Raw(List(), [0]) },
        { "signature without its second string", List([4], Wire("key")) },
        { "short fingerprint", List(Section(5, Wire(new byte[31]))) },
    };

    [Theory]
    [MemberData(nameof(UnreadableLists))]
    public void AListThatCannotBeReadInFullIsRefused(string what, byte[] list)
    {
        Assert.False(SshKrl.TryParse(list, out _), what);
    }

    [Fact]
    public void DsaValuesOutsideTheirRangeNeverVerifyAndNeverThrow()
    {
        using DSA dsa = Dsa();
        DSAParameters p = dsa.ExportParameters(false);
        CryptoPolicy legacy = CryptoPolicy.Standard with { AllowSshDss = true };
        byte[] data = "data"u8.ToArray();

        SshPublicKey Key(byte[] prime, byte[] q, byte[] g, byte[] y)
        {
            using var w = new SshWriter();
            w.WriteString("ssh-dss");
            w.WriteMpint(prime);
            w.WriteMpint(q);
            w.WriteMpint(g);
            w.WriteMpint(y);
            return SshPublicKey.Parse(w.Written);
        }

        byte[] Signature(byte[] r, byte[] s) => Wire("ssh-dss", r.Concat(s).ToArray());

        SshPublicKey good = Key(p.P!, p.Q!, p.G!, p.Y!);
        byte[] zero = new byte[20];
        byte[] one = [.. new byte[19], 1];
        byte[] valid = dsa.SignData(data, HashAlgorithmName.SHA1, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        Assert.Equal(SshSignatureStatus.Valid, good.VerifySignature(data, Signature(valid[..20], valid[20..]), ["ssh-dss"], legacy).Status);
        foreach ((byte[] r, byte[] s) in new[] { (zero, zero), (zero, one), (one, zero), (p.Q!, one), (one, p.Q!), (valid[..20], zero), (zero, valid[20..]) })
        {
            Assert.Equal(SshSignatureStatus.Invalid, good.VerifySignature(data, Signature(r, s), ["ssh-dss"], legacy).Status);
        }

        byte[] evenP = (byte[])p.P!.Clone();
        evenP[^1] &= 0xFE;
        byte[] evenQ = (byte[])p.Q!.Clone();
        evenQ[^1] &= 0xFE;
        foreach (SshPublicKey odd in new[] { Key(evenP, p.Q!, p.G!, p.Y!), Key(p.P!, evenQ, p.G!, p.Y!), Key(p.P!, p.Q!, [2], [2]) })
        {
            Assert.Equal(SshSignatureStatus.Invalid, odd.VerifySignature(data, Signature(valid[..20], valid[20..]), ["ssh-dss"], legacy).Status);
        }

        Assert.Equal(SshSignatureStatus.UnsupportedAlgorithm, good.VerifySignature(data, Signature(valid[..20], valid[20..]), ["ssh-dss"]).Status);
    }

    [Fact]
    public void AKeyIdWithAByteOrderMarkIsNotTheOneWithoutIt()
    {
        SshPublicKey ca = SshFixtures.Public();
        SshKrl krl = new SshKrlBuilder().RevokeKeyId(ca, "\uFEFFid").Build();
        Assert.Equal(["\uFEFFid"], krl.CertificateSections[0].KeyIds);
    }

    /// <summary>Lists with random serial sets, written by our builder, read the same by <c>ssh-keygen -Q</c>.</summary>
    [Fact]
    public void SshKeygenAgreesOnListsOfManySerialShapes()
    {
        Assert.SkipWhen(Keygen is null, "ssh-keygen is not installed");
        string dir = ToolRunner.TempDir("krl-shapes");
        Run(dir, "-q", "-t", "ed25519", "-N", "", "-f", "ca");
        Run(dir, "-q", "-t", "ed25519", "-N", "", "-f", "user");
        SshPublicKey ca = SshPublicKey.ParseAuthorizedKey(File.ReadAllText(Path.Combine(dir, "ca.pub")));
        var random = new Random(8);
        ulong[] probes = [1, 2, 63, 64, 65, 16383, 16384, 16385, 16386, 40000, ulong.MaxValue - 1, ulong.MaxValue];
        var names = new List<string>();
        foreach (ulong serial in probes)
        {
            string name = "p" + names.Count;
            File.Copy(Path.Combine(dir, "user.pub"), Path.Combine(dir, name + ".pub"));
            Run(dir, "-q", "-s", "ca", "-I", "i", "-n", "n", "-z", serial.ToString(), name + ".pub");
            names.Add(name + "-cert.pub");
        }

        for (int round = 0; round < 40; round++)
        {
            var builder = new SshKrlBuilder();
            for (int i = random.Next(1, 8); i > 0; i--)
            {
                ulong first = probes[random.Next(probes.Length)];
                ulong length = (ulong)random.Next(0, 3);
                if (random.Next(3) == 0)
                {
                    // Every second serial of a stretch, which the builder writes as a bitmap.
                    for (ulong n = 0; n < 200 && first <= ulong.MaxValue - n; n += 2)
                    {
                        builder.RevokeSerial(ca, first + n);
                    }
                }
                else
                {
                    builder.RevokeSerialRange(ca, first, first > ulong.MaxValue - length ? ulong.MaxValue : first + length);
                }
            }

            SshKrl krl = builder.Build();
            File.WriteAllBytes(Path.Combine(dir, "list"), krl.Encoded.ToArray());
            (_, string output) = ToolRunner.Run(Keygen!, dir, ["-Q", "-f", "list", .. names]);
            string[] lines = output.Split('\n', StringSplitOptions.RemoveEmptyEntries);
            Assert.True(lines.Length == names.Count, output);
            for (int i = 0; i < names.Count; i++)
            {
                SshCertificate certificate = SshCertificate.ParseLine(File.ReadAllText(Path.Combine(dir, names[i])));
                bool ours = krl.Check(certificate) != SshRevocation.NotRevoked;
                Assert.True(lines[i].Contains("REVOKED", StringComparison.Ordinal) == ours, $"round {round}, serial {certificate.Serial}: {lines[i]}");
            }
        }
    }
}
