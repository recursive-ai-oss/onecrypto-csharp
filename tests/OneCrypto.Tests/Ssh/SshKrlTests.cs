using System.Security.Cryptography;
using System.Text;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Ssh;
using static OneCrypto.Tests.Ssh.SshFixtures;

namespace OneCrypto.Tests.Ssh;

public class SshKrlTests
{
    private static byte[] Header(params byte[][] sections) =>
    [
        .. Wire(0x5353484b524c0a00UL, 1U, 1UL, 0UL, 0UL, Array.Empty<byte>(), Array.Empty<byte>()),
        .. sections.SelectMany(s => s),
    ];

    private static byte[] Section(byte type, params byte[][] body) => Wire(type, body.SelectMany(b => b).ToArray());

    private static byte[] Certs(SshPublicKey? ca, params byte[][] subsections) =>
        Section(1, [Wire(ca?.Blob.ToArray() ?? [], Array.Empty<byte>()), .. subsections]);

    /// <summary>Certificates under two CAs, and the plain keys, to ask about.</summary>
    private sealed class Corpus : IDisposable
    {
        public Corpus()
        {
            (Ca, CaPublic) = Signer("ed25519");
            (Other, OtherPublic) = Signer("p256");
            Keys = [Public(), Public("p384"), Public(), CaPublic, OtherPublic];
            foreach (ulong serial in new ulong[] { 0, 1, 2, 3, 5, 8, 100, 101, 102, 4000, 16385, 20000, 1UL << 40, ulong.MaxValue })
            {
                Certificates.Add(Issue(Ca, Keys[(int)(serial % 2)], serial, "id" + (serial % 7)));
            }

            Certificates.Add(Issue(Other, Keys[2], 5, "bob"));
            Certificates.Add(Issue(Other, Keys[2], 0, "caf\u00e9"));
        }

        public ISigningKey Ca { get; }

        public SshPublicKey CaPublic { get; }

        public ISigningKey Other { get; }

        public SshPublicKey OtherPublic { get; }

        public SshPublicKey[] Keys { get; }

        public List<SshCertificate> Certificates { get; } = [];

        public static SshCertificate Issue(ISigningKey ca, SshPublicKey subject, ulong serial, string keyId) =>
            new SshCertificateBuilder(subject, SshCertificateType.User) { Serial = serial, KeyId = keyId, ValidForAnyPrincipal = true, NeverExpires = true }.Sign(ca);

        public void Dispose()
        {
            Ca.Dispose();
            Other.Dispose();
        }

        /// <summary>Asks <c>ssh-keygen -Q</c> about everything and compares with our verdicts.</summary>
        public int AssertAgrees(string dir, SshKrl krl)
        {
            File.WriteAllBytes(Path.Combine(dir, "q.krl"), krl.Encoded.ToArray());
            var args = new List<string> { "-Q", "-f", "q.krl" };
            var ours = new List<bool>();
            for (int i = 0; i < Keys.Length; i++)
            {
                Write(dir, $"k{i}.pub", Keys[i].ToAuthorizedKey() + "\n");
                args.Add($"k{i}.pub");
                ours.Add(krl.Check(Keys[i]) != SshRevocation.NotRevoked);
            }

            for (int i = 0; i < Certificates.Count; i++)
            {
                Write(dir, $"c{i}-cert.pub", Certificates[i].ToLine() + "\n");
                args.Add($"c{i}-cert.pub");
                ours.Add(krl.Check(Certificates[i]) != SshRevocation.NotRevoked);
            }

            (_, string output) = ToolRunner.Run(Keygen!, dir, [.. args]);
            string[] lines = output.Split('\n', StringSplitOptions.RemoveEmptyEntries);
            Assert.True(lines.Length == ours.Count, output);
            for (int i = 0; i < ours.Count; i++)
            {
                Assert.True(ours[i] == lines[i].TrimEnd().EndsWith("REVOKED", StringComparison.Ordinal), $"{args[i + 3]}: ours {ours[i]}, ssh-keygen {lines[i]}");
            }

            return ours.Count(x => x);
        }
    }

    [Fact]
    public void ListsSshKeygenGeneratesGetTheSameVerdicts()
    {
        Assert.SkipWhen(Keygen is null, "ssh-keygen is not installed");
        using var c = new Corpus();
        string dir = ToolRunner.TempDir("krl-theirs");
        Write(dir, "ca.pub", c.CaPublic.ToAuthorizedKey() + "\n");
        var random = new Random(1);
        int revoked = 0;
        for (int round = 0; round < 24; round++)
        {
            var spec = new StringBuilder();
            for (int n = random.Next(1, 6); n > 0; n--)
            {
                SshCertificate cert = c.Certificates[random.Next(c.Certificates.Count)];
                SshPublicKey key = c.Keys[random.Next(c.Keys.Length)];
                ulong serial = Math.Max(1, cert.Serial);
                spec.Append(random.Next(8) switch
                {
                    0 => $"serial: {serial}",
                    1 => $"serial: {serial}-{Math.Max(serial, serial + (ulong)random.Next(200))}",
                    2 => $"id: {cert.KeyId}",
                    3 => $"key: {key.ToAuthorizedKey()}",
                    4 => $"sha1: {key.ToAuthorizedKey()}",
                    5 => $"sha256: {key.ToAuthorizedKey()}",
                    6 => $"hash: {key.Fingerprint}",
                    _ => string.Join('\n', Enumerable.Range(1, 30).Select(_ => $"serial: {random.Next(1, 120)}")),
                }).Append('\n');
            }

            Write(dir, "spec", spec.ToString());
            File.Delete(Path.Combine(dir, "theirs.krl"));
            Run(dir, "-k", "-f", "theirs.krl", "-s", "ca.pub", "-z", round.ToString(), "spec");
            SshKrl krl = SshKrl.Parse(File.ReadAllBytes(Path.Combine(dir, "theirs.krl")));
            Assert.Equal((ulong)round, krl.Version);
            revoked += c.AssertAgrees(dir, krl);

            // Rewritten by us, it revokes the same.
            SshKrl again = SshKrlBuilder.From(krl).Build();
            Assert.Equal((ulong)round + 1, again.Version);
            c.AssertAgrees(dir, again);
        }

        Assert.True(revoked > 50);
    }

    [Fact]
    public void ListsWeBuildGetTheSameVerdictsFromSshKeygen()
    {
        Assert.SkipWhen(Keygen is null, "ssh-keygen is not installed");
        using var c = new Corpus();
        string dir = ToolRunner.TempDir("krl-ours");
        var random = new Random(2);
        var b = new SshKrlBuilder { Comment = "test" };
        int revoked = 0;
        for (int round = 0; round < 48; round++)
        {
            if (round % 6 == 0)
            {
                b = new SshKrlBuilder { Comment = "test" };
            }

            SshCertificate cert = c.Certificates[random.Next(c.Certificates.Count)];
            SshPublicKey key = c.Keys[random.Next(c.Keys.Length)];
            SshPublicKey? ca = random.Next(3) switch { 0 => null, 1 => c.CaPublic, _ => c.OtherPublic };
            ulong serial = Math.Max(1, cert.Serial);
            _ = random.Next(10) switch
            {
                0 => b.RevokeSerial(ca, serial),
                1 => b.RevokeSerialRange(ca, serial, serial + Math.Min((ulong)random.Next(70000), ulong.MaxValue - serial)),
                2 => b.RevokeKeyId(ca, cert.KeyId),
                3 => b.RevokeKey(key),
                4 => b.RevokeKeySha1(key),
                5 => b.RevokeKeySha256(key),
                6 => b.RevokeCertificate(cert),
                7 => Many(b, ca, random),
                8 => b.AddExtension("x@example.com", new byte[] { 1 }),
                _ => b.AddCertificateExtension(ca, "y@example.com", new byte[] { 2 }),
            };
            revoked += c.AssertAgrees(dir, b.Build());
        }

        Assert.True(revoked > 100);

        static SshKrlBuilder Many(SshKrlBuilder b, SshPublicKey? ca, Random random)
        {
            ulong at = (ulong)random.Next(1, 50);
            for (int i = 0; i < 400; i++)
            {
                at += (ulong)random.Next(1, i % 50 == 0 ? 30000 : 3);
                b.RevokeSerial(ca, at);
            }

            return b.RevokeSerialRange(ca, 16380, 16390);
        }
    }

    [Fact]
    public void DenseSerialsBecomeBitmapsAndSparseOnesDoNot()
    {
        var b = new SshKrlBuilder();
        for (ulong i = 1; i < 100_000; i += 2)
        {
            b.RevokeSerial(null, i);
        }

        SshKrl krl = b.Build();
        Assert.True(krl.Encoded.Length < 14_000, krl.Encoded.Length.ToString());
        Assert.Equal(50_000, krl.CertificateSections.Single().Serials.Count);
        Assert.True(new SshKrlBuilder().RevokeSerialRange(null, 1, ulong.MaxValue).Build().Encoded.Length < 100);
    }

    [Fact]
    public void WhatCannotBeFullyReadIsNeverHalfRead()
    {
        SshPublicKey key = Public();
        byte[] revoke = Section(2, Wire(key.Blob.ToArray()));
        foreach (byte[] bad in new[]
        {
            Header(revoke, Section(9)),
            Header(revoke, Certs(null, Section(0x30))),
            Header(revoke, Section(255, Wire("x@y", (byte)1, ""))),
            Header(revoke, Certs(null, Section(0x39, Wire("x@y", (byte)1, "")))),
            Header(revoke, Section(255, Wire("x@y", (byte)0, "", (byte)0))),
            Header(revoke, Certs(null, Section(0x20, Wire(0UL)))),
            Header(revoke, Certs(null, Section(0x20, [1, 2, 3]))),
            Header(revoke, Certs(null, Section(0x21, Wire(9UL, 1UL)))),
            Header(revoke, Certs(null, Section(0x21, Wire(0UL, 1UL)))),
            Header(revoke, Certs(null, Section(0x21, Wire(1UL, 2UL, (byte)0)))),
            Header(revoke, Certs(null, Section(0x22, Wire(1UL, new byte[] { 0x84 })))),
            Header(revoke, Certs(null, Section(0x22, Wire(0UL, new byte[] { 1 })))),
            Header(revoke, Certs(null, Section(0x22, Wire(ulong.MaxValue, new byte[] { 3 })))),
            Header(revoke, Certs(null, Section(0x22, Wire(1UL, Enumerable.Repeat((byte)0x7F, 2049).ToArray())))),
            Header(revoke, Section(5, Wire(new byte[3]))),
            Header(revoke, [1, 0, 0]),
            Header(revoke, Wire((byte)1, "junk"u8.ToArray())),
        })
        {
            Assert.Throws<SshParseException>(() => SshKrl.Parse(bad));
            Assert.False(SshKrl.TryParse(bad, out _));
        }

        byte[] wrongVersion = Header(revoke);
        wrongVersion[11] = 2;
        Assert.Equal(SshError.Unsupported, Assert.Throws<SshParseException>(() => SshKrl.Parse(wrongVersion)).Error);

        // A signature section is skipped, and what surrounds it still applies.
        SshKrl signed = SshKrl.Parse(Header([4, .. Wire(key.Blob.ToArray(), "sig")], revoke, Section(255, Wire("x@y", (byte)0, ""))));
        Assert.True(signed.HasUnverifiedSignature);
        Assert.Equal(SshRevocation.Key, signed.Check(key));

        // Empty sections and the largest bitmap are fine.
        SshKrl.Parse(Header(Section(2), Certs(null, Section(0x20), Section(0x23), Section(0x22, Wire(1UL, Enumerable.Repeat((byte)0x7F, 2048).ToArray())))));
    }

    [Fact]
    public void LimitsAndDamageGiveTypedErrors()
    {
        var b = new SshKrlBuilder().RevokeKey(Public()).RevokeKeySha1(Public()).RevokeKeySha256(Public()).RevokeKeyId(null, "a").RevokeSerial(null, 3);
        for (ulong i = 10; i < 60; i += 2)
        {
            b.RevokeSerial(Public(), i);
        }

        byte[] good = b.AddExtension("x@y", new byte[3]).Build().Encoded.ToArray();
        Assert.Equal(SshError.LimitExceeded, Assert.Throws<SshParseException>(() => SshKrl.Parse(good, new SshKrlLimits { MaxBytes = 10 })).Error);
        Assert.Equal(SshError.LimitExceeded, Assert.Throws<SshParseException>(() => SshKrl.Parse(good, new SshKrlLimits { MaxEntries = 10 })).Error);

        SshPublicKey ask = Public();
        var random = new Random(3);
        for (int i = 0; i < 20_000; i++)
        {
            byte[] damaged = i < good.Length ? good[..i] : [.. good];
            for (int n = i < good.Length ? 0 : random.Next(1, 6); n > 0; n--)
            {
                damaged[random.Next(damaged.Length)] = (byte)random.Next(256);
            }

            if (SshKrl.TryParse(damaged, out SshKrl? krl))
            {
                _ = krl!.Check(ask);
                _ = krl.CertificateSections.SelectMany(s => s.KeyIds).Count();
            }
        }
    }
}
