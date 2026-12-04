using System.Security.Cryptography;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Tests.Primitives;

/// <summary>
/// Two-way interoperability of LMS/HSS and XMSS with Botan's released command-line tool, run as a black box (<c>ONECRYPTO_BOTAN</c>,
/// from <c>tools/oracles/botan.sh</c>): its signatures verify here and ours verify there. Botan has no XMSS^MT, so that scheme has no
/// oracle; it is covered by the shared code paths and the self-consistency tests.
/// </summary>
public class BotanInteropTests(ITestOutputHelper output)
{
    private static readonly byte[] Message = "interoperability with a second implementation"u8.ToArray();

    private static string Botan
    {
        get
        {
            string? path = Environment.GetEnvironmentVariable("ONECRYPTO_BOTAN");
            Assert.SkipUnless(path is not null && File.Exists(path), "Botan is not installed (tools/oracles/botan.sh)");
            return path!;
        }
    }

    private static string Run(string dir, params string[] args)
    {
        (int code, string text) = ToolRunner.Run(Botan, dir, args);
        Assert.True(code == 0, $"botan {string.Join(' ', args)}: {text}");
        return text;
    }

    // Reads the key bytes out of a SubjectPublicKeyInfo: for XMSS they sit in an OCTET STRING inside the BIT STRING (Botan's encoding),
    // for HSS-LMS they are the BIT STRING itself.
    private static byte[] RawPublicKey(string pemPath, bool xmss)
    {
        string pem = File.ReadAllText(pemPath);
        byte[] der = Convert.FromBase64String(string.Concat(pem.Split('\n').Where(l => !l.StartsWith("-----", StringComparison.Ordinal))));
        (int _, int start, int length) = Tlv(der, 0); // SEQUENCE
        int at = start;
        (int _, int s1, int l1) = Tlv(der, at); // AlgorithmIdentifier
        (int _, int s2, int l2) = Tlv(der, s1 + l1); // BIT STRING
        ReadOnlySpan<byte> bits = der.AsSpan(s2 + 1, l2 - 1);
        Assert.True(start + length == der.Length);
        if (!xmss)
        {
            return bits.ToArray();
        }

        (int _, int s3, int l3) = Tlv(bits.ToArray(), 0);
        return bits.Slice(s3, l3).ToArray();
    }

    private static (int Tag, int Start, int Length) Tlv(byte[] der, int at)
    {
        int tag = der[at];
        int len = der[at + 1];
        int start = at + 2;
        if (len >= 0x80)
        {
            int count = len & 0x7F;
            len = 0;
            for (int i = 0; i < count; i++)
            {
                len = (len << 8) | der[start + i];
            }

            start += count;
        }

        return (tag, start, len);
    }

    private static byte[] Der(byte tag, params byte[][] parts)
    {
        byte[] body = parts.SelectMany(p => p).ToArray();
        var list = new List<byte> { tag };
        if (body.Length < 0x80)
        {
            list.Add((byte)body.Length);
        }
        else
        {
            list.Add(0x82);
            list.Add((byte)(body.Length >> 8));
            list.Add((byte)body.Length);
        }

        list.AddRange(body);
        return [.. list];
    }

    private static string Spki(bool xmss, byte[] raw)
    {
        // XMSS: OID 0.4.0.127.0.15.1.1.13.0 and an OCTET STRING in the BIT STRING; HSS-LMS: OID 1.2.840.113549.1.9.16.3.17 and the raw key.
        byte[] oid = xmss
            ? [0x06, 0x09, 0x04, 0x00, 0x7F, 0x00, 0x0F, 0x01, 0x01, 0x0D, 0x00]
            : [0x06, 0x0B, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x03, 0x11];
        byte[] inner = xmss ? Der(0x04, raw) : raw;
        byte[] spki = Der(0x30, Der(0x30, oid), Der(0x03, [0x00], inner));
        return "-----BEGIN PUBLIC KEY-----\n" + Convert.ToBase64String(spki, Base64FormattingOptions.InsertLineBreaks) + "\n-----END PUBLIC KEY-----\n";
    }

    private bool BotanVerifies(string dir, bool xmss, byte[] pub, byte[] sig)
    {
        File.WriteAllText(Path.Combine(dir, "ours.pub.pem"), Spki(xmss, pub));
        File.WriteAllText(Path.Combine(dir, "ours.sig"), Convert.ToBase64String(sig));
        File.WriteAllBytes(Path.Combine(dir, "message"), Message);
        (int code, string text) = ToolRunner.Run(Botan, dir, "verify", "--hash=", "ours.pub.pem", "message", "ours.sig");
        if (code == 0 && text.Contains("Signature is valid", StringComparison.Ordinal))
        {
            return true;
        }

        output.WriteLine($"botan verify said: {text.Trim()}");
        return false;
    }

    private static (byte[] Pub, byte[] Sig) BotanSigns(string dir, string algo, string parameters, bool xmss)
    {
        Run(dir, "keygen", $"--algo={algo}", $"--params={parameters}", "--output=key.pem");
        Run(dir, "pkcs8", "--pub-out", "--output=pub.pem", "key.pem");
        File.WriteAllBytes(Path.Combine(dir, "message"), Message);
        Run(dir, "sign", "--hash=", "--output=sig.b64", "key.pem", "message");
        return (RawPublicKey(Path.Combine(dir, "pub.pem"), xmss), Convert.FromBase64String(File.ReadAllText(Path.Combine(dir, "sig.b64")).Trim()));
    }

    [Theory]
    [InlineData("XMSS-SHA2_10_256", XmssType.Sha2H10N256)]
    [InlineData("XMSS-SHA2_10_192", XmssType.Sha2H10N192)]
    [InlineData("XMSS-SHAKE256_10_256", XmssType.Shake256H10N256)]
    [InlineData("XMSS-SHAKE256_10_192", XmssType.Shake256H10N192)]
    [InlineData("XMSS-SHA2_10_512", XmssType.Sha2H10N512)]
    [InlineData("XMSS-SHAKE_10_256", XmssType.Shake128H10N256)]
    [InlineData("XMSS-SHAKE_10_512", XmssType.Shake256H10N512)]
    public void XmssBothDirections(string botanName, XmssType type)
    {
        string dir = ToolRunner.TempDir("botan-xmss");
        (byte[] pub, byte[] sig) = BotanSigns(dir, "XMSS", botanName, xmss: true);
        Assert.Equal(Xmss.GetPublicKeySize(type), pub.Length);
        Assert.Equal((uint)type, System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(pub));
        Assert.True(Xmss.Verify(pub, Message, sig), "Botan's signature must verify here");
        sig[^1] ^= 1;
        Assert.False(Xmss.Verify(pub, Message, sig));

        using XmssPrivateKey ours = XmssPrivateKey.Generate(type, new InMemorySignatureStateStore());
        byte[] mine = ours.Sign(Message);
        Assert.True(BotanVerifies(dir, true, ours.PublicKey.ToArray(), mine), "our signature must verify in Botan");
        mine[mine.Length / 2] ^= 1;
        Assert.False(BotanVerifies(dir, true, ours.PublicKey.ToArray(), mine), "a damaged signature must not");
        Assert.True(BotanVerifies(dir, true, ours.PublicKey.ToArray(), ours.Sign(Message)), "the second leaf too");
    }

    [Fact]
    public void XmssHeight16FromBotanVerifiesHere()
    {
        string dir = ToolRunner.TempDir("botan-xmss16");
        (byte[] pub, byte[] sig) = BotanSigns(dir, "XMSS", "XMSS-SHA2_16_256", xmss: true);
        Assert.Equal((uint)XmssType.Sha2H16N256, System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(pub));
        Assert.True(Xmss.Verify(pub, Message, sig));
    }

    [Theory]
    [InlineData("SHA-256,HW(5,1)", LmsType.Sha256M32H5, LmotsType.Sha256N32W1)]
    [InlineData("SHA-256,HW(5,2)", LmsType.Sha256M32H5, LmotsType.Sha256N32W2)]
    [InlineData("SHA-256,HW(5,4)", LmsType.Sha256M32H5, LmotsType.Sha256N32W4)]
    [InlineData("SHA-256,HW(5,8)", LmsType.Sha256M32H5, LmotsType.Sha256N32W8)]
    [InlineData("SHA-256,HW(10,4)", LmsType.Sha256M32H10, LmotsType.Sha256N32W4)]
    [InlineData("SHAKE-256(256),HW(5,4)", LmsType.Shake256M32H5, LmotsType.Shake256N32W4)]
    [InlineData("SHAKE-256(192),HW(5,8)", LmsType.Shake256M24H5, LmotsType.Shake256N24W8)]
    [InlineData("SHAKE-256(192),HW(5,1)", LmsType.Shake256M24H5, LmotsType.Shake256N24W1)]
    public void LmsBothDirections(string botanParams, LmsType lms, LmotsType ots)
    {
        string dir = ToolRunner.TempDir("botan-lms");
        (byte[] pub, byte[] sig) = BotanSigns(dir, "HSS-LMS", botanParams, xmss: false);
        var p = new LmsParameters(lms, ots);
        Assert.Equal(1u, System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(pub)); // one level
        Assert.Equal((uint)lms, System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(pub.AsSpan(4)));
        Assert.Equal((uint)ots, System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(pub.AsSpan(8)));
        Assert.True(Hss.Verify(pub, Message, sig), "Botan's signature must verify here");
        Assert.True(Lms.Verify(pub.AsSpan(4), Message, sig.AsSpan(4)), "as a plain LMS signature too");

        using HssPrivateKey ours = HssPrivateKey.Generate([p], new InMemorySignatureStateStore());
        Assert.True(BotanVerifies(dir, false, ours.PublicKey.ToArray(), ours.Sign(Message)), "our signature must verify in Botan");
        byte[] bad = ours.Sign(Message);
        bad[bad.Length / 2] ^= 1;
        Assert.False(BotanVerifies(dir, false, ours.PublicKey.ToArray(), bad));
    }

    [Theory]
    [InlineData("SHA-256,HW(5,8),HW(5,4)", LmsType.Sha256M32H5, LmotsType.Sha256N32W8, LmsType.Sha256M32H5, LmotsType.Sha256N32W4)]
    [InlineData("SHA-256,HW(5,2),HW(5,1)", LmsType.Sha256M32H5, LmotsType.Sha256N32W2, LmsType.Sha256M32H5, LmotsType.Sha256N32W1)]
    public void HssTwoLevelsBothDirections(string botanParams, LmsType a, LmotsType b, LmsType c, LmotsType d)
    {
        string dir = ToolRunner.TempDir("botan-hss");
        (byte[] pub, byte[] sig) = BotanSigns(dir, "HSS-LMS", botanParams, xmss: false);
        Assert.Equal(2u, System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(pub));
        Assert.True(Hss.Verify(pub, Message, sig), "Botan's signature must verify here");

        using HssPrivateKey ours = HssPrivateKey.Generate([new(a, b), new(c, d)], new InMemorySignatureStateStore());
        Assert.True(BotanVerifies(dir, false, ours.PublicKey.ToArray(), ours.Sign(Message)));
        Assert.True(BotanVerifies(dir, false, ours.PublicKey.ToArray(), ours.Sign(Message)));
        _ = RandomNumberGenerator.GetInt32(1);
    }
}
