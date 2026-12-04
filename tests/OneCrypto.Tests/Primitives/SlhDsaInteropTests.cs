using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto.Primitives;
using Xunit.Sdk;

namespace OneCrypto.Tests.Primitives;

/// <summary>
/// SLH-DSA against two independent implementations, run as black boxes: the OpenSSL command line (3.5 or later) and the platform's
/// own <c>SlhDsa</c> where the machine has it. Signatures made by each verify with the other for every parameter set; the
/// deterministic signatures must also be byte-identical to OpenSSL's.
/// </summary>
public class SlhDsaInteropTests(ITestOutputHelper output)
{
    public static IEnumerable<object[]> Sets() =>
        Enum.GetValues<SlhDsaVariant>().Select(s => new object[] { s });

    // RFC 9909: the algorithm identifiers are 2.16.840.1.101.3.4.3.20 to .31 in this order, the same as the enum.
    private static string Oid(SlhDsaVariant s) => $"2.16.840.1.101.3.4.3.{20 + (int)s}";

    private static string Pem(string label, byte[] der) =>
        $"-----BEGIN {label}-----\n{Convert.ToBase64String(der, Base64FormattingOptions.InsertLineBreaks)}\n-----END {label}-----\n";

    private static byte[] Spki(SlhDsaVariant s, byte[] pk)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        using (w.PushSequence())
        {
            using (w.PushSequence())
            {
                w.WriteObjectIdentifier(Oid(s));
            }

            w.WriteBitString(pk);
        }

        return w.Encode();
    }

    private static byte[] Pkcs8(SlhDsaVariant s, byte[] sk)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        using (w.PushSequence())
        {
            w.WriteInteger(0);
            using (w.PushSequence())
            {
                w.WriteObjectIdentifier(Oid(s));
            }

            w.WriteOctetString(sk);
        }

        return w.Encode();
    }

    // The raw private key inside an OpenSSL-made PKCS#8 file.
    private static byte[] RawPrivateKey(string pem)
    {
        string b64 = string.Concat(pem.Split('\n').Where(l => !l.StartsWith("-----", StringComparison.Ordinal)));
        var r = new AsnReader(Convert.FromBase64String(b64), AsnEncodingRules.BER);
        AsnReader seq = r.ReadSequence();
        seq.ReadInteger();
        seq.ReadSequence();
        return seq.ReadOctetString();
    }

    [Theory]
    [MemberData(nameof(Sets))]
    public void OpenSslTwoWay(SlhDsaVariant set)
    {
        string name = SlhDsaScheme.GetName(set);
        OpenSslTool.RequireOrSkip(3, 5, "SLH-DSA");
        Assert.SkipUnless(OpenSslTool.Has(name), $"{name} is not in this OpenSSL");
        string dir = OpenSslTool.TempDir("slh-" + name);
        string P(string f) => Path.Combine(dir, f);
        byte[] message = Encoding.ASCII.GetBytes("two-way message for " + name);
        File.WriteAllBytes(P("m"), message);

        // Their key, our verify and our deterministic signature compared byte for byte.
        Assert.Equal(0, OpenSslTool.Run("genpkey", "-algorithm", name, "-out", P("k.pem")).Code);
        byte[] sk = RawPrivateKey(File.ReadAllText(P("k.pem")));
        using SlhDsaPrivateKey theirs = SlhDsaPrivateKey.FromPrivateKey(set, sk);
        Assert.Equal(0, OpenSslTool.Run("pkeyutl", "-sign", "-inkey", P("k.pem"), "-in", P("m"), "-rawin", "-out", P("s.bin"), "-pkeyopt", "context-string:ctx", "-pkeyopt", "deterministic:1").Code);
        byte[] openSslSig = File.ReadAllBytes(P("s.bin"));
        byte[] ctx = Encoding.ASCII.GetBytes("ctx");
        Assert.True(theirs.PublicKey.Verify(message, openSslSig, ctx), "OpenSSL's signature does not verify with us");
        byte[] ours = new byte[SlhDsaScheme.GetSignatureSize(set)];
        Assert.True(theirs.TrySign(message, ours, out _, ctx, deterministic: true));
        Assert.Equal(openSslSig, ours);
        Assert.False(theirs.PublicKey.Verify(message, openSslSig), "a signature with a context must not verify without it");

        // Our key (from our own random seed), our hedged signature, their verify.
        using SlhDsaPrivateKey mine = SlhDsaPrivateKey.Generate(set);
        byte[] mySk = new byte[SlhDsaScheme.GetPrivateKeySize(set)];
        mine.ExportPrivateKey(mySk);
        File.WriteAllText(P("pub.pem"), Pem("PUBLIC KEY", Spki(set, mine.PublicKey.ToArray())));
        File.WriteAllText(P("priv.pem"), Pem("PRIVATE KEY", Pkcs8(set, mySk)));
        Assert.True(mine.TrySign(message, ours, out _, ctx));
        File.WriteAllBytes(P("mine.sig"), ours);
        (int code, string text) = OpenSslTool.Run("pkeyutl", "-verify", "-pubin", "-inkey", P("pub.pem"), "-in", P("m"), "-rawin", "-sigfile", P("mine.sig"), "-pkeyopt", "context-string:ctx");
        Assert.True(code == 0, "OpenSSL rejects our signature: " + text);

        // Their signing with our imported key (also proves OpenSSL reads the key bytes we write).
        Assert.Equal(0, OpenSslTool.Run("pkeyutl", "-sign", "-inkey", P("priv.pem"), "-in", P("m"), "-rawin", "-out", P("theirs.sig")).Code);
        Assert.True(mine.PublicKey.Verify(message, File.ReadAllBytes(P("theirs.sig"))));
        output.WriteLine($"{name}: OpenSSL {OpenSslTool.Version}: both directions and the deterministic bytes agree");
    }

    [Theory]
    [MemberData(nameof(Sets))]
    public void PlatformTwoWay(SlhDsaVariant set)
    {
#pragma warning disable SYSLIB5006 // The platform's SlhDsa is experimental; here it is only a comparison oracle.
        Assert.SkipUnless(SlhDsa.IsSupported, "the platform has no SLH-DSA");
        SlhDsaAlgorithm alg = set switch
        {
            SlhDsaVariant.Sha2128s => SlhDsaAlgorithm.SlhDsaSha2_128s,
            SlhDsaVariant.Sha2128f => SlhDsaAlgorithm.SlhDsaSha2_128f,
            SlhDsaVariant.Sha2192s => SlhDsaAlgorithm.SlhDsaSha2_192s,
            SlhDsaVariant.Sha2192f => SlhDsaAlgorithm.SlhDsaSha2_192f,
            SlhDsaVariant.Sha2256s => SlhDsaAlgorithm.SlhDsaSha2_256s,
            SlhDsaVariant.Sha2256f => SlhDsaAlgorithm.SlhDsaSha2_256f,
            SlhDsaVariant.Shake128s => SlhDsaAlgorithm.SlhDsaShake128s,
            SlhDsaVariant.Shake128f => SlhDsaAlgorithm.SlhDsaShake128f,
            SlhDsaVariant.Shake192s => SlhDsaAlgorithm.SlhDsaShake192s,
            SlhDsaVariant.Shake192f => SlhDsaAlgorithm.SlhDsaShake192f,
            SlhDsaVariant.Shake256s => SlhDsaAlgorithm.SlhDsaShake256s,
            _ => SlhDsaAlgorithm.SlhDsaShake256f,
        };
        byte[] message = Encoding.ASCII.GetBytes("platform two-way " + set);
        byte[] ctx = [1, 2, 3];

        // The platform's key and signature, our verify; then ours, its verify.
        using SlhDsa theirs = SlhDsa.GenerateKey(alg);
        byte[] theirSk = theirs.ExportSlhDsaPrivateKey();
        byte[] theirPk = theirs.ExportSlhDsaPublicKey();
        using SlhDsaPrivateKey imported = SlhDsaPrivateKey.FromPrivateKey(set, theirSk);
        Assert.Equal(theirPk, imported.PublicKey.ToArray());
        byte[] sig = theirs.SignData(message, ctx);
        Assert.True(imported.PublicKey.Verify(message, sig, ctx), "the platform's signature does not verify with us");

        byte[] ours = new byte[SlhDsaScheme.GetSignatureSize(set)];
        Assert.True(imported.TrySign(message, ours, out _, ctx));
        Assert.True(theirs.VerifyData(message, ours, ctx), "the platform rejects our signature");
        using SlhDsa pubOnly = SlhDsa.ImportSlhDsaPublicKey(alg, imported.PublicKey.ToArray());
        Assert.True(pubOnly.VerifyData(message, ours, ctx));
        ours[^1] ^= 1;
        Assert.False(pubOnly.VerifyData(message, ours, ctx));
#pragma warning restore SYSLIB5006
    }
}
