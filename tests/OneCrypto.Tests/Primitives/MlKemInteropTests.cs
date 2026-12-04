#pragma warning disable SYSLIB5006 // The platform's ML-KEM is experimental; these tests use it only as a comparison oracle.
using System.Security.Cryptography;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Tests.Primitives;

/// <summary>
/// ML-KEM against two independent implementations used as black boxes: the openssl command-line program (3.5 or later) and the
/// platform's own <c>MLKem</c> where the machine has it. Keys made by one decapsulate what the other encapsulates, in both directions,
/// for all three parameter sets. Each part is skipped, naming why, when its oracle is not there.
/// </summary>
public class MlKemInteropTests
{
    public static TheoryData<MlKemSet> AllSets => new() { MlKemSet.MlKem512, MlKemSet.MlKem768, MlKemSet.MlKem1024 };

    private static string Name(MlKemSet set) => set switch
    {
        MlKemSet.MlKem512 => "ML-KEM-512",
        MlKemSet.MlKem768 => "ML-KEM-768",
        _ => "ML-KEM-1024",
    };

    private static MLKemAlgorithm Platform(MlKemSet set) => set switch
    {
        MlKemSet.MlKem512 => MLKemAlgorithm.MLKem512,
        MlKemSet.MlKem768 => MLKemAlgorithm.MLKem768,
        _ => MLKemAlgorithm.MLKem1024,
    };

    private static byte[] DerLength(int n) => n < 128 ? [(byte)n] : n < 256 ? [0x81, (byte)n] : [0x82, (byte)(n >> 8), (byte)n];

    private static byte[] Tlv(byte tag, params byte[][] parts)
    {
        byte[] body = [.. parts.SelectMany(p => p)];
        return [tag, .. DerLength(body.Length), .. body];
    }

    // RFC 9935: id-alg-ml-kem-{512,768,1024} = 2.16.840.1.101.3.4.4.{1,2,3}
    private static byte[] AlgorithmIdentifier(MlKemSet set) =>
        Tlv(0x30, Tlv(0x06, [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, (byte)(set == MlKemSet.MlKem512 ? 1 : set == MlKemSet.MlKem768 ? 2 : 3)]));

    private static byte[] Spki(MlKemSet set, byte[] ek) => Tlv(0x30, AlgorithmIdentifier(set), Tlv(0x03, [0], ek));

    // The seed-only private key form of RFC 9935: [0] IMPLICIT OCTET STRING (SIZE (64)) inside the privateKey octet string.
    private static byte[] Pkcs8Seed(MlKemSet set, byte[] seed) =>
        Tlv(0x30, [2, 1, 0], AlgorithmIdentifier(set), Tlv(0x04, Tlv(0x80, seed)));

    private static string Dir(string name)
    {
        string d = Path.Combine(Environment.GetEnvironmentVariable("TMPDIR") ?? Path.GetTempPath(), "onecrypto-mlkem", name);
        Directory.CreateDirectory(d);
        return d;
    }

    [Theory]
    [MemberData(nameof(AllSets))]
    public void OpenSslDerivesTheSameKeyAndDecapsulatesOurs(MlKemSet set)
    {
        OpenSslTool.RequireOrSkip(3, 5, "ML-KEM");
        string dir = Dir(Name(set));
        for (int round = 0; round < 3; round++)
        {
            byte[] seed = RandomNumberGenerator.GetBytes(64);
            using var key = MlKemDecapsulationKey.FromSeed(set, seed);
            string priv = Path.Combine(dir, "priv.der");
            string pub = Path.Combine(dir, "pub.der");
            string ct = Path.Combine(dir, "ct.bin");
            string ss = Path.Combine(dir, "ss.bin");
            File.WriteAllBytes(priv, Pkcs8Seed(set, seed));
            File.WriteAllBytes(pub, Spki(set, key.EncapsulationKey.ToArray()));

            // our key from the seed equals the one openssl derives from the same seed
            (int code, string output) = OpenSslTool.Run("pkey", "-inform", "DER", "-in", priv, "-pubout", "-outform", "DER", "-out", Path.Combine(dir, "derived.der"));
            Assert.True(code == 0, output);
            Assert.Equal(File.ReadAllBytes(pub), File.ReadAllBytes(Path.Combine(dir, "derived.der")));

            // openssl encapsulates to our key; we decapsulate
            (code, output) = OpenSslTool.Run("pkeyutl", "-encap", "-pubin", "-keyform", "DER", "-inkey", pub, "-out", ct, "-secret", ss);
            Assert.True(code == 0, output);
            byte[] mine = new byte[32];
            Assert.True(key.TryDecapsulate(File.ReadAllBytes(ct), mine));
            Assert.Equal(File.ReadAllBytes(ss), mine);

            // we encapsulate to our key; openssl decapsulates
            byte[] ctOurs = new byte[MlKemFips203.CiphertextSize(set)];
            byte[] ssOurs = new byte[32];
            Assert.True(key.EncapsulationKey.TryEncapsulate(ctOurs, ssOurs));
            File.WriteAllBytes(ct, ctOurs);
            (code, output) = OpenSslTool.Run("pkeyutl", "-decap", "-inkey", priv, "-keyform", "DER", "-in", ct, "-secret", ss);
            Assert.True(code == 0, output);
            Assert.Equal(ssOurs, File.ReadAllBytes(ss));
        }
    }

    [Theory]
    [MemberData(nameof(AllSets))]
    public void PlatformMLKemAgrees(MlKemSet set)
    {
        Assert.SkipUnless(MLKem.IsSupported, "the platform has no ML-KEM");
        for (int round = 0; round < 5; round++)
        {
            byte[] seed = RandomNumberGenerator.GetBytes(64);
            using var ours = MlKemDecapsulationKey.FromSeed(set, seed);
            using var theirs = MLKem.ImportPrivateSeed(Platform(set), seed);
            Assert.Equal(theirs.ExportEncapsulationKey(), ours.EncapsulationKey.ToArray());

            // the platform encapsulates to our key; we decapsulate
            using var theirPublic = MLKem.ImportEncapsulationKey(Platform(set), ours.EncapsulationKey.ToArray());
            byte[] ct = new byte[MlKemFips203.CiphertextSize(set)];
            byte[] ss = new byte[32];
            theirPublic.Encapsulate(ct, ss);
            byte[] mine = new byte[32];
            Assert.True(ours.TryDecapsulate(ct, mine));
            Assert.Equal(ss, mine);

            // we encapsulate; the platform decapsulates
            byte[] ct2 = new byte[ct.Length];
            byte[] ss2 = new byte[32];
            Assert.True(ours.EncapsulationKey.TryEncapsulate(ct2, ss2));
            byte[] back = new byte[32];
            theirs.Decapsulate(ct2, back);
            Assert.Equal(ss2, back);

            // a tampered ciphertext: both give the same implicit-rejection secret
            ct2[7] ^= 0x10;
            theirs.Decapsulate(ct2, back);
            Assert.True(ours.TryDecapsulate(ct2, mine));
            Assert.Equal(back, mine);
        }
    }
}
