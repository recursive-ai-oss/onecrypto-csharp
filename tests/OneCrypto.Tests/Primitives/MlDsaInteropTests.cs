using System.Security.Cryptography;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Tests.Primitives;

/// <summary>
/// Two-way checks of ML-DSA against the openssl program (3.5 or later) and against the platform's own ML-DSA where it has one: keys
/// derived from our seed give the same public key, and signatures made by either side verify on the other, with and without a context.
/// The platform type is used here only as an oracle; the library itself never calls it.
/// </summary>
public class MlDsaInteropTests
{
    private static readonly MlDsaParameterSet[] Sets = [MlDsaParameterSet.MlDsa44, MlDsaParameterSet.MlDsa65, MlDsaParameterSet.MlDsa87];

    private static byte[] Oid(MlDsaParameterSet set) => [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, set switch { MlDsaParameterSet.MlDsa44 => 0x11, MlDsaParameterSet.MlDsa65 => 0x12, _ => 0x13 }];

    private static byte[] Der(byte tag, params byte[][] parts)
    {
        int length = parts.Sum(p => p.Length);
        byte[] header = length < 128 ? [tag, (byte)length] : length < 256 ? [tag, 0x81, (byte)length] : [tag, 0x82, (byte)(length >> 8), (byte)length];
        return [.. header, .. parts.SelectMany(p => p)];
    }

    // RFC 9881 section 4: the seed form of the private key, and the subject public key info.
    private static string SeedKeyPem(MlDsaParameterSet set, byte[] seed)
    {
        byte[] alg = Der(0x30, [0x06, 0x09, .. Oid(set)]);
        byte[] der = Der(0x30, [0x02, 0x01, 0x00], alg, Der(0x04, Der(0x80, seed)));
        return "-----BEGIN PRIVATE KEY-----\n" + Convert.ToBase64String(der, Base64FormattingOptions.InsertLineBreaks) + "\n-----END PRIVATE KEY-----\n";
    }

    private static string PublicPem(MlDsaParameterSet set, byte[] publicKey)
    {
        byte[] alg = Der(0x30, [0x06, 0x09, .. Oid(set)]);
        byte[] der = Der(0x30, alg, Der(0x03, [0x00], publicKey));
        return "-----BEGIN PUBLIC KEY-----\n" + Convert.ToBase64String(der, Base64FormattingOptions.InsertLineBreaks) + "\n-----END PUBLIC KEY-----\n";
    }

    private static void RequireOpenSslMlDsa()
    {
        OpenSslTool.RequireOrSkip(3, 5, "ML-DSA");
        Assert.SkipUnless(OpenSslTool.Has("ML-DSA-65"), "this openssl has no ML-DSA");
    }

    [Fact]
    public void OpenSslAgreesInBothDirections()
    {
        RequireOpenSslMlDsa();
        string dir = OpenSslTool.TempDir("mldsa-interop");
        int cases = 0;
        foreach (MlDsaParameterSet set in Sets)
        {
            byte[] seed = RandomNumberGenerator.GetBytes(32);
            using MlDsaPrivateKey key = MlDsaPrivateKey.FromSeed(set, seed);
            string priv = Path.Combine(dir, "priv.pem");
            string pub = Path.Combine(dir, "pub.pem");
            string pubDer = Path.Combine(dir, "pub.der");
            File.WriteAllText(priv, SeedKeyPem(set, seed));

            // the public key OpenSSL derives from our seed is ours
            Assert.Equal(0, OpenSslTool.Run("pkey", "-in", priv, "-pubout", "-outform", "DER", "-out", pubDer).Code);
            byte[] spki = File.ReadAllBytes(pubDer);
            Assert.Equal(key.PublicKey.ToArray(), spki[^MlDsaScheme.GetPublicKeySize(set)..]);
            File.WriteAllText(pub, PublicPem(set, key.PublicKey.ToArray()));
            string msg = Path.Combine(dir, "msg.bin");
            string sigFile = Path.Combine(dir, "sig.bin");
            File.WriteAllBytes(msg, RandomNumberGenerator.GetBytes(1000));
            byte[] message = File.ReadAllBytes(msg);
            byte[] sig = new byte[MlDsaScheme.GetSignatureSize(set)];

            foreach (string context in new[] { string.Empty, "onecrypto", new string('c', 255) })
            {
                byte[] ctx = System.Text.Encoding.ASCII.GetBytes(context);
                string[] ctxArgs = context.Length == 0 ? [] : ["-pkeyopt", "context-string:" + context];

                // ours -> OpenSSL, hedged and deterministic
                foreach (bool deterministic in new[] { false, true })
                {
                    Assert.True(deterministic
                        ? key.TrySign(message, ctx, MlDsaScheme.DeterministicRandomness, sig, out _)
                        : key.TrySign(message, ctx, sig, out _));
                    File.WriteAllBytes(sigFile, sig);
                    (int code, string output) = OpenSslTool.Run(["pkeyutl", "-verify", "-pubin", "-inkey", pub, "-rawin", "-in", msg, "-sigfile", sigFile, .. ctxArgs]);
                    Assert.True(code == 0, $"{set} ctx {context.Length} deterministic {deterministic}: {output}");
                    cases++;
                }

                // OpenSSL -> ours; deterministic output must equal ours byte for byte
                foreach (bool deterministic in new[] { false, true })
                {
                    string[] mode = deterministic ? ["-pkeyopt", "deterministic:1"] : [];
                    (int code, string output) = OpenSslTool.Run(["pkeyutl", "-sign", "-inkey", priv, "-rawin", "-in", msg, "-out", sigFile, .. ctxArgs, .. mode]);
                    Assert.True(code == 0, output);
                    byte[] theirs = File.ReadAllBytes(sigFile);
                    Assert.True(key.PublicKey.Verify(message, ctx, theirs), $"{set} ctx {context.Length} deterministic {deterministic}");
                    if (deterministic)
                    {
                        Assert.True(key.TrySign(message, ctx, MlDsaScheme.DeterministicRandomness, sig, out _));
                        Assert.Equal(sig, theirs);
                    }

                    cases++;
                }
            }
        }

        TestContext.Current.TestOutputHelper?.WriteLine($"{OpenSslTool.Version}: {cases} sign/verify directions, 0 failures");
    }

    [Fact]
    public void PlatformMlDsaAgreesInBothDirections()
    {
#pragma warning disable SYSLIB5006 // the platform type is experimental; this is the only place it is used, as an oracle
        Assert.SkipUnless(MLDsa.IsSupported, "this platform has no ML-DSA");
        int cases = 0;
        foreach (MlDsaParameterSet set in Sets)
        {
            MLDsaAlgorithm algorithm = set switch { MlDsaParameterSet.MlDsa44 => MLDsaAlgorithm.MLDsa44, MlDsaParameterSet.MlDsa65 => MLDsaAlgorithm.MLDsa65, _ => MLDsaAlgorithm.MLDsa87 };
            byte[] seed = RandomNumberGenerator.GetBytes(32);
            using MlDsaPrivateKey ours = MlDsaPrivateKey.FromSeed(set, seed);
            using MLDsa theirs = MLDsa.ImportMLDsaPrivateSeed(algorithm, seed);
            Assert.Equal(ours.PublicKey.ToArray(), theirs.ExportMLDsaPublicKey());
            byte[] expanded = new byte[MlDsaScheme.GetSecretKeySize(set)];
            ours.ExportExpanded(expanded);
            Assert.Equal(expanded, theirs.ExportMLDsaPrivateKey());
            using MLDsa theirsPublic = MLDsa.ImportMLDsaPublicKey(algorithm, ours.PublicKey.ToArray());

            byte[] message = RandomNumberGenerator.GetBytes(500);
            foreach (byte[] ctx in new[] { Array.Empty<byte>(), "onecrypto"u8.ToArray(), new byte[255] })
            {
                byte[] sig = new byte[MlDsaScheme.GetSignatureSize(set)];
                Assert.True(ours.TrySign(message, ctx, sig, out _));
                Assert.True(theirsPublic.VerifyData(message, sig, ctx), $"{set} ours -> platform");
                byte[] theirSig = theirs.SignData(message, ctx);
                Assert.True(ours.PublicKey.Verify(message, ctx, theirSig), $"{set} platform -> ours");
                cases += 2;
            }
        }

        TestContext.Current.TestOutputHelper?.WriteLine($"platform ML-DSA: {cases} sign/verify directions, 0 failures");
#pragma warning restore SYSLIB5006
    }
}
