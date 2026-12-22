using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Primitives.Internal;

namespace OneCrypto.Tests.Primitives;

/// <summary>
/// sntrup761 against the known-answer files of the NTRU Prime round-3 submission (KAT/kem/sntrup761), fetched by
/// tools/fetch-ntruprime-vectors.sh into $ONECRYPTO_VECTORS and never committed. The submission's files come from a seeded generator
/// that the specification does not define, so the seed is not replayed. Every deterministic step is checked instead: the public and
/// secret key are rebuilt from the f, g and rho inside each secret key, encapsulation is rerun on the input r recorded in the
/// intermediate file, and decapsulation runs on the recorded key and ciphertext.
/// </summary>
public class Sntrup761VectorTests
{
    private const int P = Sntrup761Core.P;

    [Fact]
    public void SubmissionKnownAnswers()
    {
        string root = Environment.GetEnvironmentVariable("ONECRYPTO_VECTORS")
            ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "onecrypto", "vectors");
        string folder = Path.Combine(root, "ntruprime", "sntrup761");
        Assert.SkipUnless(File.Exists(Path.Combine(folder, "kat_kem.rsp")), "NTRU Prime vectors not fetched (tools/fetch-ntruprime-vectors.sh)");

        byte[][] pks = Values(folder, "kat_kem.rsp", "pk = ");
        byte[][] sks = Values(folder, "kat_kem.rsp", "sk = ");
        byte[][] cts = Values(folder, "kat_kem.rsp", "ct = ");
        byte[][] sss = Values(folder, "kat_kem.rsp", "ss = ");

        // Two lines per vector: r while encapsulating and r again while decapsulating.
        byte[][] inputs = Values(folder, "kat_kem.int", "Hide r_enc: ");
        Assert.Equal(100, pks.Length);
        Assert.Equal(2 * pks.Length, inputs.Length);

        int[] f = new int[P];
        int[] g = new int[P];
        int[] v = new int[P];
        int[] r = new int[P];
        byte[] pk = new byte[Sntrup761.PublicKeySize];
        byte[] sk = new byte[Sntrup761.SecretKeySize];
        byte[] ct = new byte[Sntrup761.CiphertextSize];
        byte[] ss = new byte[Sntrup761.SharedSecretSize];
        for (int n = 0; n < pks.Length; n++)
        {
            Sntrup761Core.DecodeSmall(sks[n].AsSpan(0, 191), f);
            Sntrup761Core.DecodeSmall(sks[n].AsSpan(191, 191), v);
            Assert.True(Sntrup761Core.InvertMod3(v, g));
            Sntrup761Core.KeyFromParts(f, g, v, sks[n].AsSpan(Sntrup761Core.PublicKeyOffset + Sntrup761.PublicKeySize, 191), pk, sk);
            Assert.Equal(pks[n], pk);
            Assert.Equal(sks[n], sk);

            Sntrup761Core.DecodeSmall(inputs[2 * n], r);
            Sntrup761Core.EncapsulateInput(pks[n], r, ct, ss);
            Assert.Equal(cts[n], ct);
            Assert.Equal(sss[n], ss);

            Array.Clear(ss);
            Assert.True(Sntrup761.TryDecapsulate(sks[n], cts[n], ss));
            Assert.Equal(sss[n], ss);
        }

        TestContext.Current.SendDiagnosticMessage($"sntrup761 submission vectors: {pks.Length} of each operation passed");
    }

    private static byte[][] Values(string folder, string file, string label) =>
        [.. File.ReadLines(Path.Combine(folder, file)).Where(l => l.StartsWith(label, StringComparison.Ordinal)).Select(l => Convert.FromHexString(l.AsSpan(label.Length).Trim()))];
}
