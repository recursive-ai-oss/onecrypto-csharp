using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.Arm;
using System.Runtime.Intrinsics.X86;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Primitives.Internal;

namespace OneCrypto.Benchmarks;

/// <summary>
/// Times the primitives that have vector code, on small and large inputs. Run as <c>vector-paths</c>, once as is and once with the
/// JIT's intrinsics turned off (<c>DOTNET_EnableHWIntrinsic=0</c>), which makes ChaCha20, UMAC and the AES-CTR XOR take their scalar
/// branches; AES itself is the platform's native library and is not affected. The sntrup761 multiplication uses
/// <see cref="System.Numerics.Vector{T}"/> with no scalar branch, so with intrinsics off it runs as emulated vectors: the
/// <c>plain-loop</c> row is the same schoolbook product written with scalar code, as the scalar side of that comparison.
/// </summary>
internal static class VectorPaths
{
    private const int Samples = 9;

    public static int Run()
    {
        Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"# {RuntimeInformation.ProcessArchitecture} {RuntimeInformation.FrameworkDescription} Avx2={Avx2.IsSupported} Sse2={Sse2.IsSupported} AdvSimd={AdvSimd.IsSupported} Vector128={Vector128.IsHardwareAccelerated} Vector<T>={System.Numerics.Vector.IsHardwareAccelerated}/{System.Numerics.Vector<int>.Count} EnableHWIntrinsic={Environment.GetEnvironmentVariable("DOTNET_EnableHWIntrinsic")} EnableAVX2={Environment.GetEnvironmentVariable("DOTNET_EnableAVX2")}"));
        Console.WriteLine("operation,bytes,median_ns,min_ns,max_ns,MB_per_s");

        byte[] key = new byte[32];
        Random.Shared.NextBytes(key);
        byte[] nonce = new byte[8];
        byte[] tag = new byte[16];
        using var chacha = new ChaCha20(key);
        using var ctr128 = new AesCtr(key.AsSpan(0, 16), tag);
        using var ctr256 = new AesCtr(key, tag);
        using var umac64 = new Umac(key.AsSpan(0, 16), 8);
        using var umac128 = new Umac(key.AsSpan(0, 16), 16);

        foreach (int size in new[] { 64, 256, 1024, 32768 })
        {
            byte[] input = new byte[size];
            byte[] output = new byte[size];
            Random.Shared.NextBytes(input);
            Measure("chacha20", size, () => { chacha.SetNonce(nonce); chacha.Transform(input, output); });
            Measure("aes128-ctr", size, () => ctr128.Transform(input, output));
            Measure("aes256-ctr", size, () => ctr256.Transform(input, output));
            // A new nonce for each message, as a transport's sequence number gives.
            Measure("umac-64", size, () => { nonce[7]++; umac64.AppendData(input); umac64.GetTagAndReset(nonce, tag.AsSpan(0, 8)); });
            Measure("umac-128", size, () => { nonce[7]++; umac128.AppendData(input); umac128.GetTagAndReset(nonce, tag); });
        }

        byte[] publicKey = new byte[Sntrup761.PublicKeySize];
        byte[] secretKey = new byte[Sntrup761.SecretKeySize];
        byte[] ciphertext = new byte[Sntrup761.CiphertextSize];
        byte[] shared = new byte[Sntrup761.SharedSecretSize];
        Sntrup761.TryGenerateKeyPair(publicKey, secretKey);
        Sntrup761.TryEncapsulate(publicKey, ciphertext, shared);
        Measure("sntrup761-keygen", 0, () => Sntrup761.TryGenerateKeyPair(publicKey, secretKey));
        Measure("sntrup761-encapsulate", 0, () => Sntrup761.TryEncapsulate(publicKey, ciphertext, shared));
        Measure("sntrup761-decapsulate", 0, () => Sntrup761Core.Decapsulate(secretKey, ciphertext, shared));

        int[] a = new int[Sntrup761Core.P];
        int[] small = new int[Sntrup761Core.P];
        int[] product = new int[Sntrup761Core.P];
        int[] check = new int[Sntrup761Core.P];
        for (int i = 0; i < a.Length; i++)
        {
            a[i] = Random.Shared.Next(-2295, 2296);
            small[i] = Random.Shared.Next(-1, 2);
        }

        Sntrup761Core.MultiplyModQ(a, small, product);
        PlainMultiplyModQ(a, small, check);
        if (!product.AsSpan().SequenceEqual(check))
        {
            Console.Error.WriteLine("the plain loop does not give the library's product");
            return 1;
        }

        Measure("sntrup761-multiply", 0, () => Sntrup761Core.MultiplyModQ(a, small, product));
        Measure("sntrup761-multiply-plain-loop", 0, () => PlainMultiplyModQ(a, small, check));
        return 0;
    }

    private static void PlainMultiplyModQ(ReadOnlySpan<int> a, ReadOnlySpan<int> small, Span<int> product)
    {
        const int P = Sntrup761Core.P;
        Span<int> wide = stackalloc int[(2 * P) - 1]; // fixed size
        wide.Clear();
        for (int i = 0; i < P; i++)
        {
            int factor = small[i];
            Span<int> row = wide.Slice(i, P);
            for (int j = 0; j < P; j++)
            {
                row[j] += a[j] * factor;
            }
        }

        for (int i = (2 * P) - 2; i >= P; i--)
        {
            wide[i - P] += wide[i];
            wide[i - P + 1] += wide[i];
        }

        for (int i = 0; i < P; i++)
        {
            product[i] = Sntrup761Core.ModQ(wide[i]);
        }
    }

    // The median of several samples of about 50 ms each, after a warm-up.
    private static void Measure(string operation, int bytes, Action action)
    {
        long warm = Stopwatch.GetTimestamp();
        while (Stopwatch.GetElapsedTime(warm).TotalMilliseconds < 200)
        {
            action();
        }

        int calls = 1;
        while (Time(action, calls) < 0.05)
        {
            calls *= 2;
        }

        double[] ns = new double[Samples];
        for (int i = 0; i < Samples; i++)
        {
            ns[i] = Time(action, calls) * 1e9 / calls;
        }

        Array.Sort(ns);
        double median = ns[Samples / 2];
        string rate = bytes == 0 ? string.Empty : (bytes * 1e3 / median).ToString("F0", CultureInfo.InvariantCulture);
        Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"{operation},{bytes},{median:F1},{ns[0]:F1},{ns[^1]:F1},{rate}"));
    }

    private static double Time(Action action, int calls)
    {
        long start = Stopwatch.GetTimestamp();
        for (int i = 0; i < calls; i++)
        {
            action();
        }

        return Stopwatch.GetElapsedTime(start).TotalSeconds;
    }
}
