using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;
using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Benchmarks;

// Composite ML-DSA-65 + Ed25519 and composite ML-KEM-768 + X25519. The comparator package has no composite algorithms, so these rows
// are ours only and carry no ratio; they show what the combination costs next to its two components (the ML-DSA and ML-KEM rows).

/// <summary>Composite ML-DSA-65 + Ed25519 signing and verification of a 64-byte message with an empty context; ours only.</summary>
[BenchmarkCategory("composite")]
public class CompositeMlDsaRows
{
    private readonly byte[] _message = RandomNumberGenerator.GetBytes(64);
    private CompositeMlDsaPrivateKey _key = null!;
    private byte[] _signature = [];

    [GlobalSetup]
    public void Setup()
    {
        _key = CompositeMlDsaPrivateKey.Generate(CompositeMlDsaSet.MlDsa65Ed25519);
        _signature = _key.Sign(_message, default);
    }

    [Benchmark]
    public byte[] Sign() => _key.Sign(_message, default);

    [Benchmark]
    public bool Verify() => _key.PublicKey.Verify(_message, default, _signature);

    [GlobalCleanup]
    public void Cleanup() => _key?.Dispose();
}

/// <summary>Composite ML-KEM-768 + X25519 encapsulation and decapsulation; ours only.</summary>
[BenchmarkCategory("composite")]
public class CompositeMlKemRows
{
    private CompositeMlKemPrivateKey _key = null!;
    private byte[] _ciphertext = [];

    [GlobalSetup]
    public void Setup()
    {
        _key = CompositeMlKemPrivateKey.Generate(CompositeMlKemSet.MlKem768X25519);
        _key.PublicKey.Encapsulate(out _ciphertext);
    }

    [Benchmark]
    public byte[] Encapsulate() => _key.PublicKey.Encapsulate(out _);

    [Benchmark]
    public byte[] Decapsulate() => _key.Decapsulate(_ciphertext);

    [GlobalCleanup]
    public void Cleanup() => _key?.Dispose();
}

/// <summary>XMSS (SHA2-256, h = 10) signing of a 64-byte message, ours only (the comparator has no XMSS); run as <c>xmss-sign</c>.</summary>
internal static class XmssSignTiming
{
    public static int Run()
    {
        byte[] message = RandomNumberGenerator.GetBytes(64);
        var times = new List<double>();
        long bytes = 0;
        byte[] sig = new byte[Xmss.GetSignatureSize(XmssType.Sha2H10N256)];
        for (int k = 0; k < 11; k++)
        {
            using XmssPrivateKey key = XmssPrivateKey.Generate(XmssType.Sha2H10N256, new InMemorySignatureStateStore());
            long before = GC.GetAllocatedBytesForCurrentThread();
            long t0 = System.Diagnostics.Stopwatch.GetTimestamp();
            for (int i = 0; i < 32; i++)
            {
                _ = key.Sign(message, sig);
            }

            double ms = System.Diagnostics.Stopwatch.GetElapsedTime(t0).TotalMilliseconds / 32;
            if (k > 0)
            {
                times.Add(ms);
                bytes += (GC.GetAllocatedBytesForCurrentThread() - before) / 32;
            }
        }

        times.Sort();
        Console.WriteLine($"XMSS SHA2-256 h=10 sign, median of 10 keys x 32 signatures: ours {times[5]:F3} ms ({bytes / 10} B/op), no comparator");
        return 0;
    }
}
