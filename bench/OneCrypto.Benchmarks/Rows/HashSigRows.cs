using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Pqc.Crypto.Lms;
using Org.BouncyCastle.Security;
using RecursiveAI.OneCrypto.Primitives;
using OursParameters = RecursiveAI.OneCrypto.Primitives.LmsParameters;
using TheirParameters = Org.BouncyCastle.Pqc.Crypto.Lms.LmsParameters;

namespace OneCrypto.Benchmarks;

// Stateful hash-based signatures, same parameter set on both sides: LMS with SHA-256, n = 32, h = 5 and w = 8 (RFC 8554). Key
// generation builds the whole tree from a fresh random seed; sign and verify use a 64-byte message. A tree has 32 one-time leaves, so
// the sign rows draw from a pool of pre-generated keys (each used for its 32 leaves, then the next), the same on both sides; the pool
// covers more calls than a run makes. The comparator package has no XMSS, so the XMSS rows are ours only.

internal static class LmsRowSupport
{
    public static readonly OursParameters Ours = new(LmsType.Sha256M32H5, LmotsType.Sha256N32W8);
    public static readonly TheirParameters Theirs = new(LMSigParameters.lms_sha256_n32_h5, LMOtsParameters.sha256_n32_w8);

    public static AsymmetricCipherKeyPair TheirKey()
    {
        var gen = new LmsKeyPairGenerator();
        gen.Init(new LmsKeyGenerationParameters(Theirs, new SecureRandom()));
        return gen.GenerateKeyPair();
    }
}

/// <summary>LMS key generation against the comparator.</summary>
[BenchmarkCategory("hash-based-signatures-keygen")]
public class LmsKeygenRows
{
    private int _sink; // keeps the rows instance methods, as the benchmark runner needs

    [Benchmark]
    public int Ours()
    {
        using LmsPrivateKey k = LmsPrivateKey.Generate(LmsRowSupport.Ours, new InMemorySignatureStateStore());
        return _sink += k.PublicKey.Length;
    }

    [Benchmark]
    public int BouncyCastle() => _sink += LmsRowSupport.TheirKey().Public is null ? 0 : 1;
}

/// <summary>
/// LMS signing against the comparator, timed by hand: a tree has only 32 one-time leaves, so a benchmark runner that calls a method
/// thousands of times would run the key out. Each side signs all 32 leaves of 20 fresh keys; the row is the median over keys of the
/// mean time per signature, with the managed allocation per signature. Run with the argument <c>hashsig-sign</c>.
/// </summary>
internal static class LmsSignTiming
{
    public static int Run()
    {
        byte[] message = RandomNumberGenerator.GetBytes(64);
        var ours = new List<double>();
        var theirs = new List<double>();
        long oursBytes = 0;
        long theirBytes = 0;
        for (int k = 0; k < 21; k++)
        {
            using LmsPrivateKey a = LmsPrivateKey.Generate(LmsRowSupport.Ours, new InMemorySignatureStateStore());
            AsymmetricCipherKeyPair b = LmsRowSupport.TheirKey();
            long before = GC.GetAllocatedBytesForCurrentThread();
            long t0 = System.Diagnostics.Stopwatch.GetTimestamp();
            for (int i = 0; i < 32; i++)
            {
                _ = a.Sign(message);
            }

            double elapsedA = System.Diagnostics.Stopwatch.GetElapsedTime(t0).TotalMilliseconds / 32;
            long mid = GC.GetAllocatedBytesForCurrentThread();
            var signer = new LmsSigner();
            signer.Init(true, b.Private);
            long t1 = System.Diagnostics.Stopwatch.GetTimestamp();
            for (int i = 0; i < 32; i++)
            {
                _ = signer.GenerateSignature(message);
            }

            double elapsedB = System.Diagnostics.Stopwatch.GetElapsedTime(t1).TotalMilliseconds / 32;
            long after = GC.GetAllocatedBytesForCurrentThread();
            if (k > 0)
            {
                ours.Add(elapsedA);
                theirs.Add(elapsedB);
                oursBytes += (mid - before) / 32;
                theirBytes += (after - mid) / 32;
            }
        }

        ours.Sort();
        theirs.Sort();
        Console.WriteLine($"LMS SHA-256 n=32 h=5 w=8 sign, median of 20 keys x 32 signatures: ours {ours[10]:F3} ms ({oursBytes / 20} B/op), BouncyCastle {theirs[10]:F3} ms ({theirBytes / 20} B/op), ratio {ours[10] / theirs[10]:F2}");
        return 0;
    }
}

/// <summary>LMS verification against the comparator.</summary>
[BenchmarkCategory("hash-based-signatures-verify")]
public class LmsVerifyRows
{
    private readonly byte[] _message = RandomNumberGenerator.GetBytes(64);
    private byte[] _ourPublic = [];
    private byte[] _ourSignature = [];
    private AsymmetricKeyParameter _theirPublic = null!;
    private byte[] _theirSignature = [];

    [GlobalSetup]
    public void Setup()
    {
        using LmsPrivateKey key = LmsPrivateKey.Generate(LmsRowSupport.Ours, new InMemorySignatureStateStore());
        _ourPublic = key.PublicKey.ToArray();
        _ourSignature = key.Sign(_message);
        AsymmetricCipherKeyPair pair = LmsRowSupport.TheirKey();
        var signer = new LmsSigner();
        signer.Init(true, pair.Private);
        _theirSignature = signer.GenerateSignature(_message);
        _theirPublic = pair.Public;
    }

    [Benchmark]
    public int Ours() => RecursiveAI.OneCrypto.Primitives.Lms.Verify(_ourPublic, _message, _ourSignature) ? 1 : 0;

    [Benchmark]
    public int BouncyCastle()
    {
        var verifier = new LmsSigner();
        verifier.Init(false, _theirPublic);
        return verifier.VerifySignature(_message, _theirSignature) ? 1 : 0;
    }
}

/// <summary>XMSS (SHA2-256, h = 10) key generation; no comparator.</summary>
[BenchmarkCategory("hash-based-signatures-xmss-keygen")]
public class XmssKeygenRows
{
    private int _sink; // keeps the row an instance method, as the benchmark runner needs

    [Benchmark]
    public int Ours()
    {
        using XmssPrivateKey k = XmssPrivateKey.Generate(XmssType.Sha2H10N256, new InMemorySignatureStateStore());
        return _sink += k.PublicKey.Length;
    }
}

/// <summary>XMSS (SHA2-256, h = 10) verification; no comparator.</summary>
[BenchmarkCategory("hash-based-signatures-xmss-verify")]
public class XmssVerifyRows
{
    private readonly byte[] _message = RandomNumberGenerator.GetBytes(64);
    private byte[] _public = [];
    private byte[] _signature = [];

    [GlobalSetup]
    public void Setup()
    {
        using XmssPrivateKey key = XmssPrivateKey.Generate(XmssType.Sha2H10N256, new InMemorySignatureStateStore());
        _public = key.PublicKey.ToArray();
        _signature = key.Sign(_message);
    }

    [Benchmark]
    public int Ours() => Xmss.Verify(_public, _message, _signature) ? 1 : 0;
}
