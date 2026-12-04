using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;
using Org.BouncyCastle.Crypto.Digests;
using RecursiveAI.OneCrypto.Primitives.Fallback;

namespace OneCrypto.Benchmarks;

// Our managed Keccak against BouncyCastle's (the managed comparator) and the platform's SHA-3 and SHAKE where it has them (native-backed).
// Absorb rows hash Size bytes to a short output; squeeze rows hash a short input to Size bytes of output.

/// <summary>SHAKE128 absorbing Size bytes, 32-byte output.</summary>
[BenchmarkCategory("keccak")]
public class Shake128AbsorbRows
{
    private byte[] _data = [];
    private readonly byte[] _out = new byte[32];
    private readonly ShakeDigest _bc = new(128);

    /// <summary>Input size in bytes.</summary>
    [Params(64, 4096, 1 << 20)]
    public int Size { get; set; }

    [GlobalSetup]
    public void Setup() => _data = RandomNumberGenerator.GetBytes(Size);

    [Benchmark]
    public byte[] Ours()
    {
        Keccak.Hash(Keccak.RateShake128, Keccak.SuffixShake, _out, _data);
        return _out;
    }

    [Benchmark]
    public byte[] BouncyCastle()
    {
        _bc.BlockUpdate(_data, 0, _data.Length);
        _bc.OutputFinal(_out, 0, 32);
        return _out;
    }

    [Benchmark]
    [BenchmarkCategory("native")]
    public byte[] Platform()
    {
        if (Shake128.IsSupported)
        {
            Shake128.HashData(_data, _out);
        }

        return _out;
    }
}

/// <summary>SHAKE128 squeezing Size bytes from a 34-byte input (the shape of ML-KEM's matrix sampling).</summary>
[BenchmarkCategory("keccak")]
public class Shake128SqueezeRows
{
    private readonly byte[] _seed = RandomNumberGenerator.GetBytes(34);
    private byte[] _out = [];
    private readonly ShakeDigest _bc = new(128);

    /// <summary>Output size in bytes.</summary>
    [Params(168, 4096, 1 << 20)]
    public int Size { get; set; }

    [GlobalSetup]
    public void Setup() => _out = new byte[Size];

    [Benchmark]
    public byte[] Ours()
    {
        Keccak.Hash(Keccak.RateShake128, Keccak.SuffixShake, _out, _seed);
        return _out;
    }

    [Benchmark]
    public byte[] BouncyCastle()
    {
        _bc.BlockUpdate(_seed, 0, _seed.Length);
        _bc.OutputFinal(_out, 0, Size);
        return _out;
    }

    [Benchmark]
    [BenchmarkCategory("native")]
    public byte[] Platform()
    {
        if (Shake128.IsSupported)
        {
            Shake128.HashData(_seed, _out);
        }

        return _out;
    }
}

/// <summary>SHA3-256 of Size bytes.</summary>
[BenchmarkCategory("keccak")]
public class Sha3Rows256
{
    private byte[] _data = [];
    private readonly byte[] _out = new byte[32];
    private readonly Sha3Digest _bc = new(256);

    /// <summary>Input size in bytes.</summary>
    [Params(64, 4096, 1 << 20)]
    public int Size { get; set; }

    [GlobalSetup]
    public void Setup() => _data = RandomNumberGenerator.GetBytes(Size);

    [Benchmark]
    public byte[] Ours()
    {
        Keccak.Hash(Keccak.RateSha3_256, Keccak.SuffixSha3, _out, _data);
        return _out;
    }

    [Benchmark]
    public byte[] BouncyCastle()
    {
        _bc.BlockUpdate(_data, 0, _data.Length);
        _bc.DoFinal(_out, 0);
        return _out;
    }

    [Benchmark]
    [BenchmarkCategory("native")]
    public byte[] Platform()
    {
        if (SHA3_256.IsSupported)
        {
            SHA3_256.HashData(_data, _out);
        }

        return _out;
    }
}
