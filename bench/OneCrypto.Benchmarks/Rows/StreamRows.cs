using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Benchmarks;

// The raw stream primitives at a small and a large packet size, per message after key setup: ours against the managed comparator.
// The comparator has no UMAC, so the platform's HMAC-SHA-256 stands beside it as a point of reference.

/// <summary>ChaCha20 over one message with a fresh 12-byte nonce.</summary>
[BenchmarkCategory("stream-chacha20")]
public class ChaCha20Rows : IDisposable
{
    private readonly byte[] _key = RandomNumberGenerator.GetBytes(32);
    private readonly byte[] _nonce = RandomNumberGenerator.GetBytes(12);
    private byte[] _data = [];
    private byte[] _out = [];
    private ChaCha20 _ours = null!;
    private readonly ChaCha7539Engine _bc = new();

    /// <summary>Message size in bytes.</summary>
    [Params(1024, 32768)]
    public int Size { get; set; }

    [GlobalSetup]
    public void Setup()
    {
        _data = RandomNumberGenerator.GetBytes(Size);
        _out = new byte[Size];
        _ours = new ChaCha20(_key);
        _bc.Init(true, new ParametersWithIV(new KeyParameter(_key), _nonce));
    }

    [Benchmark]
    public void Ours()
    {
        _ours.SetNonce(_nonce);
        _ours.Transform(_data, _out);
    }

    [Benchmark]
    public void BouncyCastle()
    {
        _bc.Reset();
        _bc.ProcessBytes(_data, 0, _data.Length, _out, 0);
    }

    public void Dispose()
    {
        _ours?.Dispose();
        GC.SuppressFinalize(this);
    }
}

/// <summary>Poly1305 of one message under a fresh one-time key.</summary>
[BenchmarkCategory("stream-poly1305")]
public class Poly1305Rows : IDisposable
{
    private readonly byte[] _key = RandomNumberGenerator.GetBytes(32);
    private readonly byte[] _tag = new byte[16];
    private byte[] _data = [];
    private readonly RecursiveAI.OneCrypto.Primitives.Poly1305 _ours = new();
    private readonly Org.BouncyCastle.Crypto.Macs.Poly1305 _bc = new();

    /// <summary>Message size in bytes.</summary>
    [Params(1024, 32768)]
    public int Size { get; set; }

    [GlobalSetup]
    public void Setup() => _data = RandomNumberGenerator.GetBytes(Size);

    [Benchmark]
    public void Ours()
    {
        _ours.SetKey(_key);
        _ours.AppendData(_data);
        _ours.GetTagAndReset(_tag);
    }

    [Benchmark]
    public int BouncyCastle()
    {
        _bc.Init(new KeyParameter(_key));
        _bc.BlockUpdate(_data, 0, _data.Length);
        return _bc.DoFinal(_tag, 0);
    }

    public void Dispose()
    {
        _ours?.Dispose();
        GC.SuppressFinalize(this);
    }
}

/// <summary>AES-256-CTR over one message, continuing the stream.</summary>
[BenchmarkCategory("stream-aesctr")]
public class AesCtrRows : IDisposable
{
    private readonly byte[] _key = RandomNumberGenerator.GetBytes(32);
    private readonly byte[] _iv = RandomNumberGenerator.GetBytes(16);
    private byte[] _data = [];
    private byte[] _out = [];
    private AesCtr _ours = null!;
    private SicBlockCipher _bc = null!;

    /// <summary>Message size in bytes.</summary>
    [Params(1024, 32768)]
    public int Size { get; set; }

    [GlobalSetup]
    public void Setup()
    {
        _data = RandomNumberGenerator.GetBytes(Size);
        _out = new byte[Size];
        _ours = new AesCtr(_key, _iv);
        _bc = new SicBlockCipher(Org.BouncyCastle.Crypto.AesUtilities.CreateEngine());
        _bc.Init(true, new ParametersWithIV(new KeyParameter(_key), _iv));
    }

    [Benchmark]
    public void Ours() => _ours.Transform(_data, _out);

    [Benchmark]
    public void BouncyCastle()
    {
        for (int at = 0; at < _data.Length; at += 16)
        {
            _bc.ProcessBlock(_data.AsSpan(at, 16), _out.AsSpan(at, 16));
        }
    }

    public void Dispose()
    {
        _ours?.Dispose();
        GC.SuppressFinalize(this);
    }
}

/// <summary>UMAC over one message with an 8-byte nonce; HMAC-SHA-256 for reference.</summary>
[BenchmarkCategory("stream-umac")]
public class UmacRows : IDisposable
{
    private readonly byte[] _key = RandomNumberGenerator.GetBytes(16);
    private readonly byte[] _nonce = RandomNumberGenerator.GetBytes(8);
    private readonly byte[] _tag = new byte[32];
    private byte[] _data = [];
    private Umac _umac64 = null!;
    private Umac _umac128 = null!;

    /// <summary>Message size in bytes.</summary>
    [Params(1024, 32768)]
    public int Size { get; set; }

    [GlobalSetup]
    public void Setup()
    {
        _data = RandomNumberGenerator.GetBytes(Size);
        _umac64 = new Umac(_key, 8);
        _umac128 = new Umac(_key, 16);
    }

    [Benchmark]
    public void Umac64()
    {
        _umac64.AppendData(_data);
        _umac64.GetTagAndReset(_nonce, _tag.AsSpan(0, 8));
    }

    [Benchmark]
    public void Umac128()
    {
        _umac128.AppendData(_data);
        _umac128.GetTagAndReset(_nonce, _tag.AsSpan(0, 16));
    }

    [Benchmark]
    [BenchmarkCategory("native")]
    public int PlatformHmacSha256() => HMACSHA256.HashData(_key, _data, _tag);

    public void Dispose()
    {
        _umac64?.Dispose();
        _umac128?.Dispose();
        GC.SuppressFinalize(this);
    }
}
