#pragma warning disable SYSLIB5006 // The platform's ML-KEM is experimental; it is a reported (native-backed) comparator only.
using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Benchmarks;

// ML-KEM key generation, encapsulation and decapsulation per parameter set. Ours works on spans and a seed, so it allocates nothing;
// the managed comparator is BouncyCastle; the platform's own ML-KEM (OpenSSL or CNG underneath) is reported as native-backed where the
// machine has it. All three do the same work: a fresh key pair from random bytes, an encapsulation to a given key, a decapsulation of
// a valid ciphertext with a given key.

/// <summary>Shared setup for the ML-KEM rows.</summary>
public abstract class MlKemRowBase
{
    /// <summary>The parameter set: 512, 768 or 1024.</summary>
    [Params(512, 768, 1024)]
    public int Size { get; set; }

    protected MlKemSet Set => (MlKemSet)Size;

    protected MLKemParameters BcParameters => Size switch
    {
        512 => MLKemParameters.ml_kem_512,
        768 => MLKemParameters.ml_kem_768,
        _ => MLKemParameters.ml_kem_1024,
    };

    protected MLKemAlgorithm Platform => Size switch
    {
        512 => MLKemAlgorithm.MLKem512,
        768 => MLKemAlgorithm.MLKem768,
        _ => MLKemAlgorithm.MLKem1024,
    };
}

/// <summary>Key generation.</summary>
[BenchmarkCategory("ml-kem")]
public class MlKemKeyGenRows : MlKemRowBase
{
    private readonly byte[] _seed = RandomNumberGenerator.GetBytes(64);
    private byte[] _ek = [];
    private byte[] _dk = [];
    private MLKemKeyPairGenerator _bc = null!;

    [GlobalSetup]
    public void Setup()
    {
        _ek = new byte[MlKemFips203.EncapsulationKeySize(Set)];
        _dk = new byte[MlKemFips203.DecapsulationKeySize(Set)];
        _bc = new MLKemKeyPairGenerator();
        _bc.Init(new MLKemKeyGenerationParameters(new SecureRandom(), BcParameters));
    }

    [Benchmark]
    public bool Ours() => MlKemFips203.TryDeriveKeyPair(Set, _seed, _ek, _dk);

    [Benchmark]
    public object BouncyCastle() => _bc.GenerateKeyPair();

    [Benchmark]
    [BenchmarkCategory("native")]
    public int PlatformMlKem()
    {
        if (!MLKem.IsSupported)
        {
            return 0;
        }

        using MLKem k = MLKem.GenerateKey(Platform);
        return k.ExportEncapsulationKey().Length;
    }
}

/// <summary>Encapsulation to a given key.</summary>
[BenchmarkCategory("ml-kem")]
public class MlKemEncapsRows : MlKemRowBase
{
    private byte[] _ek = [];
    private byte[] _ct = [];
    private readonly byte[] _ss = new byte[32];
    private Org.BouncyCastle.Crypto.AsymmetricKeyParameter _bcPublic = null!;
    private Org.BouncyCastle.Crypto.IKemEncapsulator _bcEnc = null!;
    private byte[] _bcCt = [];
    private byte[] _bcSs = [];
    private MLKem? _platform;
    private readonly byte[] _platformCt = new byte[1568];
    private readonly byte[] _platformSs = new byte[32];

    [GlobalSetup]
    public void Setup()
    {
        using var key = MlKemDecapsulationKey.Generate(Set);
        _ek = key.EncapsulationKey.ToArray();
        _ct = new byte[MlKemFips203.CiphertextSize(Set)];
        var gen = new MLKemKeyPairGenerator();
        gen.Init(new MLKemKeyGenerationParameters(new SecureRandom(), BcParameters));
        _bcPublic = gen.GenerateKeyPair().Public;
        _bcEnc = KemUtilities.GetEncapsulator("ML-KEM-" + Size);
        _bcEnc.Init(_bcPublic);
        _bcCt = new byte[_bcEnc.EncapsulationLength];
        _bcSs = new byte[_bcEnc.SecretLength];
        _platform = MLKem.IsSupported ? MLKem.ImportEncapsulationKey(Platform, _ek) : null;
    }

    [GlobalCleanup]
    public void Cleanup() => _platform?.Dispose();

    [Benchmark]
    public bool Ours() => MlKemFips203.TryEncapsulate(_ek, _ct, _ss);

    [Benchmark]
    public byte[] BouncyCastle()
    {
        _bcEnc.Encapsulate(_bcCt, 0, _bcCt.Length, _bcSs, 0, _bcSs.Length);
        return _bcSs;
    }

    [Benchmark]
    [BenchmarkCategory("native")]
    public int PlatformMlKem()
    {
        if (_platform is null)
        {
            return 0;
        }

        _platform.Encapsulate(_platformCt.AsSpan(0, MlKemFips203.CiphertextSize(Set)), _platformSs);
        return _platformSs[0];
    }
}

/// <summary>Decapsulation of a valid ciphertext.</summary>
[BenchmarkCategory("ml-kem")]
public class MlKemDecapsRows : MlKemRowBase
{
    private MlKemDecapsulationKey _key = null!;
    private byte[] _ct = [];
    private readonly byte[] _ss = new byte[32];
    private Org.BouncyCastle.Crypto.IKemDecapsulator _bcDec = null!;
    private byte[] _bcSs = [];
    private byte[] _bcCt = [];
    private MLKem? _platform;
    private readonly byte[] _platformSs = new byte[32];

    [GlobalSetup]
    public void Setup()
    {
        byte[] seed = RandomNumberGenerator.GetBytes(64);
        _key = MlKemDecapsulationKey.FromSeed(Set, seed);
        _ct = new byte[MlKemFips203.CiphertextSize(Set)];
        _key.EncapsulationKey.TryEncapsulate(_ct, _ss);
        var gen = new MLKemKeyPairGenerator();
        gen.Init(new MLKemKeyGenerationParameters(new SecureRandom(), BcParameters));
        var pair = gen.GenerateKeyPair();
        var enc = KemUtilities.GetEncapsulator("ML-KEM-" + Size);
        enc.Init(pair.Public);
        _bcCt = new byte[enc.EncapsulationLength];
        enc.Encapsulate(_bcCt, 0, _bcCt.Length, new byte[enc.SecretLength], 0, enc.SecretLength);
        _bcDec = KemUtilities.GetDecapsulator("ML-KEM-" + Size);
        _bcDec.Init(pair.Private);
        _bcSs = new byte[_bcDec.SecretLength];
        _platform = MLKem.IsSupported ? MLKem.ImportPrivateSeed(Platform, seed) : null;
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _key.Dispose();
        _platform?.Dispose();
    }

    [Benchmark]
    public bool Ours() => _key.TryDecapsulate(_ct, _ss);

    [Benchmark]
    public byte[] BouncyCastle()
    {
        _bcDec.Decapsulate(_bcCt, 0, _bcCt.Length, _bcSs, 0, _bcSs.Length);
        return _bcSs;
    }

    [Benchmark]
    [BenchmarkCategory("native")]
    public int PlatformMlKem()
    {
        if (_platform is null)
        {
            return 0;
        }

        _platform.Decapsulate(_ct, _platformSs);
        return _platformSs[0];
    }
}
