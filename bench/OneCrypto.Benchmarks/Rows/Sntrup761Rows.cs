using BenchmarkDotNet.Attributes;
using Org.BouncyCastle.Pqc.Crypto.NtruPrime;
using Org.BouncyCastle.Security;
using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Benchmarks;

// sntrup761 key generation, encapsulation and decapsulation against BouncyCastle: a fresh key pair from random bytes, an encapsulation
// to a given public key, a decapsulation of a valid ciphertext with a given key. Ours works on spans and allocates nothing.

/// <summary>Key generation.</summary>
[BenchmarkCategory("sntrup761")]
public class Sntrup761KeyGenRows
{
    private readonly byte[] _publicKey = new byte[Sntrup761.PublicKeySize];
    private readonly byte[] _secretKey = new byte[Sntrup761.SecretKeySize];
    private SNtruPrimeKeyPairGenerator _bc = null!;

    [GlobalSetup]
    public void Setup()
    {
        _bc = new SNtruPrimeKeyPairGenerator();
        _bc.Init(new SNtruPrimeKeyGenerationParameters(new SecureRandom(), SNtruPrimeParameters.sntrup761));
    }

    [Benchmark]
    public bool Ours() => Sntrup761.TryGenerateKeyPair(_publicKey, _secretKey);

    [Benchmark]
    public object BouncyCastle() => _bc.GenerateKeyPair();
}

/// <summary>Encapsulation.</summary>
[BenchmarkCategory("sntrup761")]
public class Sntrup761EncapsRows
{
    private readonly byte[] _ciphertext = new byte[Sntrup761.CiphertextSize];
    private readonly byte[] _secret = new byte[Sntrup761.SharedSecretSize];
    private readonly byte[] _publicKey = new byte[Sntrup761.PublicKeySize];
    private SNtruPrimeKemGenerator _bc = null!;
    private SNtruPrimePublicKeyParameters _bcPublic = null!;

    [GlobalSetup]
    public void Setup()
    {
        Sntrup761.TryGenerateKeyPair(_publicKey, new byte[Sntrup761.SecretKeySize]);
        var generator = new SNtruPrimeKeyPairGenerator();
        generator.Init(new SNtruPrimeKeyGenerationParameters(new SecureRandom(), SNtruPrimeParameters.sntrup761));
        _bcPublic = (SNtruPrimePublicKeyParameters)generator.GenerateKeyPair().Public;
        _bc = new SNtruPrimeKemGenerator(new SecureRandom());
    }

    [Benchmark]
    public bool Ours() => Sntrup761.TryEncapsulate(_publicKey, _ciphertext, _secret);

    [Benchmark]
    public object BouncyCastle() => _bc.GenerateEncapsulated(_bcPublic);
}

/// <summary>Decapsulation of a valid ciphertext.</summary>
[BenchmarkCategory("sntrup761")]
public class Sntrup761DecapsRows
{
    private readonly byte[] _ciphertext = new byte[Sntrup761.CiphertextSize];
    private readonly byte[] _secret = new byte[Sntrup761.SharedSecretSize];
    private Sntrup761DecapsulationKey _key = null!;
    private SNtruPrimeKemExtractor _bc = null!;
    private byte[] _bcCiphertext = [];

    [GlobalSetup]
    public void Setup()
    {
        _key = Sntrup761DecapsulationKey.Generate();
        _key.EncapsulationKey.TryEncapsulate(_ciphertext, _secret);
        var generator = new SNtruPrimeKeyPairGenerator();
        generator.Init(new SNtruPrimeKeyGenerationParameters(new SecureRandom(), SNtruPrimeParameters.sntrup761));
        var pair = generator.GenerateKeyPair();
        var encapsulated = new SNtruPrimeKemGenerator(new SecureRandom()).GenerateEncapsulated((SNtruPrimePublicKeyParameters)pair.Public);
        _bcCiphertext = encapsulated.GetEncapsulation();
        _bc = new SNtruPrimeKemExtractor((SNtruPrimePrivateKeyParameters)pair.Private);
    }

    [GlobalCleanup]
    public void Cleanup() => _key.Dispose();

    [Benchmark]
    public bool Ours() => _key.TryDecapsulate(_ciphertext, _secret);

    [Benchmark]
    public byte[] BouncyCastle() => _bc.ExtractSecret(_bcCiphertext);
}
