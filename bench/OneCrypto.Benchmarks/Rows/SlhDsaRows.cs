using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Benchmarks;

/// <summary>Shared setup for the SLH-DSA rows: one key per parameter set for ours, BouncyCastle and the platform.</summary>
public abstract class SlhDsaRowBase
{
    private static readonly SecureRandom Rng = new();

    /// <summary>The parameter set, in FIPS 205 spelling.</summary>
    [Params("SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-256f", "SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-256f")]
    public string Set { get; set; } = "";

    protected SlhDsaVariant OurSet { get; private set; }

    protected SlhDsaParameters BcParameters { get; private set; } = null!;

    protected byte[] Message { get; } = RandomNumberGenerator.GetBytes(64);

    protected byte[] Signature { get; private set; } = [];

    protected byte[] PrivateKey { get; private set; } = [];

    protected byte[] PublicKey { get; private set; } = [];

    protected SlhDsaPrivateKeyParameters BcPrivate { get; private set; } = null!;

    protected SlhDsaPublicKeyParameters BcPublic { get; private set; } = null!;

    protected byte[] BcSignature { get; private set; } = [];

#pragma warning disable SYSLIB5006
    protected System.Security.Cryptography.SlhDsa? PlatformKey { get; private set; }
#pragma warning restore SYSLIB5006

    [GlobalSetup]
    public void BaseSetup()
    {
        OurSet = Set switch
        {
            "SHA2-128s" => SlhDsaVariant.Sha2128s,
            "SHA2-128f" => SlhDsaVariant.Sha2128f,
            "SHA2-192s" => SlhDsaVariant.Sha2192s,
            "SHA2-256f" => SlhDsaVariant.Sha2256f,
            "SHAKE-128s" => SlhDsaVariant.Shake128s,
            "SHAKE-128f" => SlhDsaVariant.Shake128f,
            "SHAKE-192s" => SlhDsaVariant.Shake192s,
            _ => SlhDsaVariant.Shake256f,
        };
        BcParameters = OurSet switch
        {
            SlhDsaVariant.Sha2128s => SlhDsaParameters.slh_dsa_sha2_128s,
            SlhDsaVariant.Sha2128f => SlhDsaParameters.slh_dsa_sha2_128f,
            SlhDsaVariant.Sha2192s => SlhDsaParameters.slh_dsa_sha2_192s,
            SlhDsaVariant.Sha2256f => SlhDsaParameters.slh_dsa_sha2_256f,
            SlhDsaVariant.Shake128s => SlhDsaParameters.slh_dsa_shake_128s,
            SlhDsaVariant.Shake128f => SlhDsaParameters.slh_dsa_shake_128f,
            SlhDsaVariant.Shake192s => SlhDsaParameters.slh_dsa_shake_192s,
            _ => SlhDsaParameters.slh_dsa_shake_256f,
        };
        using SlhDsaPrivateKey key = SlhDsaPrivateKey.Generate(OurSet);
        PrivateKey = new byte[SlhDsaScheme.GetPrivateKeySize(OurSet)];
        key.ExportPrivateKey(PrivateKey);
        PublicKey = key.PublicKey.ToArray();
        Signature = new byte[SlhDsaScheme.GetSignatureSize(OurSet)];
        SlhDsaScheme.TrySign(OurSet, PrivateKey, Message, default, Signature, out _);

        var gen = new SlhDsaKeyPairGenerator();
        gen.Init(new SlhDsaKeyGenerationParameters(Rng, BcParameters));
        AsymmetricCipherKeyPair pair = gen.GenerateKeyPair();
        BcPrivate = (SlhDsaPrivateKeyParameters)pair.Private;
        BcPublic = (SlhDsaPublicKeyParameters)pair.Public;
        BcSignature = BcSign();
#pragma warning disable SYSLIB5006 // The platform's SLH-DSA is experimental; it is only a comparator here.
        if (System.Security.Cryptography.SlhDsa.IsSupported)
        {
            PlatformKey = System.Security.Cryptography.SlhDsa.ImportSlhDsaPrivateKey(PlatformAlgorithm(OurSet), PrivateKey);
        }
#pragma warning restore SYSLIB5006
    }

#pragma warning disable SYSLIB5006
    private static System.Security.Cryptography.SlhDsaAlgorithm PlatformAlgorithm(SlhDsaVariant s) => s switch
    {
        SlhDsaVariant.Sha2128s => System.Security.Cryptography.SlhDsaAlgorithm.SlhDsaSha2_128s,
        SlhDsaVariant.Sha2128f => System.Security.Cryptography.SlhDsaAlgorithm.SlhDsaSha2_128f,
        SlhDsaVariant.Sha2192s => System.Security.Cryptography.SlhDsaAlgorithm.SlhDsaSha2_192s,
        SlhDsaVariant.Sha2256f => System.Security.Cryptography.SlhDsaAlgorithm.SlhDsaSha2_256f,
        SlhDsaVariant.Shake128s => System.Security.Cryptography.SlhDsaAlgorithm.SlhDsaShake128s,
        SlhDsaVariant.Shake128f => System.Security.Cryptography.SlhDsaAlgorithm.SlhDsaShake128f,
        SlhDsaVariant.Shake192s => System.Security.Cryptography.SlhDsaAlgorithm.SlhDsaShake192s,
        _ => System.Security.Cryptography.SlhDsaAlgorithm.SlhDsaShake256f,
    };

    /// <summary>Signs on the platform; empty when it has no SLH-DSA.</summary>
    protected byte[] PlatformSign() => PlatformKey is { } k ? k.SignData(Message) : [];

    /// <summary>Verifies on the platform; false when it has no SLH-DSA.</summary>
    protected bool PlatformVerify() => PlatformKey is { } k && k.VerifyData(Message, Signature);
#pragma warning restore SYSLIB5006

    protected byte[] BcSign()
    {
        var signer = new SlhDsaSigner(BcParameters, false);
        signer.Init(true, new ParametersWithRandom(BcPrivate, Rng));
        signer.BlockUpdate(Message, 0, Message.Length);
        return signer.GenerateSignature();
    }

    protected bool BcVerify()
    {
        var signer = new SlhDsaSigner(BcParameters, false);
        signer.Init(false, BcPublic);
        signer.BlockUpdate(Message, 0, Message.Length);
        return signer.VerifySignature(BcSignature);
    }
}

/// <summary>SLH-DSA key generation from random seeds.</summary>
[BenchmarkCategory("slh-dsa-keygen")]
public class SlhDsaKeyGenRows : SlhDsaRowBase
{
    private readonly byte[] _seed = RandomNumberGenerator.GetBytes(96);
    private readonly byte[] _pub = new byte[64];
    private readonly SecureRandom _rng = new();

    [Benchmark]
    public byte[] Ours()
    {
        SlhDsaScheme.DerivePublicKey(OurSet, _seed.AsSpan(0, SlhDsaScheme.GetSeedSize(OurSet)), _pub.AsSpan(0, SlhDsaScheme.GetPublicKeySize(OurSet)));
        return _pub;
    }

    [Benchmark]
    public AsymmetricCipherKeyPair BouncyCastle()
    {
        var gen = new SlhDsaKeyPairGenerator();
        gen.Init(new SlhDsaKeyGenerationParameters(_rng, BcParameters));
        return gen.GenerateKeyPair();
    }
}

/// <summary>SLH-DSA signing of a 64-byte message, hedged in both libraries.</summary>
[BenchmarkCategory("slh-dsa-sign")]
public class SlhDsaSignRows : SlhDsaRowBase
{
    [Benchmark]
    public int Ours()
    {
        SlhDsaScheme.TrySign(OurSet, PrivateKey, Message, default, Signature, out int n);
        return n;
    }

    [Benchmark]
    public byte[] BouncyCastle() => BcSign();

    [Benchmark]
    [BenchmarkCategory("native")]
    public byte[] Platform() => PlatformSign();
}

/// <summary>SLH-DSA verification of a 64-byte message.</summary>
[BenchmarkCategory("slh-dsa-verify")]
public class SlhDsaVerifyRows : SlhDsaRowBase
{
    [Benchmark]
    public bool Ours() => SlhDsaScheme.Verify(OurSet, PublicKey, Message, default, Signature);

    [Benchmark]
    public bool BouncyCastle() => BcVerify();

    [Benchmark]
    [BenchmarkCategory("native")]
    public bool Platform() => PlatformVerify();
}
