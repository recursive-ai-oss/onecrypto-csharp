using System.Security.Cryptography;
using System.Text.Json;
using BenchmarkDotNet.Attributes;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Benchmarks;

// ML-DSA key generation, signing and verification. Ours is the library's managed implementation; the managed comparator is
// BouncyCastle; the platform's own ML-DSA is reported where the machine has it (native-backed, not gating). Signing time is a random
// variable (the number of attempts), so the sign rows time every message of the published ML-DSA benchmark sets (deterministic, empty
// context, a key derived from the all-zero seed), whose rejection counts follow the true distribution, and report the time per
// signature. Both sides sign with the same expanded key and the same messages.

/// <summary>The three parameter sets, shared by the rows.</summary>
public static class MlDsaBenchSets
{
    /// <summary>The platform's parameter set (experimental in the platform API).</summary>
#pragma warning disable SYSLIB5006 // the platform type is experimental; it is used here only as a reported comparator
    public static MLDsaAlgorithm Platform(string name) => name switch { "44" => MLDsaAlgorithm.MLDsa44, "65" => MLDsaAlgorithm.MLDsa65, _ => MLDsaAlgorithm.MLDsa87 };
#pragma warning restore SYSLIB5006

    /// <summary>Parameter-set name as used by BouncyCastle's and our API.</summary>
    public static MlDsaParameterSet Ours(string name) => name switch { "44" => MlDsaParameterSet.MlDsa44, "65" => MlDsaParameterSet.MlDsa65, _ => MlDsaParameterSet.MlDsa87 };

    /// <summary>The comparator's parameter set.</summary>
    public static MLDsaParameters Bc(string name) => name switch { "44" => MLDsaParameters.ml_dsa_44, "65" => MLDsaParameters.ml_dsa_65, _ => MLDsaParameters.ml_dsa_87 };

    /// <summary>The published benchmark messages for a set, or a random substitute when the suite is not fetched.</summary>
    public static byte[][] Messages(string name)
    {
        string root = Environment.GetEnvironmentVariable("ONECRYPTO_VECTORS")
            ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "onecrypto", "vectors");
        string path = Path.Combine(root, "CCTV-pq", "ML-DSA", "benchmark", $"ML-DSA-{name}.json");
        if (!File.Exists(path))
        {
            var rng = new Random(3);
            return [.. Enumerable.Range(0, 100).Select(_ => { byte[] b = new byte[26]; rng.NextBytes(b); return b; })];
        }

        using JsonDocument doc = JsonDocument.Parse(File.ReadAllBytes(path));
        return [.. doc.RootElement.EnumerateArray().Select(e => System.Text.Encoding.ASCII.GetBytes(e.GetString()!))];
    }
}

/// <summary>ML-DSA key generation from a seed against the comparators.</summary>
[BenchmarkCategory("ml-dsa")]
public class MlDsaKeyGenRows
{
    private byte[] _seed = [];
    private byte[] _pk = [];
    private byte[] _sk = [];
    private MLDsaKeyPairGenerator _bc = null!;

    /// <summary>The set: 44, 65 or 87.</summary>
    [Params("44", "65", "87")]
    public string Set { get; set; } = "65";

    [GlobalSetup]
    public void Setup()
    {
        MlDsaParameterSet set = MlDsaBenchSets.Ours(Set);
        _seed = new byte[32];
        _pk = new byte[MlDsaScheme.GetPublicKeySize(set)];
        _sk = new byte[MlDsaScheme.GetSecretKeySize(set)];
        _bc = new MLDsaKeyPairGenerator();
        _bc.Init(new MLDsaKeyGenerationParameters(new SecureRandom(), MlDsaBenchSets.Bc(Set)));
    }

    [Benchmark]
    public void Ours() => MlDsaScheme.DeriveKeyPair(MlDsaBenchSets.Ours(Set), _seed, _pk, _sk);

    [Benchmark]
    public object BouncyCastle() => _bc.GenerateKeyPair();

    [Benchmark]
    [BenchmarkCategory("native")]
    public byte Platform()
    {
#pragma warning disable SYSLIB5006
        if (!MLDsa.IsSupported)
        {
            return 0;
        }

        using MLDsa key = MLDsa.GenerateKey(MlDsaBenchSets.Platform(Set));
        return key.ExportMLDsaPublicKey()[0];
#pragma warning restore SYSLIB5006
    }
}

/// <summary>ML-DSA signing (deterministic, empty context) of the published benchmark messages against the comparators; per signature.</summary>
[BenchmarkCategory("ml-dsa")]
public class MlDsaSignRows : IDisposable
{
    private byte[][] _messages = [];
    private byte[] _sig = [];
    private MlDsaPrivateKey _ours = null!;
    private MLDsaSigner _bc = null!;
    private MLDsaPrivateKeyParameters _bcKey = null!;
#pragma warning disable SYSLIB5006
    private MLDsa? _platform;
#pragma warning restore SYSLIB5006

    /// <summary>The set: 44, 65 or 87.</summary>
    [Params("44", "65", "87")]
    public string Set { get; set; } = "65";

    [GlobalSetup]
    public void Setup()
    {
        MlDsaParameterSet set = MlDsaBenchSets.Ours(Set);
        _messages = MlDsaBenchSets.Messages(Set);
        _sig = new byte[MlDsaScheme.GetSignatureSize(set)];
        _ours = MlDsaPrivateKey.FromSeed(set, new byte[32]);
        byte[] expanded = new byte[MlDsaScheme.GetSecretKeySize(set)];
        _ours.ExportExpanded(expanded);
        _bcKey = MLDsaPrivateKeyParameters.FromEncoding(MlDsaBenchSets.Bc(Set), expanded);
        _bc = new MLDsaSigner(MlDsaBenchSets.Bc(Set), deterministic: true);
        _bc.Init(true, _bcKey);
        _bc.BlockUpdate(_messages[0], 0, _messages[0].Length);
        byte[] theirs = _bc.GenerateSignature();
        _ours.TrySign(_messages[0], default, MlDsaScheme.DeterministicRandomness, _sig, out _);
        if (!theirs.AsSpan().SequenceEqual(_sig))
        {
            throw new InvalidOperationException("the comparator's deterministic signature differs from ours; the rows would not time the same work");
        }
    }

    [Benchmark(OperationsPerInvoke = 100)]
    public int Ours()
    {
        int n = 0;
        for (int i = 0; i < 100; i++)
        {
            _ours.TrySign(_messages[i % _messages.Length], default, MlDsaScheme.DeterministicRandomness, _sig, out int w);
            n += w;
        }

        return n;
    }

    [Benchmark(OperationsPerInvoke = 100)]
    public int BouncyCastle()
    {
        int n = 0;
        for (int i = 0; i < 100; i++)
        {
            byte[] m = _messages[i % _messages.Length];
            _bc.Init(true, _bcKey);
            _bc.BlockUpdate(m, 0, m.Length);
            n += _bc.GenerateSignature().Length;
        }

        return n;
    }

    [Benchmark(OperationsPerInvoke = 100)]
    [BenchmarkCategory("native")]
    public int Platform()
    {
#pragma warning disable SYSLIB5006
        if (!MLDsa.IsSupported)
        {
            return 0;
        }

        _platform ??= MLDsa.ImportMLDsaPrivateSeed(MlDsaBenchSets.Platform(Set), new byte[32]);
        int n = 0;
        for (int i = 0; i < 100; i++)
        {
            n += _platform.SignData(_messages[i % _messages.Length]).Length;
        }

        return n;
#pragma warning restore SYSLIB5006
    }

    public void Dispose()
    {
        _ours.Dispose();
#pragma warning disable SYSLIB5006
        _platform?.Dispose();
#pragma warning restore SYSLIB5006
        GC.SuppressFinalize(this);
    }
}

/// <summary>ML-DSA verification of a 1 KiB message against the comparators.</summary>
[BenchmarkCategory("ml-dsa")]
public class MlDsaVerifyRows
{
    private byte[] _message = [];
    private byte[] _sig = [];
    private MlDsaPublicKey _ours = null!;
    private MLDsaSigner _bc = null!;
    private MLDsaPublicKeyParameters _bcKey = null!;
#pragma warning disable SYSLIB5006
    private MLDsa? _platform;
#pragma warning restore SYSLIB5006

    /// <summary>The set: 44, 65 or 87.</summary>
    [Params("44", "65", "87")]
    public string Set { get; set; } = "65";

    [GlobalSetup]
    public void Setup()
    {
        MlDsaParameterSet set = MlDsaBenchSets.Ours(Set);
        _message = new byte[1024];
        new Random(5).NextBytes(_message);
        using MlDsaPrivateKey key = MlDsaPrivateKey.FromSeed(set, new byte[32]);
        _ours = key.PublicKey;
        _sig = new byte[MlDsaScheme.GetSignatureSize(set)];
        key.TrySign(_message, default, MlDsaScheme.DeterministicRandomness, _sig, out _);
        _bcKey = MLDsaPublicKeyParameters.FromEncoding(MlDsaBenchSets.Bc(Set), _ours.ToArray());
        _bc = new MLDsaSigner(MlDsaBenchSets.Bc(Set), deterministic: true);
    }

    [Benchmark]
    public bool Ours() => _ours.Verify(_message, default, _sig);

    [Benchmark]
    public bool BouncyCastle()
    {
        _bc.Init(false, _bcKey);
        _bc.BlockUpdate(_message, 0, _message.Length);
        return _bc.VerifySignature(_sig);
    }

    [Benchmark]
    [BenchmarkCategory("native")]
    public bool Platform()
    {
#pragma warning disable SYSLIB5006
        if (!MLDsa.IsSupported)
        {
            return false;
        }

        _platform ??= MLDsa.ImportMLDsaPublicKey(MlDsaBenchSets.Platform(Set), _ours.ToArray());
        return _platform.VerifyData(_message, _sig);
#pragma warning restore SYSLIB5006
    }
}
