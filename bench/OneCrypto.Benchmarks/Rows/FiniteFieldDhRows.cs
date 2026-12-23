using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Parameters;
using RecursiveAI.OneCrypto.Primitives;
using BcInteger = Org.BouncyCastle.Math.BigInteger;

namespace OneCrypto.Benchmarks;

// Finite-field Diffie-Hellman agreement over the RFC 3526 groups 14 to 18, with the same 512-bit private exponent on both sides.
// The comparator's arithmetic is not constant time.

/// <summary>Shared-secret computation against the comparator.</summary>
[BenchmarkCategory("ffdh")]
public class FiniteFieldDhRows : IDisposable
{
    private FiniteFieldDiffieHellman _ours = null!;
    private DHBasicAgreement _bc = null!;
    private DHPublicKeyParameters _bcPeer = null!;
    private byte[] _peer = [];
    private byte[] _secret = [];

    [Params(2048, 3072, 4096, 6144, 8192)]
    public int Bits { get; set; }

    [GlobalSetup]
    public void Setup()
    {
        FiniteFieldDhGroup group = Bits switch
        {
            2048 => FiniteFieldDhGroup.Modp2048,
            3072 => FiniteFieldDhGroup.Modp3072,
            4096 => FiniteFieldDhGroup.Modp4096,
            6144 => FiniteFieldDhGroup.Modp6144,
            _ => FiniteFieldDhGroup.Modp8192,
        };
        byte[] x = RandomNumberGenerator.GetBytes(64);
        x[0] |= 0x80;
        _ours = FiniteFieldDiffieHellman.FromPrivateExponent(group, x);
        using var other = FiniteFieldDiffieHellman.Generate(group);
        _peer = other.ExportPublicKey();
        _secret = new byte[group.Size];

        var parameters = new DHParameters(new BcInteger(1, group.ExportPrime()), new BcInteger(1, group.ExportGenerator()), null, 512);
        _bc = new DHBasicAgreement();
        _bc.Init(new DHPrivateKeyParameters(new BcInteger(1, x), parameters));
        _bcPeer = new DHPublicKeyParameters(new BcInteger(1, _peer), parameters);

        _ours.DeriveSharedSecret(_peer, _secret);
        if (!_bc.CalculateAgreement(_bcPeer).Equals(new BcInteger(1, _secret)))
        {
            throw new InvalidOperationException("The two libraries disagree on the shared secret.");
        }
    }

    [Benchmark]
    public void Ours() => _ours.DeriveSharedSecret(_peer, _secret);

    [Benchmark]
    public BcInteger BouncyCastle() => _bc.CalculateAgreement(_bcPeer);

    public void Dispose()
    {
        _ours.Dispose();
        GC.SuppressFinalize(this);
    }
}
