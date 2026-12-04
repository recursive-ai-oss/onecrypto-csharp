namespace RecursiveAI.OneCrypto.Primitives.Internal;

/// <summary>The parameters of one ML-DSA set (FIPS 204, Table 1) and the sizes derived from them.</summary>
internal sealed class MlDsaParameters
{
    /// <summary>The prime modulus q = 2^23 - 2^13 + 1.</summary>
    public const int Q = 8380417;

    /// <summary>The number of coefficients of a ring element.</summary>
    public const int N = 256;

    /// <summary>The number of dropped bits of t (FIPS 204, Table 1: d).</summary>
    public const int D = 13;

    /// <summary>The size in bytes of the seeds rho, K and xi, and of the signing randomness.</summary>
    public const int SeedSize = 32;

    /// <summary>The size in bytes of the public-key hash tr and of the message representative mu.</summary>
    public const int TrSize = 64;

    private MlDsaParameters(string name, int k, int l, int eta, int tau, int gamma1Bits, int gamma2Divisor, int omega, int lambda)
    {
        Name = name;
        K = k;
        L = l;
        Eta = eta;
        Tau = tau;
        Beta = tau * eta;
        Gamma1Bits = gamma1Bits + 1;
        Gamma1 = 1 << gamma1Bits;
        Gamma2 = (Q - 1) / gamma2Divisor;
        Omega = omega;
        CTildeSize = lambda / 4;
        EtaBits = eta == 2 ? 3 : 4;
        W1Bits = gamma2Divisor == 88 ? 6 : 4;
        PublicKeySize = 32 + (32 * 10 * k);
        SecretKeySize = 32 + 32 + TrSize + (32 * EtaBits * (k + l)) + (32 * D * k);
        SignatureSize = CTildeSize + (32 * Gamma1Bits * l) + omega + k;
    }

    public string Name { get; }

    public int K { get; }

    public int L { get; }

    public int Eta { get; }

    public int Tau { get; }

    public int Beta { get; }

    /// <summary>The bit length of gamma1 - 1 plus one: the width of a packed mask or z coefficient (18 or 20).</summary>
    public int Gamma1Bits { get; }

    public int Gamma1 { get; }

    public int Gamma2 { get; }

    public int Omega { get; }

    /// <summary>The length in bytes of the commitment hash c-tilde, lambda / 4.</summary>
    public int CTildeSize { get; }

    /// <summary>The width in bits of a packed secret coefficient (3 for eta 2, 4 for eta 4).</summary>
    public int EtaBits { get; }

    /// <summary>The width in bits of a packed w1 coefficient.</summary>
    public int W1Bits { get; }

    public int PublicKeySize { get; }

    public int SecretKeySize { get; }

    public int SignatureSize { get; }

    public static MlDsaParameters MlDsa44 { get; } = new("ML-DSA-44", 4, 4, 2, 39, 17, 88, 80, 128);

    public static MlDsaParameters MlDsa65 { get; } = new("ML-DSA-65", 6, 5, 4, 49, 19, 32, 55, 192);

    public static MlDsaParameters MlDsa87 { get; } = new("ML-DSA-87", 8, 7, 2, 60, 19, 32, 75, 256);

    /// <summary>The m of HighBits: (q - 1) / (2 gamma2), 44 or 16.</summary>
    public int HighBitsModulus => (Q - 1) / (2 * Gamma2);
}
