namespace RecursiveAI.OneCrypto.Primitives.Internal;

/// <summary>The numeric parameters of one SLH-DSA parameter set (FIPS 205 section 11, Table 2) and the sizes derived from them.</summary>
internal sealed class SlhParams
{
    /// <summary>The Winternitz parameter w = 16, so each digit is lg w = 4 bits (FIPS 205 section 5).</summary>
    public const int LgW = 4;

    /// <summary>len2 is 3 for every standardised set (FIPS 205 Algorithm 1).</summary>
    public const int Len2 = 3;

    /// <summary>The largest len = 2n + 3 over all sets (n = 32).</summary>
    public const int MaxLen = 67;

    /// <summary>The largest n.</summary>
    public const int MaxN = 32;

    private SlhParams(SlhDsaVariant set, string name, bool shake, int n, int h, int d, int a, int k)
    {
        Set = set;
        Name = name;
        Shake = shake;
        N = n;
        H = h;
        D = d;
        HPrime = h / d;
        A = a;
        K = k;
        Len = 2 * n + Len2;
        ForsMdBytes = (k * a + 7) / 8;
        TreeBytes = (h - HPrime + 7) / 8;
        LeafBytes = (HPrime + 7) / 8;
        M = ForsMdBytes + TreeBytes + LeafBytes;
        TreeBits = h - HPrime;
        XmssSigSize = (Len + HPrime) * n;
        ForsSigSize = k * (1 + a) * n;
        SignatureSize = n + ForsSigSize + D * XmssSigSize;
    }

    public SlhDsaVariant Set { get; }

    public string Name { get; }

    /// <summary>True for the SHAKE256 instantiation (section 11.1), false for SHA-2 (section 11.2).</summary>
    public bool Shake { get; }

    public int N { get; }

    public int H { get; }

    public int D { get; }

    public int HPrime { get; }

    public int A { get; }

    public int K { get; }

    public int Len { get; }

    /// <summary>The number of digest bytes H_msg produces: the FORS message, the tree index and the leaf index.</summary>
    public int M { get; }

    public int ForsMdBytes { get; }

    public int TreeBytes { get; }

    public int LeafBytes { get; }

    public int TreeBits { get; }

    public int XmssSigSize { get; }

    public int ForsSigSize { get; }

    public int SignatureSize { get; }

    public int PublicKeySize => 2 * N;

    /// <summary>SK.seed || SK.prf || PK.seed || PK.root.</summary>
    public int PrivateKeySize => 4 * N;

    /// <summary>SK.seed || SK.prf || PK.seed, the input of key generation (Algorithm 21).</summary>
    public int SeedSize => 3 * N;

    /// <summary>The SHA-2 instantiation uses SHA-512 for H and T_l when the security category is 3 or 5 (n above 16), section 11.2.2.</summary>
    public bool Sha512ForHAndT => N > 16;

    private static readonly SlhParams[] Table =
    [
        new(SlhDsaVariant.Sha2128s, "SLH-DSA-SHA2-128s", false, 16, 63, 7, 12, 14),
        new(SlhDsaVariant.Sha2128f, "SLH-DSA-SHA2-128f", false, 16, 66, 22, 6, 33),
        new(SlhDsaVariant.Sha2192s, "SLH-DSA-SHA2-192s", false, 24, 63, 7, 14, 17),
        new(SlhDsaVariant.Sha2192f, "SLH-DSA-SHA2-192f", false, 24, 66, 22, 8, 33),
        new(SlhDsaVariant.Sha2256s, "SLH-DSA-SHA2-256s", false, 32, 64, 8, 14, 22),
        new(SlhDsaVariant.Sha2256f, "SLH-DSA-SHA2-256f", false, 32, 68, 17, 9, 35),
        new(SlhDsaVariant.Shake128s, "SLH-DSA-SHAKE-128s", true, 16, 63, 7, 12, 14),
        new(SlhDsaVariant.Shake128f, "SLH-DSA-SHAKE-128f", true, 16, 66, 22, 6, 33),
        new(SlhDsaVariant.Shake192s, "SLH-DSA-SHAKE-192s", true, 24, 63, 7, 14, 17),
        new(SlhDsaVariant.Shake192f, "SLH-DSA-SHAKE-192f", true, 24, 66, 22, 8, 33),
        new(SlhDsaVariant.Shake256s, "SLH-DSA-SHAKE-256s", true, 32, 64, 8, 14, 22),
        new(SlhDsaVariant.Shake256f, "SLH-DSA-SHAKE-256f", true, 32, 68, 17, 9, 35),
    ];

    /// <summary>Looks a set up; null if the value is not one of the twelve.</summary>
    public static SlhParams? TryGet(SlhDsaVariant set)
    {
        int i = (int)set;
        return (uint)i < (uint)Table.Length ? Table[i] : null;
    }

    public static SlhParams Get(SlhDsaVariant set) =>
        TryGet(set) ?? throw new ArgumentOutOfRangeException(nameof(set), "Not an SLH-DSA parameter set.");
}
