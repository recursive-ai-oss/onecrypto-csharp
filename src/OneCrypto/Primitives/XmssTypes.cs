namespace RecursiveAI.OneCrypto.Primitives;

/// <summary>
/// XMSS parameter sets by their registered code: RFC 8391 section 5.3 (codes 1 to 12) and NIST SP 800-208 section 5 (codes 13 to 21). The name
/// gives the hash, the tree height h and the output size n in bits. SP 800-208 approves the SHA-256 sets, the SHA-256/192 sets (<c>Sha2*N192</c>) and the
/// SHAKE256 sets with 256- and 192-bit output (<c>Shake256*N256</c>, <c>Shake256*N192</c>); the sets with SHA-512, SHAKE128 or SHAKE256 with 512-bit output are
/// RFC 8391 sets that SP 800-208 does not approve.
/// </summary>
public enum XmssType : uint
{
    /// <summary>XMSS-SHA2_10_256 (code 1).</summary>
    Sha2H10N256 = 1,

    /// <summary>XMSS-SHA2_16_256 (code 2).</summary>
    Sha2H16N256 = 2,

    /// <summary>XMSS-SHA2_20_256 (code 3).</summary>
    Sha2H20N256 = 3,

    /// <summary>XMSS-SHA2_10_512 (code 4).</summary>
    Sha2H10N512 = 4,

    /// <summary>XMSS-SHA2_16_512 (code 5).</summary>
    Sha2H16N512 = 5,

    /// <summary>XMSS-SHA2_20_512 (code 6).</summary>
    Sha2H20N512 = 6,

    /// <summary>XMSS-SHAKE_10_256 (code 7).</summary>
    Shake128H10N256 = 7,

    /// <summary>XMSS-SHAKE_16_256 (code 8).</summary>
    Shake128H16N256 = 8,

    /// <summary>XMSS-SHAKE_20_256 (code 9).</summary>
    Shake128H20N256 = 9,

    /// <summary>XMSS-SHAKE_10_512 (code 10).</summary>
    Shake256H10N512 = 10,

    /// <summary>XMSS-SHAKE_16_512 (code 11).</summary>
    Shake256H16N512 = 11,

    /// <summary>XMSS-SHAKE_20_512 (code 12).</summary>
    Shake256H20N512 = 12,

    /// <summary>XMSS-SHA2_10_192 (code 13).</summary>
    Sha2H10N192 = 13,

    /// <summary>XMSS-SHA2_16_192 (code 14).</summary>
    Sha2H16N192 = 14,

    /// <summary>XMSS-SHA2_20_192 (code 15).</summary>
    Sha2H20N192 = 15,

    /// <summary>XMSS-SHAKE256_10_256 (code 16).</summary>
    Shake256H10N256 = 16,

    /// <summary>XMSS-SHAKE256_16_256 (code 17).</summary>
    Shake256H16N256 = 17,

    /// <summary>XMSS-SHAKE256_20_256 (code 18).</summary>
    Shake256H20N256 = 18,

    /// <summary>XMSS-SHAKE256_10_192 (code 19).</summary>
    Shake256H10N192 = 19,

    /// <summary>XMSS-SHAKE256_16_192 (code 20).</summary>
    Shake256H16N192 = 20,

    /// <summary>XMSS-SHAKE256_20_192 (code 21).</summary>
    Shake256H20N192 = 21,
}

/// <summary>
/// XMSS^MT parameter sets by their registered code: RFC 8391 section 5.4 (codes 1 to 32) and NIST SP 800-208 section 5 (codes 33 to 56). The name gives
/// the hash, the total height h, the number of layers d and the output size n in bits. Which sets SP 800-208 approves is as for <see cref="XmssType"/>.
/// </summary>
public enum XmssMtType : uint
{
    /// <summary>XMSSMT-SHA2_20/2_256 (code 1).</summary>
    Sha2H20D2N256 = 1,

    /// <summary>XMSSMT-SHA2_20/4_256 (code 2).</summary>
    Sha2H20D4N256 = 2,

    /// <summary>XMSSMT-SHA2_40/2_256 (code 3).</summary>
    Sha2H40D2N256 = 3,

    /// <summary>XMSSMT-SHA2_40/4_256 (code 4).</summary>
    Sha2H40D4N256 = 4,

    /// <summary>XMSSMT-SHA2_40/8_256 (code 5).</summary>
    Sha2H40D8N256 = 5,

    /// <summary>XMSSMT-SHA2_60/3_256 (code 6).</summary>
    Sha2H60D3N256 = 6,

    /// <summary>XMSSMT-SHA2_60/6_256 (code 7).</summary>
    Sha2H60D6N256 = 7,

    /// <summary>XMSSMT-SHA2_60/12_256 (code 8).</summary>
    Sha2H60D12N256 = 8,

    /// <summary>XMSSMT-SHA2_20/2_512 (code 9).</summary>
    Sha2H20D2N512 = 9,

    /// <summary>XMSSMT-SHA2_20/4_512 (code 10).</summary>
    Sha2H20D4N512 = 10,

    /// <summary>XMSSMT-SHA2_40/2_512 (code 11).</summary>
    Sha2H40D2N512 = 11,

    /// <summary>XMSSMT-SHA2_40/4_512 (code 12).</summary>
    Sha2H40D4N512 = 12,

    /// <summary>XMSSMT-SHA2_40/8_512 (code 13).</summary>
    Sha2H40D8N512 = 13,

    /// <summary>XMSSMT-SHA2_60/3_512 (code 14).</summary>
    Sha2H60D3N512 = 14,

    /// <summary>XMSSMT-SHA2_60/6_512 (code 15).</summary>
    Sha2H60D6N512 = 15,

    /// <summary>XMSSMT-SHA2_60/12_512 (code 16).</summary>
    Sha2H60D12N512 = 16,

    /// <summary>XMSSMT-SHAKE_20/2_256 (code 17).</summary>
    Shake128H20D2N256 = 17,

    /// <summary>XMSSMT-SHAKE_20/4_256 (code 18).</summary>
    Shake128H20D4N256 = 18,

    /// <summary>XMSSMT-SHAKE_40/2_256 (code 19).</summary>
    Shake128H40D2N256 = 19,

    /// <summary>XMSSMT-SHAKE_40/4_256 (code 20).</summary>
    Shake128H40D4N256 = 20,

    /// <summary>XMSSMT-SHAKE_40/8_256 (code 21).</summary>
    Shake128H40D8N256 = 21,

    /// <summary>XMSSMT-SHAKE_60/3_256 (code 22).</summary>
    Shake128H60D3N256 = 22,

    /// <summary>XMSSMT-SHAKE_60/6_256 (code 23).</summary>
    Shake128H60D6N256 = 23,

    /// <summary>XMSSMT-SHAKE_60/12_256 (code 24).</summary>
    Shake128H60D12N256 = 24,

    /// <summary>XMSSMT-SHAKE_20/2_512 (code 25).</summary>
    Shake256H20D2N512 = 25,

    /// <summary>XMSSMT-SHAKE_20/4_512 (code 26).</summary>
    Shake256H20D4N512 = 26,

    /// <summary>XMSSMT-SHAKE_40/2_512 (code 27).</summary>
    Shake256H40D2N512 = 27,

    /// <summary>XMSSMT-SHAKE_40/4_512 (code 28).</summary>
    Shake256H40D4N512 = 28,

    /// <summary>XMSSMT-SHAKE_40/8_512 (code 29).</summary>
    Shake256H40D8N512 = 29,

    /// <summary>XMSSMT-SHAKE_60/3_512 (code 30).</summary>
    Shake256H60D3N512 = 30,

    /// <summary>XMSSMT-SHAKE_60/6_512 (code 31).</summary>
    Shake256H60D6N512 = 31,

    /// <summary>XMSSMT-SHAKE_60/12_512 (code 32).</summary>
    Shake256H60D12N512 = 32,

    /// <summary>XMSSMT-SHA2_20/2_192 (code 33).</summary>
    Sha2H20D2N192 = 33,

    /// <summary>XMSSMT-SHA2_20/4_192 (code 34).</summary>
    Sha2H20D4N192 = 34,

    /// <summary>XMSSMT-SHA2_40/2_192 (code 35).</summary>
    Sha2H40D2N192 = 35,

    /// <summary>XMSSMT-SHA2_40/4_192 (code 36).</summary>
    Sha2H40D4N192 = 36,

    /// <summary>XMSSMT-SHA2_40/8_192 (code 37).</summary>
    Sha2H40D8N192 = 37,

    /// <summary>XMSSMT-SHA2_60/3_192 (code 38).</summary>
    Sha2H60D3N192 = 38,

    /// <summary>XMSSMT-SHA2_60/6_192 (code 39).</summary>
    Sha2H60D6N192 = 39,

    /// <summary>XMSSMT-SHA2_60/12_192 (code 40).</summary>
    Sha2H60D12N192 = 40,

    /// <summary>XMSSMT-SHAKE256_20/2_256 (code 41).</summary>
    Shake256H20D2N256 = 41,

    /// <summary>XMSSMT-SHAKE256_20/4_256 (code 42).</summary>
    Shake256H20D4N256 = 42,

    /// <summary>XMSSMT-SHAKE256_40/2_256 (code 43).</summary>
    Shake256H40D2N256 = 43,

    /// <summary>XMSSMT-SHAKE256_40/4_256 (code 44).</summary>
    Shake256H40D4N256 = 44,

    /// <summary>XMSSMT-SHAKE256_40/8_256 (code 45).</summary>
    Shake256H40D8N256 = 45,

    /// <summary>XMSSMT-SHAKE256_60/3_256 (code 46).</summary>
    Shake256H60D3N256 = 46,

    /// <summary>XMSSMT-SHAKE256_60/6_256 (code 47).</summary>
    Shake256H60D6N256 = 47,

    /// <summary>XMSSMT-SHAKE256_60/12_256 (code 48).</summary>
    Shake256H60D12N256 = 48,

    /// <summary>XMSSMT-SHAKE256_20/2_192 (code 49).</summary>
    Shake256H20D2N192 = 49,

    /// <summary>XMSSMT-SHAKE256_20/4_192 (code 50).</summary>
    Shake256H20D4N192 = 50,

    /// <summary>XMSSMT-SHAKE256_40/2_192 (code 51).</summary>
    Shake256H40D2N192 = 51,

    /// <summary>XMSSMT-SHAKE256_40/4_192 (code 52).</summary>
    Shake256H40D4N192 = 52,

    /// <summary>XMSSMT-SHAKE256_40/8_192 (code 53).</summary>
    Shake256H40D8N192 = 53,

    /// <summary>XMSSMT-SHAKE256_60/3_192 (code 54).</summary>
    Shake256H60D3N192 = 54,

    /// <summary>XMSSMT-SHAKE256_60/6_192 (code 55).</summary>
    Shake256H60D6N192 = 55,

    /// <summary>XMSSMT-SHAKE256_60/12_192 (code 56).</summary>
    Shake256H60D12N192 = 56,
}
