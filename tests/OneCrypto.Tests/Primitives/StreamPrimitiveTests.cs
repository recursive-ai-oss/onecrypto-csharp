using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Primitives.Internal;

namespace OneCrypto.Tests.Primitives;

/// <summary>Known answers and behaviour of the raw ChaCha20, Poly1305, AES-CTR and UMAC primitives.</summary>
public class StreamPrimitiveTests
{
    private static IEnumerable<string[]> Rfc8439(string kind) =>
        File.ReadLines(Path.Combine(TestFiles.TestData, "vectors", "rfc8439.txt"))
            .Select(l => l.Split(' ')).Where(f => f[0] == kind);

    private static byte[] Hex(string s) => s == "-" ? [] : Convert.FromHexString(s);

    [Fact]
    public void ChaCha20MatchesTheRfc8439BlockVectors()
    {
        foreach (string[] f in Rfc8439("block"))
        {
            using var cipher = new ChaCha20(Hex(f[1]));
            cipher.SetNonce(Hex(f[3]), ulong.Parse(f[2], System.Globalization.CultureInfo.InvariantCulture));
            byte[] stream = new byte[64];
            cipher.Transform(stream, stream);
            Assert.Equal(Hex(f[4]), stream);
        }
    }

    // draft-agl-tls-chacha20poly1305-04 section 7: the original layout, 8-byte nonce.
    [Theory]
    [InlineData("0000000000000000000000000000000000000000000000000000000000000000", "0000000000000000", "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586")]
    [InlineData("0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000", "4540f05a9f1fb296d7736e7b208e3c96eb4fe1834688d2604f450952ed432d41bbe2a0b6ea7566d2a5d1e7e20d42af2c53d792b1c43fea817e9ad275ae546963")]
    [InlineData("0000000000000000000000000000000000000000000000000000000000000000", "0000000000000001", "de9cba7bf3d69ef5e786dc63973f653a0b49e015adbff7134fcb7df137821031e85a050278a7084527214f73efc7fa5b5277062eb7a0433e445f41e3")]
    [InlineData("0000000000000000000000000000000000000000000000000000000000000000", "0100000000000000", "ef3fdfd6c61578fbf5cf35bd3dd33b8009631634d21e42ac33960bd138e50d32111e4caf237ee53ca8ad6426194a88545ddc497a0b466e7d6bbdb0041b2f586b")]
    [InlineData("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "0001020304050607", "f798a189f195e66982105ffb640bb7757f579da31602fc93ec01ac56f85ac3c134a4547b733b46413042c9440049176905d3be59ea1c53f15916155c2be8241a38008b9a26bc35941e2444177c8ade6689de95264986d95889fb60e84629c9bd9a5acb1cc118be563eb9b3a4a472f82e09a7e778492b562ef7130e88dfe031c79db9d4f7c7a899151b9a475032b63fc385245fe054e3dd5a97a5f576fe064025d3ce042c566ab2c507b138db853e3d6959660996546cc9c4a6eafdc777c040d70eaf46f76dad3979e5c5360c3317166a1c894c94a371876a94df7628fe4eaaf2ccb27d5aaae0ad7ad0f9d4b6ad3b54098746d4524d38407a6deb3ab78fab78c9")]
    public void ChaCha20MatchesTheOriginalNonceVectors(string key, string nonce, string keystream)
    {
        using var cipher = new ChaCha20(Hex(key));
        cipher.SetNonce(Hex(nonce));
        byte[] stream = new byte[keystream.Length / 2];
        cipher.Transform(stream, stream);
        Assert.Equal(Hex(keystream), stream);
    }

    // Every vectorised path against the one-block function, across lengths, seeks and the carry out of the low counter word.
    [Theory]
    [InlineData(8, 0UL)]
    [InlineData(8, 0xFFFFFFFDUL)]
    [InlineData(8, 0x1234_FFFF_FFF9UL)]
    [InlineData(12, 0UL)]
    [InlineData(12, 0xFFFFFFFFUL - 40)]
    public void ChaCha20BulkAndSplitCallsMatchSingleBlocks(int nonceSize, ulong counter)
    {
        byte[] key = RandomNumberGenerator.GetBytes(32);
        byte[] nonce = RandomNumberGenerator.GetBytes(nonceSize);
        byte[] plain = RandomNumberGenerator.GetBytes(40 * 64);
        using var cipher = new ChaCha20(key);
        byte[] expected = (byte[])plain.Clone();
        for (int block = 0; block < 40; block++)
        {
            cipher.SetNonce(nonce, counter + (ulong)block);
            cipher.Transform(expected.AsSpan(64 * block, 64), expected.AsSpan(64 * block, 64));
        }

        foreach (int length in new[] { 0, 1, 63, 64, 65, 255, 256, 257, 511, 512, 513, 767, 1024, 1025, 2111, plain.Length })
        {
            byte[] output = new byte[length];
            cipher.SetNonce(nonce, counter);
            cipher.Transform(plain.AsSpan(0, length), output);
            Assert.Equal(expected[..length], output);

            byte[] inPlace = plain[..length];
            cipher.SetNonce(nonce, counter);
            for (int at = 0, step = 1; at < length; at += step, step = (step * 3) + 1)
            {
                Span<byte> part = inPlace.AsSpan(at, Math.Min(step, length - at));
                cipher.Transform(part, part);
            }

            Assert.Equal(expected[..length], inPlace);
        }
    }

    [Fact]
    public void ChaCha20RefusesMisuse()
    {
        Assert.Throws<ArgumentException>(() => new ChaCha20(new byte[16]));
        var cipher = new ChaCha20(new byte[32]);
        byte[] data = new byte[200];
        Assert.Throws<InvalidOperationException>(() => cipher.Transform(data, data));
        Assert.Throws<ArgumentException>(() => cipher.SetNonce(new byte[16]));
        Assert.Throws<ArgumentOutOfRangeException>(() => cipher.SetNonce(new byte[12], 1UL << 32));

        // The last block of the 32-bit counter can be used, but nothing after it, and a refused call writes nothing.
        cipher.SetNonce(new byte[12], uint.MaxValue);
        Assert.Throws<InvalidOperationException>(() => cipher.Transform(data.AsSpan(0, 65), data.AsSpan(0, 65)));
        Assert.All(data, b => Assert.Equal(0, b));
        cipher.Transform(data.AsSpan(0, 10), data.AsSpan(0, 10));
        cipher.Transform(data.AsSpan(10, 54), data.AsSpan(10, 54));
        Assert.Throws<InvalidOperationException>(() => cipher.Transform(data.AsSpan(64, 1), data.AsSpan(64, 1)));
        cipher.SetNonce(new byte[8], ulong.MaxValue);
        Assert.Throws<InvalidOperationException>(() => cipher.Transform(data.AsSpan(0, 65), data.AsSpan(0, 65)));

        Assert.Throws<ArgumentException>(() => cipher.Transform(data.AsSpan(0, 10), data.AsSpan(1, 10)));
        cipher.Dispose();
        Assert.Throws<ObjectDisposedException>(() => cipher.Transform(data, data));
    }

    [Fact]
    public void Poly1305MatchesTheRfc8439Vectors()
    {
        foreach (string[] f in Rfc8439("poly1305"))
        {
            byte[] message = Hex(f[2]);
            byte[] tag = new byte[16];
            Poly1305.ComputeTag(Hex(f[1]), message, tag);
            Assert.Equal(Hex(f[3]), tag);

            using var poly = new Poly1305(Hex(f[1]));
            for (int at = 0; at < message.Length; at += 7)
            {
                poly.AppendData(message.AsSpan(at, Math.Min(7, message.Length - at)));
            }

            Assert.True(poly.VerifyTagAndReset(tag));
        }
    }

    // Carries and the final reduction are hit by extreme values far more often than by random ones.
    [Fact]
    public void Poly1305MatchesBigIntegerArithmetic()
    {
        var random = new Random(1305);
        BigInteger prime = (BigInteger.One << 130) - 5;
        for (int round = 0; round < 20000; round++)
        {
            byte[] key = Extreme(random, 32);
            byte[] message = Extreme(random, random.Next(0, 100));
            byte[] r = key[..16];
            foreach (int i in new[] { 3, 7, 11, 15 })
            {
                r[i] &= 15;
            }

            foreach (int i in new[] { 4, 8, 12 })
            {
                r[i] &= 252;
            }

            BigInteger h = 0;
            for (int at = 0; at < message.Length; at += 16)
            {
                byte[] block = [.. message.AsSpan(at, Math.Min(16, message.Length - at)), 1];
                h = (h + new BigInteger(block, isUnsigned: true)) * new BigInteger(r, isUnsigned: true) % prime;
            }

            h = (h + new BigInteger(key.AsSpan(16), isUnsigned: true)) % (BigInteger.One << 128);
            byte[] expected = new byte[16];
            h.TryWriteBytes(expected, out _, isUnsigned: true);
            byte[] tag = new byte[16];
            Poly1305.ComputeTag(key, message, tag);
            Assert.Equal(expected, tag);
        }
    }

    private static byte[] Extreme(Random random, int length)
    {
        byte[] bytes = new byte[length];
        random.NextBytes(bytes);
        int mode = random.Next(4);
        for (int i = 0; i < length; i++)
        {
            bytes[i] = mode switch { 0 => bytes[i], 1 => 0xFF, 2 => random.Next(8) == 0 ? bytes[i] : (byte)0xFF, _ => random.Next(8) == 0 ? bytes[i] : (byte)0 };
        }

        return bytes;
    }

    [Fact]
    public void Poly1305ForgetsItsKeyAfterATag()
    {
        var poly = new Poly1305();
        byte[] tag = new byte[16];
        Assert.Throws<InvalidOperationException>(() => poly.AppendData(tag));
        poly.SetKey(new byte[32]);
        poly.GetTagAndReset(tag);
        Assert.Throws<InvalidOperationException>(() => poly.GetTagAndReset(tag));
        Assert.Throws<InvalidOperationException>(() => poly.AppendData(tag));
        poly.SetKey(new byte[32]);
        tag[0] ^= 1;
        Assert.False(poly.VerifyTagAndReset(tag));
        Assert.Throws<ArgumentException>(() => poly.SetKey(new byte[16]));
        poly.Dispose();
        Assert.Throws<ObjectDisposedException>(() => poly.SetKey(new byte[32]));
    }

    // NIST SP 800-38A appendices F.5.1, F.5.3 and F.5.5.
    [Theory]
    [InlineData("2b7e151628aed2a6abf7158809cf4f3c", "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
        "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee")]
    [InlineData("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b", "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
        "1abc932417521ca24f2b0459fe7e6e0b090339ec0aa6faefd5ccc2c6f4ce8e941e36b26bd1ebc670d1bd1d665620abf74f78a7f6d29809585a97daec58c6b050")]
    [InlineData("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
        "601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c52b0930daa23de94ce87017ba2d84988ddfc9c58db67aada613c2dd08457941a6")]
    public void AesCtrMatchesSp80038A(string key, string counter, string plaintext, string ciphertext)
    {
        byte[] plain = Hex(plaintext);
        byte[] output = new byte[plain.Length];
        using var ctr = new AesCtr(Hex(key), Hex(counter));
        ctr.Transform(plain, output);
        Assert.Equal(Hex(ciphertext), output);
        ctr.SetCounter(Hex(counter));
        for (int at = 0; at < output.Length; at += 5)
        {
            Span<byte> part = output.AsSpan(at, Math.Min(5, output.Length - at));
            ctr.Transform(part, part);
        }

        Assert.Equal(plain, output);
    }

    // The increment carries through all 128 bits, and batching must not change the stream.
    [Theory]
    [InlineData("000000000000000000000000fffffffe")]
    [InlineData("0000000000000000fffffffffffffffe")]
    [InlineData("fffffffffffffffffffffffffffffffe")]
    public void AesCtrCounterIsOneBigEndianNumber(string counter)
    {
        byte[] key = RandomNumberGenerator.GetBytes(32);
        var value = new BigInteger(Hex(counter), isUnsigned: true, isBigEndian: true);
        byte[] blocks = new byte[600 * 16];
        for (int i = 0; i < 600; i++)
        {
            BigInteger next = (value + i) % (BigInteger.One << 128);
            byte[] bytes = next.ToByteArray(isUnsigned: true, isBigEndian: true);
            bytes.CopyTo(blocks, (16 * i) + 16 - bytes.Length);
        }

        using var aes = Aes.Create();
        aes.Key = key;
        byte[] expected = aes.EncryptEcb(blocks, PaddingMode.None);
        byte[] stream = new byte[blocks.Length];
        using var ctr = new AesCtr(key, Hex(counter));
        ctr.Transform(stream.AsSpan(0, 3), stream.AsSpan(0, 3));
        ctr.Transform(stream.AsSpan(3, 40), stream.AsSpan(3, 40));
        ctr.Transform(stream.AsSpan(43), stream.AsSpan(43));
        Assert.Equal(expected, stream);
    }

    // RFC 4418, appendix: key "abcdefghijklmnop", nonce "bcdefghi". The 2^25 row is the corrected one of erratum 3507.
    [Theory]
    [InlineData("", 0, "113145FB", "6E155FAD26900BE1", "32FEDB100C79AD58F07FF764")]
    [InlineData("a", 3, "3B91D102", "44B5CB542F220104", "185E4FE905CBA7BD85E4C2DC")]
    [InlineData("a", 1 << 10, "599B350B", "26BF2F5D60118BD9", "7A54ABE04AF82D60FB298C3C")]
    [InlineData("a", 1 << 15, "58DCF532", "27F8EF643B0D118D", "7B136BD911E4B734286EF2BE")]
    [InlineData("a", 1 << 20, "DB6364D1", "A4477E87E9F55853", "F8ACFA3AC31CFEEA047F7B11")]
    [InlineData("a", 1 << 25, "85EE5CAE", "FACA46F856E9B45F", "A621C2457C0012E64F3FDAE9")]
    [InlineData("abc", 1, "ABF3A3A0", "D4D7B9F6BD4FBFCF", "883C3D4B97A61976FFCF2323")]
    [InlineData("abc", 500, "ABEB3C8B", "D4CF26DDEFD5C01A", "8824A260C53C66A36C9260A6")]
    public void UmacMatchesRfc4418(string unit, int count, string tag32, string tag64, string tag96)
    {
        byte[] message = Encoding.ASCII.GetBytes(string.Concat(Enumerable.Repeat(unit, count)));
        byte[] key = "abcdefghijklmnop"u8.ToArray();
        byte[] nonce = "bcdefghi"u8.ToArray();
        foreach (string expected in new[] { tag32, tag64, tag96 })
        {
            using var umac = new Umac(key, expected.Length / 2);
            byte[] tag = new byte[expected.Length / 2];
            umac.AppendData(message);
            umac.GetTagAndReset(nonce, tag);
            Assert.Equal(expected, Convert.ToHexString(tag));

            // The same message in parts, on the same instance.
            for (int at = 0, step = 1; at < message.Length; at += step, step = step > 100_000 ? 1 : (step * 3) + 1)
            {
                umac.AppendData(message.AsSpan(at, Math.Min(step, message.Length - at)));
            }

            Assert.True(umac.VerifyTagAndReset(nonce, tag));
        }
    }

    // UMAC-128 has no published vectors. Its hash iterations and pad extend those of UMAC-96, so the first 12 bytes must agree.
    [Fact]
    public void Umac128ExtendsUmac96()
    {
        byte[] key = RandomNumberGenerator.GetBytes(16);
        byte[] nonce = RandomNumberGenerator.GetBytes(8);
        using var long128 = new Umac(key, 16);
        using var short96 = new Umac(key, 12);
        foreach (int length in new[] { 0, 31, 32, 33, 1023, 1024, 1025, 2048, 100_000 })
        {
            byte[] message = RandomNumberGenerator.GetBytes(length);
            byte[] a = new byte[16];
            byte[] b = new byte[12];
            long128.AppendData(message);
            long128.GetTagAndReset(nonce, a);
            short96.AppendData(message);
            short96.GetTagAndReset(nonce, b);
            Assert.Equal(b, a[..12]);
        }
    }

    // The second-layer steps, including the words that are replaced by the marker, against BigInteger arithmetic.
    [Fact]
    public void UmacPolynomialStepsMatchBigIntegerArithmetic()
    {
        var random = new Random(4418);
        BigInteger p64 = (BigInteger.One << 64) - 59;
        BigInteger p128 = (BigInteger.One << 128) - 159;
        ulong Next() => random.Next(4) switch
        {
            0 => ulong.MaxValue - (ulong)random.Next(200),
            1 => 0xFFFFFFFF00000000UL + (ulong)random.Next(200) - 100,
            2 => (ulong)random.Next(200),
            _ => (ulong)random.NextInt64() * 3,
        };

        for (int round = 0; round < 200_000; round++)
        {
            ulong k = Next() & 0x01ffffff01ffffffUL;
            ulong y = (ulong)(Next() % p64);
            ulong m = Next();
            BigInteger expected = m >= 0xFFFFFFFF00000000UL
                ? (((((BigInteger)k * y) + p64 - 1) % p64 * k) + (m - 59)) % p64
                : (((BigInteger)k * y) + m) % p64;
            Assert.Equal((ulong)expected, UmacCore.Poly64(y, k, m));

            ulong kh = Next() & 0x01ffffff01ffffffUL, kl = Next() & 0x01ffffff01ffffffUL;
            BigInteger wideY = (((BigInteger)Next() << 64) | Next()) % p128;
            ulong yh = (ulong)(wideY >> 64), yl = (ulong)(wideY & ulong.MaxValue);
            ulong mh = Next(), ml = Next();
            BigInteger key = ((BigInteger)kh << 64) | kl;
            BigInteger word = ((BigInteger)mh << 64) | ml;
            BigInteger wide = word >= (BigInteger.One << 128) - (BigInteger.One << 96)
                ? ((((key * wideY) + p128 - 1) % p128 * key) + (word - 159)) % p128
                : ((key * wideY) + word) % p128;
            UmacCore.Poly128(ref yh, ref yl, kh, kl, mh, ml);
            Assert.Equal(wide, ((BigInteger)yh << 64) | yl);
        }
    }

    [Fact]
    public void UmacRefusesMisuse()
    {
        Assert.Throws<ArgumentException>(() => new Umac(new byte[32], 8));
        Assert.Throws<ArgumentOutOfRangeException>(() => new Umac(new byte[16], 10));
        var umac = new Umac(new byte[16], 8);
        byte[] tag = new byte[8];
        Assert.Throws<ArgumentException>(() => umac.GetTagAndReset([], tag));
        Assert.Throws<ArgumentException>(() => umac.GetTagAndReset(new byte[17], tag));
        Assert.Throws<ArgumentException>(() => umac.GetTagAndReset(new byte[8], new byte[16]));
        umac.GetTagAndReset(new byte[8], tag);
        umac.AppendData(new byte[5000]);
        umac.Reset();
        Assert.True(umac.VerifyTagAndReset(new byte[8], tag));
        tag[7] ^= 1;
        Assert.False(umac.VerifyTagAndReset(new byte[8], tag));
        umac.Dispose();
        Assert.Throws<ObjectDisposedException>(() => umac.AppendData(tag));
    }

    [Fact]
    public void NoCallAllocatesAfterKeySetup()
    {
        byte[] data = new byte[40_000];
        byte[] nonce = new byte[8];
        byte[] key = new byte[32];
        byte[] tag = new byte[16];
        using var chacha = new ChaCha20(key);
        using var poly = new Poly1305();
        using var ctr = new AesCtr(key, new byte[16]);
        using var umac = new Umac(key.AsSpan(0, 16), 16);

        void Round()
        {
            chacha.SetNonce(nonce);
            chacha.Transform(data, data);
            poly.SetKey(key);
            poly.AppendData(data);
            poly.VerifyTagAndReset(tag);
            ctr.Transform(data, data);
            umac.AppendData(data.AsSpan(0, 5));
            umac.AppendData(data);
            umac.VerifyTagAndReset(nonce, tag);
        }

        Round();
        // The smallest of several measurements: a collection forced by another thread can add to this thread's counter.
        long allocated = long.MaxValue;
        for (int attempt = 0; attempt < 10 && allocated != 0; attempt++)
        {
            long before = GC.GetAllocatedBytesForCurrentThread();
            for (int i = 0; i < 100; i++)
            {
                Round();
            }

            allocated = Math.Min(allocated, GC.GetAllocatedBytesForCurrentThread() - before);
        }

        Assert.Equal(0, allocated);
    }
}
