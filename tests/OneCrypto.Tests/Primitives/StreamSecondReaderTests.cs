using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using System.Text.Json;
using RecursiveAI.OneCrypto.Primitives;
using OneCrypto.Tests.Support;
using Poly1305 = RecursiveAI.OneCrypto.Primitives.Poly1305;

namespace OneCrypto.Tests.Primitives;

/// <summary>
/// The raw stream primitives against small reference implementations written here from the specifications, over lengths, offsets
/// and split points around every block boundary. Run again with DOTNET_EnableAVX2=0 and DOTNET_EnableHWIntrinsic=0 to cover the
/// other code paths.
/// </summary>
public class StreamSecondReaderTests
{
    // A fixed seed: a failure repeats.
    private static byte[] Random(Random r, int length)
    {
        byte[] b = new byte[length];
        r.NextBytes(b);
        return b;
    }

    // ---- ChaCha20 ----------------------------------------------------------------------------------------------------------

    private static byte[] ReferenceKeystream(byte[] key, byte[] nonce, ulong counter, int length)
    {
        byte[] result = new byte[length];
        for (int at = 0; at < length; at += 64, counter++)
        {
            uint[] s = new uint[16];
            s[0] = 0x61707865;
            s[1] = 0x3320646e;
            s[2] = 0x79622d32;
            s[3] = 0x6b206574;
            for (int i = 0; i < 8; i++)
            {
                s[4 + i] = BinaryPrimitives.ReadUInt32LittleEndian(key.AsSpan(4 * i));
            }

            s[12] = (uint)counter;
            if (nonce.Length == 8)
            {
                s[13] = (uint)(counter >> 32);
                s[14] = BinaryPrimitives.ReadUInt32LittleEndian(nonce);
                s[15] = BinaryPrimitives.ReadUInt32LittleEndian(nonce.AsSpan(4));
            }
            else
            {
                for (int i = 0; i < 3; i++)
                {
                    s[13 + i] = BinaryPrimitives.ReadUInt32LittleEndian(nonce.AsSpan(4 * i));
                }
            }

            uint[] x = (uint[])s.Clone();
            void Q(int a, int b, int c, int d)
            {
                x[a] += x[b]; x[d] = BitOperations.RotateLeft(x[d] ^ x[a], 16);
                x[c] += x[d]; x[b] = BitOperations.RotateLeft(x[b] ^ x[c], 12);
                x[a] += x[b]; x[d] = BitOperations.RotateLeft(x[d] ^ x[a], 8);
                x[c] += x[d]; x[b] = BitOperations.RotateLeft(x[b] ^ x[c], 7);
            }

            for (int i = 0; i < 10; i++)
            {
                Q(0, 4, 8, 12); Q(1, 5, 9, 13); Q(2, 6, 10, 14); Q(3, 7, 11, 15);
                Q(0, 5, 10, 15); Q(1, 6, 11, 12); Q(2, 7, 8, 13); Q(3, 4, 9, 14);
            }

            byte[] block = new byte[64];
            for (int i = 0; i < 16; i++)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(block.AsSpan(4 * i), x[i] + s[i]);
            }

            block.AsSpan(0, Math.Min(64, length - at)).CopyTo(result.AsSpan(at));
        }

        return result;
    }

    private static byte[] Xor(byte[] a, byte[] b)
    {
        byte[] r = new byte[a.Length];
        for (int i = 0; i < r.Length; i++)
        {
            r[i] = (byte)(a[i] ^ b[i]);
        }

        return r;
    }

    [Theory]
    [InlineData(8, 0UL)]
    [InlineData(8, 0xFFFFFFFBUL)] // the low counter word wraps inside one vector batch
    [InlineData(8, 0x1FFFFFFFEUL)]
    [InlineData(8, ulong.MaxValue - 40)] // the last blocks there are
    [InlineData(12, 0UL)]
    [InlineData(12, 0xFFFFFFFFUL - 40)]
    public void ChaCha20MatchesAReferenceAtEveryLengthOffsetAndSplit(int nonceSize, ulong counter)
    {
        var r = new Random(1);
        byte[] key = Random(r, 32), nonce = Random(r, nonceSize);
        byte[] stream = ReferenceKeystream(key, nonce, counter, 1300);
        using var chacha = new ChaCha20(key);
        for (int length = 0; length <= 1300; length++)
        {
            byte[] plain = Random(r, length);
            byte[] expected = Xor(plain, stream.AsSpan(0, length).ToArray());
            int from = r.Next(32), to = r.Next(32);
            byte[] input = new byte[length + 64], output = new byte[length + 64];
            plain.CopyTo(input, from);

            chacha.SetNonce(nonce, counter);
            chacha.Transform(input.AsSpan(from, length), output.AsSpan(to, length));
            Assert.Equal(expected, output.AsSpan(to, length).ToArray());
            Assert.All(output[..to], v => Assert.Equal(0, v));
            Assert.All(output[(to + length)..], v => Assert.Equal(0, v));

            // In place, in pieces.
            chacha.SetNonce(nonce, counter);
            for (int at = 0; at < length;)
            {
                int n = Math.Min(r.Next(0, 600), length - at);
                chacha.Transform(input.AsSpan(from + at, n), input.AsSpan(from + at, n));
                at += n;
            }

            Assert.Equal(expected, input.AsSpan(from, length).ToArray());
        }
    }

    [Theory]
    [InlineData(8, ulong.MaxValue - 9, 10 * 64)]
    [InlineData(12, 0xFFFFFFFFUL - 9, 10 * 64)]
    public void ChaCha20StopsExactlyAtTheEndOfTheCounter(int nonceSize, ulong counter, int left)
    {
        using var chacha = new ChaCha20(new byte[32]);
        chacha.SetNonce(new byte[nonceSize], counter);
        byte[] data = new byte[left + 1];
        Assert.Throws<InvalidOperationException>(() => chacha.Transform(data, data));
        Assert.All(data, v => Assert.Equal(0, v));
        chacha.Transform(data.AsSpan(0, 1), data.AsSpan(0, 1));
        chacha.Transform(data.AsSpan(1, left - 1), data.AsSpan(1, left - 1));
        Assert.Throws<InvalidOperationException>(() => chacha.Transform(data.AsSpan(0, 1), data.AsSpan(0, 1)));
    }

    [Fact]
    public void ChaCha20AndAesCtrRefuseUseAfterDisposalAndPartialOverlap()
    {
        var chacha = new ChaCha20(new byte[32]);
        var ctr = new AesCtr(new byte[16], new byte[16]);
        chacha.SetNonce(new byte[8]);
        byte[] data = new byte[600];
        Assert.Throws<ArgumentException>(() => chacha.Transform(data.AsSpan(0, 500), data.AsSpan(1, 500)));
        Assert.Throws<ArgumentException>(() => ctr.Transform(data.AsSpan(1, 500), data.AsSpan(0, 500)));
        chacha.Dispose();
        chacha.Dispose();
        ctr.Dispose();
        ctr.Dispose();
        Assert.Throws<ObjectDisposedException>(() => chacha.Transform(data, data));
        Assert.Throws<ObjectDisposedException>(() => chacha.SetNonce(new byte[8]));
        Assert.Throws<ObjectDisposedException>(() => ctr.Transform(data, data));
        Assert.Throws<ObjectDisposedException>(() => ctr.SetCounter(new byte[16]));
    }

    // ---- Poly1305 ----------------------------------------------------------------------------------------------------------

    private static byte[] ReferencePoly1305(byte[] key, byte[] message)
    {
        BigInteger r = new BigInteger(key.AsSpan(0, 16), isUnsigned: true) & BigInteger.Parse("00ffffffc0ffffffc0ffffffc0fffffff", System.Globalization.NumberStyles.HexNumber);
        BigInteger p = (BigInteger.One << 130) - 5, h = 0;
        for (int at = 0; at < message.Length; at += 16)
        {
            byte[] block = message.AsSpan(at, Math.Min(16, message.Length - at)).ToArray();
            h = (h + new BigInteger([.. block, 1], isUnsigned: true)) * r % p;
        }

        h += new BigInteger(key.AsSpan(16), isUnsigned: true);
        byte[] tag = new byte[32];
        h.TryWriteBytes(tag, out _, isUnsigned: true);
        return tag[..16];
    }

    [Fact]
    public void Poly1305MatchesAReferenceWithExtremeValuesAndRandomSplits()
    {
        var r = new Random(2);
        byte[] ones = new byte[32];
        ones.AsSpan().Fill(0xFF);
        using var poly = new Poly1305();
        for (int i = 0; i < 4000; i++)
        {
            int length = r.Next(0, 600);
            byte[] key = i % 3 == 0 ? ones : Random(r, 32);
            byte[] message = Random(r, length);
            if (i % 2 == 0)
            {
                message.AsSpan().Fill(0xFF);
            }

            poly.SetKey(key);
            for (int at = 0; at < length;)
            {
                int n = Math.Min(r.Next(0, 40), length - at);
                poly.AppendData(message.AsSpan(at, n));
                at += n;
            }

            byte[] tag = new byte[16];
            poly.GetTagAndReset(tag);
            Assert.Equal(ReferencePoly1305(key, message), tag);
        }
    }

    // The raw primitives composed as RFC 8439 section 2.8 composes them, over every Wycheproof ChaCha20-Poly1305 case.
    [Fact]
    public void WycheproofChaCha20Poly1305ComposedFromTheRawPrimitives()
    {
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllBytes(TestFiles.Wycheproof("chacha20_poly1305_test.json")));
        int count = 0;
        foreach (JsonElement group in doc.RootElement.GetProperty("testGroups").EnumerateArray())
        {
            if (group.GetProperty("ivSize").GetInt32() != 96)
            {
                continue;
            }

            foreach (JsonElement t in group.GetProperty("tests").EnumerateArray())
            {
                byte[] H(string name) => Convert.FromHexString(t.GetProperty(name).GetString()!);
                byte[] aad = H("aad"), ct = H("ct"), oneTime = new byte[64], mac = new byte[16], msg = new byte[ct.Length];
                using var chacha = new ChaCha20(H("key"));
                chacha.SetNonce(H("iv"));
                chacha.Transform(oneTime, oneTime);
                using var poly = new Poly1305(oneTime.AsSpan(0, 32));
                poly.AppendData(aad);
                poly.AppendData(new byte[(16 - (aad.Length % 16)) % 16]);
                poly.AppendData(ct);
                poly.AppendData(new byte[(16 - (ct.Length % 16)) % 16]);
                byte[] lengths = new byte[16];
                BinaryPrimitives.WriteUInt64LittleEndian(lengths, (ulong)aad.Length);
                BinaryPrimitives.WriteUInt64LittleEndian(lengths.AsSpan(8), (ulong)ct.Length);
                poly.AppendData(lengths);
                bool valid = poly.VerifyTagAndReset(H("tag"));
                Assert.Equal(t.GetProperty("result").GetString() == "valid", valid);
                if (valid)
                {
                    chacha.Transform(ct, msg);
                    Assert.Equal(H("msg"), msg);
                }

                count++;
            }
        }

        Assert.True(count > 300, count.ToString());
    }

    // ---- AES-CTR -----------------------------------------------------------------------------------------------------------

    [Theory]
    [InlineData("00000000000000000000000000000000")]
    [InlineData("000000000000000ffffffffffffffefe")]
    [InlineData("fffffffffffffffffffffffffffffefd")]
    public void AesCtrMatchesEcbOfTheCountersAcrossSplitsAndBatches(string initial)
    {
        var r = new Random(3);
        byte[] key = Random(r, 32), counter = Convert.FromHexString(initial);
        const int Length = 3 * 4096 + 100;
        byte[] counters = new byte[(Length + 15) / 16 * 16];
        BigInteger c = new(counter, isUnsigned: true, isBigEndian: true);
        for (int i = 0; i < counters.Length; i += 16, c = (c + 1) % (BigInteger.One << 128))
        {
            byte[] v = c.ToByteArray(isUnsigned: true, isBigEndian: true);
            v.CopyTo(counters, i + 16 - v.Length);
        }

        using var aes = Aes.Create();
        aes.Key = key;
        byte[] stream = aes.EncryptEcb(counters, PaddingMode.None);
        using var ctr = new AesCtr(key, counter);
        for (int round = 0; round < 200; round++)
        {
            int length = r.Next(0, Length + 1), offset = r.Next(16);
            byte[] data = Random(r, length + offset);
            byte[] expected = Xor(data.AsSpan(offset).ToArray(), stream.AsSpan(0, length).ToArray());
            ctr.SetCounter(counter);
            for (int at = 0; at < length;)
            {
                int n = Math.Min(r.Next(0, round % 2 == 0 ? 40 : 9000), length - at);
                ctr.Transform(data.AsSpan(offset + at, n), data.AsSpan(offset + at, n));
                at += n;
            }

            Assert.Equal(expected, data.AsSpan(offset).ToArray());
        }
    }

    // ---- UMAC --------------------------------------------------------------------------------------------------------------

    // RFC 4418, written for clarity with BigInteger above the first layer.
    private static byte[] ReferenceUmac(byte[] key, byte[] message, byte[] nonce, int tagLength)
    {
        byte[] Kdf(byte[] k, int index, int length)
        {
            byte[] blocks = new byte[(length + 15) / 16 * 16];
            for (int i = 0; i < blocks.Length / 16; i++)
            {
                BinaryPrimitives.WriteUInt64BigEndian(blocks.AsSpan(16 * i), (ulong)index);
                BinaryPrimitives.WriteUInt64BigEndian(blocks.AsSpan((16 * i) + 8), (ulong)i + 1);
            }

            using var aes = Aes.Create();
            aes.Key = k;
            return aes.EncryptEcb(blocks, PaddingMode.None)[..length];
        }

        static BigInteger Int(ReadOnlySpan<byte> b) => new(b, isUnsigned: true, isBigEndian: true);
        static BigInteger Poly(int bits, BigInteger maxWord, BigInteger k, byte[] m)
        {
            BigInteger p = (BigInteger.One << bits) - (bits == 64 ? 59 : 159), y = 1, offset = (BigInteger.One << bits) - p;
            for (int i = 0; i < m.Length; i += bits / 8)
            {
                BigInteger word = Int(m.AsSpan(i, bits / 8));
                if (word >= maxWord)
                {
                    y = ((k * y) + (p - 1)) % p;
                    y = ((k * y) + (word - offset)) % p;
                }
                else
                {
                    y = ((k * y) + word) % p;
                }
            }

            return y;
        }

        int iterations = tagLength / 4;
        byte[] l1 = Kdf(key, 1, 1024 + ((iterations - 1) * 16)), l2 = Kdf(key, 2, iterations * 24);
        byte[] l31 = Kdf(key, 3, iterations * 64), l32 = Kdf(key, 4, iterations * 4);
        var hash = new byte[tagLength];
        int chunks = Math.Max((message.Length + 1023) / 1024, 1);
        for (int it = 0; it < iterations; it++)
        {
            var a = new byte[chunks * 8];
            var k = new uint[256];
            for (int i = 0; i < 256; i++)
            {
                k[i] = BinaryPrimitives.ReadUInt32BigEndian(l1.AsSpan((16 * it) + (4 * i)));
            }

            for (int c = 0; c < chunks; c++)
            {
                int length = Math.Min(1024, message.Length - (1024 * c));
                byte[] part = new byte[Math.Max((length + 31) / 32 * 32, 32)];
                message.AsSpan(1024 * c, length).CopyTo(part);
                ulong y = (ulong)length * 8;
                for (int block = 0; block < part.Length / 32; block++)
                {
                    for (int i = 0; i < 4; i++)
                    {
                        int w = (8 * block) + i;
                        uint left = BinaryPrimitives.ReadUInt32LittleEndian(part.AsSpan(4 * w)) + k[w];
                        uint right = BinaryPrimitives.ReadUInt32LittleEndian(part.AsSpan(4 * (w + 4))) + k[w + 4];
                        y += (ulong)left * right;
                    }
                }

                BinaryPrimitives.WriteUInt64BigEndian(a.AsSpan(8 * c), y);
            }

            byte[] b;
            if (message.Length <= 1024)
            {
                b = [.. new byte[8], .. a];
            }
            else
            {
                BigInteger mask = Int(Convert.FromHexString("01ffffff01ffffff01ffffff01ffffff"));
                BigInteger k64 = Int(l2.AsSpan(24 * it, 8)) & Int(Convert.FromHexString("01ffffff01ffffff"));
                BigInteger k128 = Int(l2.AsSpan((24 * it) + 8, 16)) & mask;
                BigInteger max64 = (BigInteger.One << 64) - (BigInteger.One << 32);
                BigInteger y;
                if (a.Length <= 1 << 17)
                {
                    y = Poly(64, max64, k64, a);
                }
                else
                {
                    byte[] m1 = a[..(1 << 17)];
                    byte[] rest = [.. a.AsSpan(1 << 17).ToArray(), 0x80];
                    byte[] m2 = new byte[(rest.Length + 15) / 16 * 16];
                    rest.CopyTo(m2, 0);
                    byte[] first = new byte[16];
                    BinaryPrimitives.WriteUInt64BigEndian(first.AsSpan(8), (ulong)Poly(64, max64, k64, m1));
                    y = Poly(128, (BigInteger.One << 128) - (BigInteger.One << 96), k128, [.. first, .. m2]);
                }

                b = new byte[16];
                byte[] v = y.ToByteArray(isUnsigned: true, isBigEndian: true);
                v.CopyTo(b, 16 - v.Length);
            }

            BigInteger sum = 0, p36 = (BigInteger.One << 36) - 5;
            for (int i = 0; i < 8; i++)
            {
                BigInteger k3 = Int(l31.AsSpan((64 * it) + (8 * i), 8)) % p36;
                sum += Int(b.AsSpan(2 * i, 2)) * k3;
            }

            uint word = (uint)(ulong)(sum % p36 % (BigInteger.One << 32)) ^ BinaryPrimitives.ReadUInt32BigEndian(l32.AsSpan(4 * it));
            BinaryPrimitives.WriteUInt32BigEndian(hash.AsSpan(4 * it), word);
        }

        byte[] padKey = Kdf(key, 0, 16);
        byte[] n = new byte[16];
        nonce.CopyTo(n, 0);
        int index = 0;
        if (tagLength <= 8)
        {
            index = nonce[^1] % (16 / tagLength);
            n[nonce.Length - 1] ^= (byte)index;
        }

        using var pad = Aes.Create();
        pad.Key = padKey;
        byte[] t = pad.EncryptEcb(n, PaddingMode.None);
        for (int i = 0; i < tagLength; i++)
        {
            hash[i] ^= t[(index * tagLength) + i];
        }

        return hash;
    }

    private static void CheckUmac(byte[] key, byte[] message, byte[] nonce, int tagLength, Random r)
    {
        byte[] expected = ReferenceUmac(key, message, nonce, tagLength);
        using var umac = new Umac(key, tagLength);
        byte[] tag = new byte[tagLength];
        umac.AppendData(message);
        umac.GetTagAndReset(nonce, tag);
        Assert.Equal(Convert.ToHexString(expected), Convert.ToHexString(tag));
        int step = message.Length < 10_000 ? 1500 : 70_000;
        for (int at = 0; at < message.Length;)
        {
            int n = Math.Min(r.Next(0, step), message.Length - at);
            umac.AppendData(message.AsSpan(at, n));
            at += n;
        }

        Assert.True(umac.VerifyTagAndReset(nonce, expected), $"split, length {message.Length}, tag {tagLength}");
    }

    [Theory]
    [InlineData(4)]
    [InlineData(8)]
    [InlineData(12)]
    [InlineData(16)]
    public void UmacMatchesAReferenceAroundEveryChunkBoundary(int tagLength)
    {
        var r = new Random(4);
        foreach (int length in new[] { 0, 1, 2, 3, 4, 31, 32, 33, 63, 64, 65, 95, 96, 97, 1022, 1023, 1024, 1025, 1056, 2047, 2048, 2049, 3072, 3073, 10_000, 65_536 })
        {
            CheckUmac(Random(r, 16), Random(r, length), Random(r, 8), tagLength, r);
        }

        byte[] key = Random(r, 16), message = Random(r, 100);
        for (int size = 1; size <= 16; size++)
        {
            byte[] nonce = Random(r, size);
            for (int low = 0; low < 8; low++)
            {
                nonce[^1] = (byte)((nonce[^1] & 0xF8) | low);
                CheckUmac(key, message, nonce, tagLength, r);
            }
        }
    }

    // RFC 4418 section 5.3.1: past 2^24 message bytes the second layer changes to the 128-bit polynomial.
    [Theory]
    [InlineData(8, (1 << 24) - 1024)]
    [InlineData(8, 1 << 24)]
    [InlineData(8, (1 << 24) + 1)]
    [InlineData(16, (1 << 24) + 1024)]
    [InlineData(16, (1 << 24) + 1025)]
    [InlineData(16, (1 << 24) + 3000)]
    public void UmacMatchesAReferenceAtTheSecondLayerSwitch(int tagLength, int length)
    {
        var r = new Random(5);
        CheckUmac(Random(r, 16), Random(r, length), Random(r, 8), tagLength, r);
    }
}
