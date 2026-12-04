using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Primitives.Fallback;

namespace RecursiveAI.OneCrypto.Primitives.Internal;

/// <summary>
/// The algorithms of FIPS 204 (ML-DSA): key generation, signing and verification of the internal interface, with the sampling and
/// encoding functions they use. All hashing is SHAKE from the library's own Keccak. Secret inputs (the seed, the signing key) only
/// meet integer arithmetic, masks and fixed-length loops; the places where the data decides how much work is done are listed
/// in the remarks of <see cref="Sign"/> and <see cref="ExpandS"/>.
/// </summary>
internal static class MlDsaCore
{
    private const int N = MlDsaParameters.N;
    private const int Q = MlDsaParameters.Q;

    /// <summary>
    /// Signing aborts and starts over with a fresh mask when a candidate fails a check. FIPS 204 leaves the loop unbounded, but the
    /// probability of needing more than a few dozen attempts is far below 2^-100 for every set; this bound turns an impossible
    /// state into a plain failure instead of an endless loop.
    /// </summary>
    internal const int MaxAttempts = 1000;

    // ---- packing (FIPS 204 Algorithms 16-19, 22-28): little-endian bit streams ----

    /// <summary>Packs 256 values of <paramref name="bits"/> bits each (SimpleBitPack / BitPack once the caller has applied b - w).</summary>
    internal static void Pack(ReadOnlySpan<int> values, int bits, Span<byte> destination)
    {
        ulong acc = 0;
        int have = 0;
        int o = 0;
        for (int i = 0; i < N; i++)
        {
            acc |= (ulong)(uint)values[i] << have;
            have += bits;
            while (have >= 8)
            {
                destination[o++] = (byte)acc;
                acc >>= 8;
                have -= 8;
            }
        }
    }

    /// <summary>Unpacks 256 values of <paramref name="bits"/> bits each.</summary>
    internal static void Unpack(ReadOnlySpan<byte> source, int bits, Span<int> values)
    {
        ulong acc = 0;
        int have = 0;
        int o = 0;
        uint mask = (1u << bits) - 1;
        for (int i = 0; i < N; i++)
        {
            while (have < bits)
            {
                acc |= (ulong)source[o++] << have;
                have += 8;
            }

            values[i] = (int)((uint)acc & mask);
            acc >>= bits;
            have -= bits;
        }
    }

    // ---- sampling (FIPS 204 Algorithms 29-34) ----

    /// <summary>
    /// SampleInBall: the polynomial c with tau coefficients of +-1 derived from the commitment hash. The input is public (it is part of
    /// the signature), so rejection here depends on public data only.
    /// </summary>
    internal static void SampleInBall(MlDsaParameters p, ReadOnlySpan<byte> cTilde, Span<int> c)
    {
        Span<byte> stack = stackalloc byte[8 + 408]; // fixed small buffer
        byte[]? heap = null;
        int length = stack.Length;
        while (true)
        {
            Span<byte> stream = heap is null ? stack : heap;
            Keccak.Hash(Keccak.RateShake256, Keccak.SuffixShake, stream[..length], cTilde);
            c.Clear();
            int pos = 8;
            bool ok = true;
            for (int i = N - p.Tau; i < N; i++)
            {
                int j = 0;
                do
                {
                    if (pos == length)
                    {
                        ok = false;
                        break;
                    }

                    j = stream[pos++];
                }
                while (j > i);
                if (!ok)
                {
                    break;
                }

                c[i] = c[j];
                int signIndex = i + p.Tau - N;
                int bit = (stream[signIndex >> 3] >> (signIndex & 7)) & 1;
                c[j] = 1 - (2 * bit);
            }

            if (ok)
            {
                return;
            }

            length *= 4;
            heap = new byte[length];
        }
    }

    /// <summary>RejNTTPoly (Algorithm 30): the entry (r, s) of the matrix A, sampled directly in the NTT domain from rho. Public data.</summary>
    internal static void SampleNtt(ReadOnlySpan<byte> rho, byte s, byte r, Span<int> a)
    {
        Span<byte> index = stackalloc byte[2];
        index[0] = s;
        index[1] = r;
        Span<byte> stack = stackalloc byte[5 * Keccak.RateShake128]; // fixed small buffer
        byte[]? heap = null;
        int length = stack.Length;
        while (true)
        {
            Span<byte> stream = heap is null ? stack : heap;
            Keccak.Hash(Keccak.RateShake128, Keccak.SuffixShake, stream[..length], rho, index);
            int count = 0;
            for (int pos = 0; pos + 3 <= length && count < N; pos += 3)
            {
                // Algorithm 14, CoeffFromThreeBytes: the top bit of the third byte is dropped.
                int z = stream[pos] | (stream[pos + 1] << 8) | ((stream[pos + 2] & 0x7F) << 16);
                if (z < Q)
                {
                    a[count++] = z;
                }
            }

            if (count == N)
            {
                return;
            }

            length *= 4;
            heap = new byte[length];
        }
    }

    /// <summary>
    /// RejBoundedPoly (Algorithm 31): one polynomial of the secret vectors s1 or s2 with coefficients in [-eta, eta].
    /// A half-byte is rejected when it is out of range. The rejected values are discarded, so what varies with the seed is how many
    /// half-bytes are read, not any value that is kept.
    /// </summary>
    internal static void ExpandS(MlDsaParameters p, ReadOnlySpan<byte> rhoPrime, int index, Span<int> s, out int halfBytesRead)
    {
        Span<byte> counter = stackalloc byte[2];
        counter[0] = (byte)index;
        counter[1] = (byte)(index >> 8);
        Span<byte> stack = stackalloc byte[4 * Keccak.RateShake256]; // fixed small buffer
        byte[]? heap = null;
        int length = stack.Length;
        while (true)
        {
            Span<byte> stream = heap is null ? stack : heap;
            Keccak.Hash(Keccak.RateShake256, Keccak.SuffixShake, stream[..length], rhoPrime, counter);
            int count = 0;
            int examined = 0;
            for (int pos = 0; pos < length && count < N; pos++)
            {
                int b = stream[pos];
                for (int half = 0; half < 2 && count < N; half++)
                {
                    examined++;
                    int nibble = (b >> (4 * half)) & 15;
                    if (p.Eta == 2)
                    {
                        // Algorithm 15: 2 - (nibble mod 5), with the mod 5 taken by a multiplication for nibble < 15.
                        if (nibble < 15)
                        {
                            s[count++] = 2 - (nibble - (((nibble * 205) >> 10) * 5));
                        }
                    }
                    else if (nibble < 9)
                    {
                        s[count++] = 4 - nibble;
                    }
                }
            }

            CryptographicOperations.ZeroMemory(stack);
            if (heap is not null)
            {
                CryptographicOperations.ZeroMemory(heap);
            }

            if (count == N)
            {
                halfBytesRead = examined;
                return;
            }

            length *= 4;
            heap = new byte[length];
        }
    }

    /// <summary>ExpandMask (Algorithm 34) for one polynomial: y with coefficients in (-gamma1, gamma1], from rho'' and the counter kappa + r.</summary>
    internal static void ExpandMask(MlDsaParameters p, ReadOnlySpan<byte> rhoDoublePrime, int counterValue, Span<int> y)
    {
        Span<byte> counter = stackalloc byte[2];
        counter[0] = (byte)counterValue;
        counter[1] = (byte)(counterValue >> 8);
        Span<byte> stream = stackalloc byte[32 * 20]; // fixed small buffer: 32 * (1 + bitlen(gamma1 - 1)) <= 640
        stream = stream[..(32 * p.Gamma1Bits)];
        Keccak.Hash(Keccak.RateShake256, Keccak.SuffixShake, stream, rhoDoublePrime, counter);
        Unpack(stream, p.Gamma1Bits, y);
        for (int i = 0; i < N; i++)
        {
            y[i] = p.Gamma1 - y[i]; // BitUnpack(v, gamma1 - 1, gamma1): coefficient = gamma1 - v
        }

        CryptographicOperations.ZeroMemory(stream);
    }

    // ---- key generation ----

    /// <summary>
    /// Computes t = A s1 + s2 and splits it with Power2Round (the arithmetic shared by KeyGen_internal, Algorithm 6, and the
    /// consistency check of an imported key). t1 and t0 receive one polynomial per row of A.
    /// </summary>
    private static void DeriveT(MlDsaParameters p, ReadOnlySpan<byte> rho, ReadOnlySpan<int> s1, ReadOnlySpan<int> s2, Span<int> t1, Span<int> t0)
    {
        using var work = new MlDsaWork(p.L + 2);
        Span<int> s1Hat = work.Polys(0, p.L);
        Span<int> a = work.Poly(p.L);
        Span<int> acc = work.Poly(p.L + 1);
        s1.CopyTo(s1Hat);
        for (int j = 0; j < p.L; j++)
        {
            MlDsaRing.Ntt(s1Hat.Slice(j * N, N));
        }

        for (int i = 0; i < p.K; i++)
        {
            acc.Clear();
            for (int j = 0; j < p.L; j++)
            {
                SampleNtt(rho, (byte)j, (byte)i, a);
                MlDsaRing.MulAdd(acc, a, s1Hat.Slice(j * N, N));
            }

            for (int n = 0; n < N; n++)
            {
                acc[n] = MlDsaRing.Reduce32(acc[n]);
            }

            MlDsaRing.InvNtt(acc);
            ReadOnlySpan<int> s2i = s2.Slice(i * N, N);
            Span<int> t1i = t1.Slice(i * N, N);
            Span<int> t0i = t0.Slice(i * N, N);
            for (int n = 0; n < N; n++)
            {
                int t = MlDsaRing.Freeze(acc[n] + s2i[n]);
                MlDsaRing.Power2Round(t, out t1i[n], out t0i[n]);
            }
        }
    }

    /// <summary>
    /// The number of half-bytes that sampling s1 and s2 reads for a seed: the one thing about key generation that varies with the seed
    /// by design. The timing tests use it to compare seeds that cost the same.
    /// </summary>
    internal static int SamplingCost(MlDsaParameters p, ReadOnlySpan<byte> seed)
    {
        Span<byte> parameters = stackalloc byte[2];
        parameters[0] = (byte)p.K;
        parameters[1] = (byte)p.L;
        Span<byte> expanded = stackalloc byte[128];
        Keccak.Hash(Keccak.RateShake256, Keccak.SuffixShake, expanded, seed, parameters);
        using var work = new MlDsaWork(1);
        int total = 0;
        for (int r = 0; r < p.L + p.K; r++)
        {
            ExpandS(p, expanded.Slice(32, 64), r, work.Poly(0), out int read);
            total += read;
        }

        CryptographicOperations.ZeroMemory(expanded);
        return total;
    }

    /// <summary>KeyGen_internal (Algorithm 6): derives the public key and the expanded signing key from the 32-byte seed xi.</summary>
    internal static void KeyGen(MlDsaParameters p, ReadOnlySpan<byte> seed, Span<byte> publicKey, Span<byte> secretKey)
    {
        Span<byte> parameters = stackalloc byte[2];
        parameters[0] = (byte)p.K;
        parameters[1] = (byte)p.L;
        Span<byte> expanded = stackalloc byte[128];
        Keccak.Hash(Keccak.RateShake256, Keccak.SuffixShake, expanded, seed, parameters);
        ReadOnlySpan<byte> rho = expanded[..32];
        ReadOnlySpan<byte> rhoPrime = expanded.Slice(32, 64);
        ReadOnlySpan<byte> key = expanded.Slice(96, 32);

        using var work = new MlDsaWork(p.L + p.K + (2 * p.K));
        Span<int> s1 = work.Polys(0, p.L);
        Span<int> s2 = work.Polys(p.L, p.K);
        Span<int> t1 = work.Polys(p.L + p.K, p.K);
        Span<int> t0 = work.Polys(p.L + (2 * p.K), p.K);
        for (int r = 0; r < p.L + p.K; r++)
        {
            ExpandS(p, rhoPrime, r, work.Poly(r), out _);
        }

        DeriveT(p, rho, s1, s2, t1, t0);
        EncodePublicKey(p, rho, t1, publicKey);
        Span<byte> tr = stackalloc byte[MlDsaParameters.TrSize];
        Keccak.Hash(Keccak.RateShake256, Keccak.SuffixShake, tr, publicKey[..p.PublicKeySize]);
        EncodeSecretKey(p, rho, key, tr, s1, s2, t0, secretKey);
        CryptographicOperations.ZeroMemory(expanded);
    }

    private static void EncodePublicKey(MlDsaParameters p, ReadOnlySpan<byte> rho, ReadOnlySpan<int> t1, Span<byte> publicKey)
    {
        rho.CopyTo(publicKey);
        for (int i = 0; i < p.K; i++)
        {
            Pack(t1.Slice(i * N, N), 10, publicKey.Slice(32 + (i * 320), 320));
        }
    }

    // skEncode (Algorithm 24): rho || K || tr || s1 || s2 || t0, each secret coefficient stored as eta - s (resp. 2^12 - t0).
    private static void EncodeSecretKey(MlDsaParameters p, ReadOnlySpan<byte> rho, ReadOnlySpan<byte> key, ReadOnlySpan<byte> tr,
        ReadOnlySpan<int> s1, ReadOnlySpan<int> s2, ReadOnlySpan<int> t0, Span<byte> secretKey)
    {
        rho.CopyTo(secretKey);
        key.CopyTo(secretKey[32..]);
        tr.CopyTo(secretKey[64..]);
        int offset = 128;
        using var work = new MlDsaWork(1);
        Span<int> tmp = work.Poly(0);
        int sBytes = 32 * p.EtaBits;
        for (int i = 0; i < p.L + p.K; i++)
        {
            ReadOnlySpan<int> poly = i < p.L ? s1.Slice(i * N, N) : s2.Slice((i - p.L) * N, N);
            for (int n = 0; n < N; n++)
            {
                tmp[n] = p.Eta - poly[n];
            }

            Pack(tmp, p.EtaBits, secretKey.Slice(offset, sBytes));
            offset += sBytes;
        }

        for (int i = 0; i < p.K; i++)
        {
            for (int n = 0; n < N; n++)
            {
                tmp[n] = (1 << (MlDsaParameters.D - 1)) - t0[(i * N) + n];
            }

            Pack(tmp, MlDsaParameters.D, secretKey.Slice(offset, 32 * MlDsaParameters.D));
            offset += 32 * MlDsaParameters.D;
        }

    }

    /// <summary>
    /// Decodes the s1, s2 and t0 of an expanded signing key into polynomials, one after the other in <paramref name="polys"/>
    /// (l + 2k polynomials). Returns false when a stored secret coefficient is outside [-eta, eta].
    /// </summary>
    private static bool DecodeSecretKey(MlDsaParameters p, ReadOnlySpan<byte> secretKey, Span<int> polys)
    {
        int offset = 128;
        int sBytes = 32 * p.EtaBits;
        int bad = 0;
        for (int i = 0; i < p.L + p.K; i++)
        {
            Span<int> poly = polys.Slice(i * N, N);
            Unpack(secretKey.Slice(offset, sBytes), p.EtaBits, poly);
            for (int n = 0; n < N; n++)
            {
                int s = p.Eta - poly[n];
                bad |= (2 * p.Eta - poly[n]) >> 31; // stored value above 2 eta: out of range
                poly[n] = s;
            }

            offset += sBytes;
        }

        for (int i = 0; i < p.K; i++)
        {
            Span<int> poly = polys.Slice((p.L + p.K + i) * N, N);
            Unpack(secretKey.Slice(offset, 32 * MlDsaParameters.D), MlDsaParameters.D, poly);
            for (int n = 0; n < N; n++)
            {
                poly[n] = (1 << (MlDsaParameters.D - 1)) - poly[n];
            }

            offset += 32 * MlDsaParameters.D;
        }

        return bad == 0;
    }

    /// <summary>
    /// Checks an expanded signing key: the stored s1 and s2 are in range, t = A s1 + s2 splits into the stored t0, and the stored tr
    /// is the hash of the public key those values give. Writes that public key. This is the consistency check for importing the
    /// expanded form; the same value fed to <see cref="Sign"/> is never validated there.
    /// </summary>
    internal static bool CheckSecretKey(MlDsaParameters p, ReadOnlySpan<byte> secretKey, Span<byte> publicKey)
    {
        using var work = new MlDsaWork((p.L + (2 * p.K)) + (2 * p.K));
        Span<int> decoded = work.Polys(0, p.L + (2 * p.K));
        bool inRange = DecodeSecretKey(p, secretKey, decoded);
        Span<int> t1 = work.Polys(p.L + (2 * p.K), p.K);
        Span<int> t0 = work.Polys(p.L + (3 * p.K), p.K);
        DeriveT(p, secretKey[..32], decoded[..(p.L * N)], decoded.Slice(p.L * N, p.K * N), t1, t0);
        EncodePublicKey(p, secretKey[..32], t1, publicKey);
        Span<byte> tr = stackalloc byte[MlDsaParameters.TrSize];
        Keccak.Hash(Keccak.RateShake256, Keccak.SuffixShake, tr, publicKey[..p.PublicKeySize]);
        ReadOnlySpan<int> storedT0 = decoded.Slice((p.L + p.K) * N, p.K * N);
        int t0Diff = 0;
        for (int i = 0; i < storedT0.Length; i++)
        {
            t0Diff |= storedT0[i] ^ t0[i];
        }

        bool t0Matches = t0Diff == 0;
        bool trMatches = CryptographicOperations.FixedTimeEquals(tr, secretKey.Slice(64, MlDsaParameters.TrSize));
        return inRange & t0Matches & trMatches;
    }

    // ---- message representative ----

    /// <summary>tr = H(pk, 64) (Algorithm 7 line 6, Algorithm 8 line 7).</summary>
    internal static void ComputeTr(ReadOnlySpan<byte> publicKey, Span<byte> tr) =>
        Keccak.Hash(Keccak.RateShake256, Keccak.SuffixShake, tr, publicKey);

    /// <summary>mu = H(tr || M', 64), with M' given as a header (the domain byte, context length, context and any OID) and the data.</summary>
    internal static void ComputeMu(ReadOnlySpan<byte> tr, ReadOnlySpan<byte> header, ReadOnlySpan<byte> data, Span<byte> mu) =>
        Keccak.Hash(Keccak.RateShake256, Keccak.SuffixShake, mu[..MlDsaParameters.TrSize], tr, header, data);

    // ---- signing ----

    /// <summary>
    /// ML-DSA.Sign_internal (Algorithm 7) from the expanded signing key, the message representative mu and the 32 bytes of randomness.
    /// Returns false if no attempt succeeded within <see cref="MaxAttempts"/>.
    /// </summary>
    /// <remarks>
    /// Every attempt computes everything: the z check, the r0 check, ct0 and the hint, and combines the results into one flag, so the
    /// work per attempt does not depend on which check fails. What the data does decide is how many attempts are made, and the packing
    /// at the end: FIPS 204 (section 3.4 and the Fiat-Shamir with aborts argument) lets an implementation reveal the number of aborted
    /// attempts, because their candidates are discarded. The tests time one attempt (<paramref name="probe"/>).
    /// <paramref name="probe"/> runs exactly attempt number <paramref name="firstAttempt"/>, skips the packing and returns whether
    /// that attempt would have been accepted; it exists for the timing tests.
    /// </remarks>
    internal static bool Sign(MlDsaParameters p, ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> mu, ReadOnlySpan<byte> randomness,
        Span<byte> signature, int firstAttempt = 0, bool probe = false)
    {
        int k = p.K;
        int l = p.L;
        int kl = k * l;
        int offset = 0;
        int a0 = offset; offset += kl;
        int s1Idx = offset; offset += l;
        int s2Idx = offset; offset += k;
        int t0Idx = offset; offset += k;
        int yIdx = offset; offset += l;
        int yhIdx = offset; offset += l;
        int wIdx = offset; offset += k;
        int zIdx = offset; offset += l;
        int hIdx = offset; offset += k;
        int cIdx = offset; offset += 2;
        int tmpIdx = offset; offset += 3;
        using var work = new MlDsaWork(offset);

        // Decode the secret vectors straight into s1, s2, t0 (contiguous in the layout) and move them to the NTT domain.
        Span<int> secretPolys = work.Polys(s1Idx, l + (2 * k));
        DecodeSecretKey(p, secretKey, secretPolys);
        for (int i = 0; i < l + (2 * k); i++)
        {
            MlDsaRing.Ntt(secretPolys.Slice(i * N, N));
        }

        ReadOnlySpan<byte> rho = secretKey[..32];
        for (int i = 0; i < k; i++)
        {
            for (int j = 0; j < l; j++)
            {
                SampleNtt(rho, (byte)j, (byte)i, work.Poly(a0 + (i * l) + j));
            }
        }

        Span<byte> rho2 = stackalloc byte[64];
        Keccak.Hash(Keccak.RateShake256, Keccak.SuffixShake, rho2, secretKey.Slice(32, 32), randomness[..32], mu[..MlDsaParameters.TrSize]);
        Span<byte> w1Bytes = stackalloc byte[k * 32 * p.W1Bits]; // fixed small buffer: at most 8 * 192
        Span<byte> cTilde = stackalloc byte[p.CTildeSize];
        Span<int> c = work.Poly(cIdx);
        Span<int> cHat = work.Poly(cIdx + 1);
        Span<int> t = work.Poly(tmpIdx);
        Span<int> v = work.Poly(tmpIdx + 1);
        Span<int> cs = work.Poly(tmpIdx + 2);
        int gamma2 = p.Gamma2;
        int zBound = p.Gamma1 - p.Beta;
        int r0Bound = gamma2 - p.Beta;
        bool done = false;

        int attempts = probe ? 1 : MaxAttempts;
        for (int attempt = 0; attempt < attempts && !done; attempt++)
        {
            int kappa = (firstAttempt + attempt) * l;

            // w = NTT^-1(A o NTT(y)), reduced to [0, q)
            for (int j = 0; j < l; j++)
            {
                Span<int> y = work.Poly(yIdx + j);
                ExpandMask(p, rho2, kappa + j, y);
                y.CopyTo(work.Poly(yhIdx + j));
                MlDsaRing.Ntt(work.Poly(yhIdx + j));
            }

            for (int i = 0; i < k; i++)
            {
                Span<int> w = work.Poly(wIdx + i);
                w.Clear();
                for (int j = 0; j < l; j++)
                {
                    MlDsaRing.MulAdd(w, work.Poly(a0 + (i * l) + j), work.Poly(yhIdx + j));
                }

                for (int n = 0; n < N; n++)
                {
                    w[n] = MlDsaRing.Reduce32(w[n]);
                }

                MlDsaRing.InvNtt(w);
                for (int n = 0; n < N; n++)
                {
                    int wn = MlDsaRing.Freeze(w[n]);
                    w[n] = wn;
                    t[n] = MlDsaRing.HighBits(wn, gamma2);
                }

                Pack(t, p.W1Bits, w1Bytes.Slice(i * 32 * p.W1Bits, 32 * p.W1Bits));
            }

            Keccak.Hash(Keccak.RateShake256, Keccak.SuffixShake, cTilde, mu[..MlDsaParameters.TrSize], w1Bytes);
            SampleInBall(p, cTilde, c);
            c.CopyTo(cHat);
            MlDsaRing.Ntt(cHat);

            int fail = 0;
            for (int j = 0; j < l; j++)
            {
                // z = y + c s1; every coefficient is checked, none stops the loop
                ProductInv(cHat, work.Poly(s1Idx + j), cs);
                Span<int> y = work.Poly(yIdx + j);
                Span<int> z = work.Poly(zIdx + j);
                for (int n = 0; n < N; n++)
                {
                    int zn = y[n] + MlDsaRing.Centred(MlDsaRing.Freeze(cs[n]));
                    z[n] = zn;
                    fail |= MlDsaRing.AbsAtLeast(zn, zBound);
                }
            }

            int hintCount = 0;
            for (int i = 0; i < k; i++)
            {
                // r0 = LowBits(w - c s2), the hint from (w - c s2, c t0)
                ProductInv(cHat, work.Poly(s2Idx + i), cs);
                Span<int> w = work.Poly(wIdx + i);
                for (int n = 0; n < N; n++)
                {
                    v[n] = MlDsaRing.Freeze(w[n] - MlDsaRing.Centred(MlDsaRing.Freeze(cs[n])));
                }

                ProductInv(cHat, work.Poly(t0Idx + i), cs);
                Span<int> h = work.Poly(hIdx + i);
                for (int n = 0; n < N; n++)
                {
                    int ct0 = MlDsaRing.Centred(MlDsaRing.Freeze(cs[n]));
                    MlDsaRing.Decompose(v[n], gamma2, out int v1, out int r0);
                    fail |= MlDsaRing.AbsAtLeast(r0, r0Bound);
                    fail |= MlDsaRing.AbsAtLeast(ct0, gamma2);
                    // MakeHint(-ct0, w - cs2 + ct0): the high bits of (v + ct0) against those of v
                    int r1 = MlDsaRing.HighBits(MlDsaRing.Freeze(v[n] + ct0), gamma2);
                    int diff = r1 ^ v1;
                    int hn = (int)(((uint)(diff | -diff)) >> 31);
                    h[n] = hn;
                    hintCount += hn;
                }
            }

            fail |= (p.Omega - hintCount) >> 31;
            done = fail == 0;
        }

        bool result = done;
        if (done && !probe)
        {
            EncodeSignature(p, cTilde, work.Polys(zIdx, l), work.Polys(hIdx, k), signature);
        }

        CryptographicOperations.ZeroMemory(rho2);
        return result;
    }

    // c-hat o s-hat, back out of the NTT domain: the true product c * s in R_q (Reduce32 not needed: one product).
    private static void ProductInv(ReadOnlySpan<int> cHat, ReadOnlySpan<int> sHat, Span<int> destination)
    {
        for (int n = 0; n < N; n++)
        {
            destination[n] = MlDsaRing.MontMul(cHat[n], sHat[n]);
        }

        MlDsaRing.InvNtt(destination);
    }

    // sigEncode (Algorithm 26): c-tilde || BitPack(z, gamma1 - 1, gamma1) || HintBitPack(h)
    private static void EncodeSignature(MlDsaParameters p, ReadOnlySpan<byte> cTilde, ReadOnlySpan<int> z, ReadOnlySpan<int> h, Span<byte> signature)
    {
        cTilde.CopyTo(signature);
        int offset = p.CTildeSize;
        Span<int> tmp = stackalloc int[N]; // fixed small buffer
        int zBytes = 32 * p.Gamma1Bits;
        for (int j = 0; j < p.L; j++)
        {
            for (int n = 0; n < N; n++)
            {
                tmp[n] = p.Gamma1 - z[(j * N) + n];
            }

            Pack(tmp, p.Gamma1Bits, signature.Slice(offset, zBytes));
            offset += zBytes;
        }

        // Algorithm 20 HintBitPack: the positions of the set bits row by row, then the running count after each row.
        Span<byte> hints = signature.Slice(offset, p.Omega + p.K);
        hints.Clear();
        int index = 0;
        for (int i = 0; i < p.K; i++)
        {
            for (int n = 0; n < N; n++)
            {
                if (h[(i * N) + n] != 0)
                {
                    hints[index++] = (byte)n;
                }
            }

            hints[p.Omega + i] = (byte)index;
        }
    }

    // ---- verification ----

    /// <summary>
    /// ML-DSA.Verify_internal (Algorithm 8) from the public key and mu. Rejects a wrong length, a malformed or non-canonical hint
    /// (Algorithm 21: counts out of order or above omega, positions not strictly increasing within a row, non-zero padding), a z that
    /// is not below gamma1 - beta, and a commitment hash that differs. Public data only: no timing claim is made.
    /// </summary>
    internal static bool Verify(MlDsaParameters p, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> mu, ReadOnlySpan<byte> signature)
    {
        if (publicKey.Length != p.PublicKeySize || signature.Length != p.SignatureSize || mu.Length != MlDsaParameters.TrSize)
        {
            return false;
        }

        int k = p.K;
        int l = p.L;
        using var work = new MlDsaWork(l + 4 + k);
        Span<int> zHat = work.Polys(0, l);
        Span<int> a = work.Poly(l);
        Span<int> acc = work.Poly(l + 1);
        Span<int> c = work.Poly(l + 2);
        Span<int> t = work.Poly(l + 3);
        Span<int> h = work.Polys(l + 4, k);

        ReadOnlySpan<byte> cTilde = signature[..p.CTildeSize];
        int offset = p.CTildeSize;
        int zBytes = 32 * p.Gamma1Bits;
        int zBound = p.Gamma1 - p.Beta;
        for (int j = 0; j < l; j++)
        {
            Span<int> z = zHat.Slice(j * N, N);
            Unpack(signature.Slice(offset, zBytes), p.Gamma1Bits, z);
            offset += zBytes;
            for (int n = 0; n < N; n++)
            {
                z[n] = p.Gamma1 - z[n];
                if (z[n] >= zBound || z[n] <= -zBound)
                {
                    return false; // ||z||inf must be below gamma1 - beta
                }
            }
        }

        if (!DecodeHints(p, signature.Slice(offset, p.Omega + k), h))
        {
            return false;
        }

        for (int j = 0; j < l; j++)
        {
            MlDsaRing.Ntt(zHat.Slice(j * N, N));
        }

        SampleInBall(p, cTilde, c);
        MlDsaRing.Ntt(c);
        ReadOnlySpan<byte> rho = publicKey[..32];
        Span<byte> w1Bytes = stackalloc byte[k * 32 * p.W1Bits];
        for (int i = 0; i < k; i++)
        {
            // w'approx = NTT^-1(A o NTT(z) - NTT(c) o NTT(t1 * 2^d))
            acc.Clear();
            for (int j = 0; j < l; j++)
            {
                SampleNtt(rho, (byte)j, (byte)i, a);
                MlDsaRing.MulAdd(acc, a, zHat.Slice(j * N, N));
            }

            Unpack(publicKey.Slice(32 + (i * 320), 320), 10, t);
            for (int n = 0; n < N; n++)
            {
                t[n] <<= MlDsaParameters.D;
            }

            MlDsaRing.Ntt(t);
            for (int n = 0; n < N; n++)
            {
                acc[n] -= MlDsaRing.MontMul(c[n], t[n]);
                acc[n] = MlDsaRing.Reduce32(acc[n]);
            }

            MlDsaRing.InvNtt(acc);
            Span<int> hi = h.Slice(i * N, N);
            for (int n = 0; n < N; n++)
            {
                t[n] = MlDsaRing.UseHint(hi[n], MlDsaRing.Freeze(acc[n]), p.Gamma2);
            }

            Pack(t, p.W1Bits, w1Bytes.Slice(i * 32 * p.W1Bits, 32 * p.W1Bits));
        }

        Span<byte> cTilde2 = stackalloc byte[p.CTildeSize];
        Keccak.Hash(Keccak.RateShake256, Keccak.SuffixShake, cTilde2, mu, w1Bytes);
        return CryptographicOperations.FixedTimeEquals(cTilde, cTilde2);
    }

    // HintBitUnpack (Algorithm 21), refusing every non-canonical encoding.
    private static bool DecodeHints(MlDsaParameters p, ReadOnlySpan<byte> y, Span<int> h)
    {
        h.Clear();
        int index = 0;
        for (int i = 0; i < p.K; i++)
        {
            int end = y[p.Omega + i];
            if (end < index || end > p.Omega)
            {
                return false;
            }

            int first = index;
            while (index < end)
            {
                if (index > first && y[index - 1] >= y[index])
                {
                    return false; // positions in a row must strictly increase
                }

                h[(i * N) + y[index]] = 1;
                index++;
            }
        }

        for (int i = index; i < p.Omega; i++)
        {
            if (y[i] != 0)
            {
                return false; // unused slots must be zero
            }
        }

        return true;
    }

}
