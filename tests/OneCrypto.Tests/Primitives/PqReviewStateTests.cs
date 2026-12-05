using System.Buffers.Binary;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Primitives.Fallback;

namespace OneCrypto.Tests.Primitives;

/// <summary>Findings of the review of the stateful-signature store that are not covered by <see cref="SignatureStateTests"/>.</summary>
public class PqReviewStateTests
{
    private static readonly byte[] Message = "state review"u8.ToArray();
    private static readonly LmsParameters Small = new(LmsType.Sha256M24H5, LmotsType.Sha256N24W1);

    private static string NewStatePath() => Path.Combine(ToolRunner.TempDir("state-review"), "key.state");

    private static uint Leaf(byte[] lmsSignature) => BinaryPrimitives.ReadUInt32BigEndian(lmsSignature);

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(31)]
    [InlineData(63)]
    public void ATruncatedStateFileIsReportedAsDamageNotAsAnIoError(int length)
    {
        string path = NewStatePath();
        FileSignatureStateStore.Create(path, 100).Reserve(100, 5, out _);
        byte[] file = File.ReadAllBytes(path);
        File.WriteAllBytes(path, file[..length]);
        FileSignatureStateStore store = FileSignatureStateStore.Open(path);
        Assert.Throws<SignatureStateException>(() => store.NextUnreserved(100));
        Assert.Throws<SignatureStateException>(() => store.Reserve(100, 1, out _));
    }

    [Fact]
    public void AStoreStartedBeyondTheKeysCapacityIsRefusedNotWrappedAround()
    {
        var store = new InMemorySignatureStateStore(50);
        Assert.Throws<SignatureStateException>(() => store.NextUnreserved(32));
        Assert.Throws<SignatureStateException>(() => store.Reserve(32, 1, out _));
        Assert.Throws<SignatureStateException>(() => LmsPrivateKey.Generate(Small, new InMemorySignatureStateStore(50)));
    }

    [Fact]
    public void ARestoredOlderExportCannotRepeatALeafWhenTheStoreHasMovedOn()
    {
        string path = NewStatePath();
        FileSignatureStateStore store = FileSignatureStateStore.Create(path, 32);
        using LmsPrivateKey key = LmsPrivateKey.Generate(Small, store);
        byte[] early = key.Export();
        var used = new List<uint> { Leaf(key.Sign(Message)), Leaf(key.Sign(Message)), Leaf(key.Sign(Message)) };

        // Importing the old export over the same store file must continue after the leaves already handed out.
        using LmsPrivateKey restored = LmsPrivateKey.Import(early, FileSignatureStateStore.Open(path));
        uint next = Leaf(restored.Sign(Message));
        Assert.DoesNotContain(next, used);
        Assert.Equal(3U, next);
    }

    [Fact]
    public void ABatchedKeyThatIsExportedHandsTheUnusedPartOfItsBatchToNobody()
    {
        var store = new InMemorySignatureStateStore();
        using LmsPrivateKey key = LmsPrivateKey.Generate(Small, store, reservationSize: 8);
        Assert.Equal(0U, Leaf(key.Sign(Message)));
        byte[] exported = key.Export(); // leaves 1..7 are reserved in the store and count as used
        using LmsPrivateKey copy = LmsPrivateKey.Import(exported, new InMemorySignatureStateStore());
        Assert.Equal(8U, Leaf(copy.Sign(Message)));
        Assert.Equal(1U, Leaf(key.Sign(Message))); // the original keeps its own batch
    }

    [Fact]
    public void AFailingStoreMeansNoSignatureIsReleased()
    {
        using LmsPrivateKey key = LmsPrivateKey.Generate(Small, new FailingStore(new InMemorySignatureStateStore()));
        Assert.Throws<IOException>(() => key.Sign(Message));
        using HssPrivateKey hss = HssPrivateKey.Generate([Small], new FailingStore(new InMemorySignatureStateStore()));
        Assert.Throws<IOException>(() => hss.Sign(Message));
        using XmssPrivateKey x = XmssPrivateKey.Generate(XmssType.Sha2H10N256, new FailingStore(new InMemorySignatureStateStore()));
        Assert.Throws<IOException>(() => x.Sign(Message));
    }

    [Fact]
    public void ConcurrentSignersOnOneKeyObjectNeverRepeatALeaf()
    {
        using LmsPrivateKey key = LmsPrivateKey.Generate(Small, new InMemorySignatureStateStore(), reservationSize: 3);
        var leaves = new System.Collections.Concurrent.ConcurrentBag<uint>();
        Parallel.For(0, 32, _ => leaves.Add(Leaf(key.Sign(Message))));
        Assert.Equal(Enumerable.Range(0, 32).Select(i => (uint)i), leaves.Order());
        Assert.Throws<SignatureStateExhaustedException>(() => key.Sign(Message));
    }

    private sealed class FailingStore(ISignatureStateStore inner) : ISignatureStateStore
    {
        public ulong Reserve(ulong capacity, ulong requested, out ulong first) => throw new IOException("disk full");

        public ulong NextUnreserved(ulong capacity) => inner.NextUnreserved(capacity);

        public void AdvanceTo(ulong capacity, ulong minimum) => inner.AdvanceTo(capacity, minimum);
    }
}

/// <summary>The incremental SHAKE sponge against the platform's one-shot SHAKE at every block boundary (the post-quantum algorithms depend on both squeezing and absorbing across blocks).</summary>
public class PqReviewKeccakTests
{
    [Fact]
    public void IncrementalAbsorbAndSqueezeMatchTheOneShotAtBlockBoundaries()
    {
        Assert.SkipUnless(System.Security.Cryptography.Shake128.IsSupported && System.Security.Cryptography.Shake256.IsSupported, "the platform has no SHAKE");
        var rng = new Random(20261205);
        foreach ((int rate, bool is128) in new[] { (Keccak.RateShake128, true), (Keccak.RateShake256, false) })
        {
            foreach (int length in new[] { 0, 1, rate - 1, rate, rate + 1, (2 * rate) - 1, 2 * rate, (2 * rate) + 1, (3 * rate) + 5 })
            {
                byte[] input = new byte[length];
                rng.NextBytes(input);
                foreach (int outLength in new[] { 1, rate - 1, rate, rate + 1, (2 * rate) + 3, 5 * rate })
                {
                    byte[] expected = is128 ? System.Security.Cryptography.Shake128.HashData(input, outLength) : System.Security.Cryptography.Shake256.HashData(input, outLength);
                    var xof = new KeccakXof(rate, Keccak.SuffixShake);
                    for (int at = 0; at < length;)
                    {
                        int n = Math.Min(length - at, 1 + rng.Next(rate + 3));
                        xof.Absorb(input.AsSpan(at, n));
                        at += n;
                    }

                    byte[] got = new byte[outLength];
                    for (int at = 0; at < outLength;)
                    {
                        int n = Math.Min(outLength - at, 1 + rng.Next(rate + 3));
                        xof.Squeeze(got.AsSpan(at, n));
                        at += n;
                    }

                    Assert.Equal(expected, got);
                    xof.Clear();
                }
            }
        }
    }
}
