using System.Buffers.Binary;
using System.Security.Cryptography;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Tests.Primitives;

/// <summary>
/// The state guarantees of stateful signing keys (NIST SP 800-208 sections 8.1 and 9.1): a leaf is reserved durably before it is used, a
/// crash between the two never lets a leaf be used twice, concurrent signers never collide, and an exhausted key fails with a typed error.
/// </summary>
public class SignatureStateTests
{
    private static readonly byte[] Message = "state"u8.ToArray();
    private static readonly LmsParameters Small = new(LmsType.Sha256M24H5, LmotsType.Sha256N24W1); // 32 leaves, cheap to build

    private static uint Leaf(byte[] lmsSignature) => BinaryPrimitives.ReadUInt32BigEndian(lmsSignature);

    private static string NewStatePath() => Path.Combine(ToolRunner.TempDir("state"), "key.state");

    [Fact]
    public void InMemoryStoreHandsOutEachLeafOnceAndStopsAtCapacity()
    {
        var store = new InMemorySignatureStateStore();
        Assert.Equal(3UL, store.Reserve(10, 3, out ulong first));
        Assert.Equal(0UL, first);
        Assert.Equal(3UL, store.Reserve(10, 3, out first));
        Assert.Equal(3UL, first);
        Assert.Equal(4UL, store.Reserve(10, 100, out first)); // fewer than asked when nearly exhausted
        Assert.Equal(6UL, first);
        Assert.Equal(0UL, store.Reserve(10, 1, out _));
        Assert.Equal(10UL, store.NextUnreserved(10));
        store.AdvanceTo(10, 4); // never backwards
        Assert.Equal(10UL, store.NextUnreserved(10));
        Assert.Throws<SignatureStateException>(() => store.NextUnreserved(11));
        Assert.Throws<ArgumentOutOfRangeException>(() => store.Reserve(10, 0, out _));
    }

    [Fact]
    public void ExhaustedKeyThrowsTheTypedErrorAndSignsNothing()
    {
        using LmsPrivateKey key = LmsPrivateKey.Generate(Small, new InMemorySignatureStateStore(30));
        Assert.Equal(2UL, key.RemainingSignatures);
        Assert.Equal(30U, Leaf(key.Sign(Message)));
        Assert.Equal(31U, Leaf(key.Sign(Message)));
        Assert.Equal(0UL, key.RemainingSignatures);
        Assert.Throws<SignatureStateExhaustedException>(() => key.Sign(Message));
        Assert.Throws<SignatureStateExhaustedException>(() => key.Sign(Message));
    }

    [Fact]
    public void ExhaustedHssAndXmssKeysAlsoFailClosed()
    {
        using HssPrivateKey hss = HssPrivateKey.Generate([Small, Small], new InMemorySignatureStateStore(1023));
        Assert.True(Hss.Verify(hss.PublicKey, Message, hss.Sign(Message)));
        Assert.Throws<SignatureStateExhaustedException>(() => hss.Sign(Message));
        using XmssMtPrivateKey mt = XmssMtPrivateKey.Generate(XmssMtType.Sha2H20D4N192, new InMemorySignatureStateStore((1UL << 20) - 1));
        Assert.True(XmssMt.Verify(mt.PublicKey, Message, mt.Sign(Message)));
        Assert.Equal(0UL, mt.RemainingSignatures);
        Assert.Throws<SignatureStateExhaustedException>(() => mt.Sign(Message));
    }

    [Fact]
    public void LeafIsDurableBeforeTheSignatureIsReleased()
    {
        string path = NewStatePath();
        FileSignatureStateStore store = FileSignatureStateStore.Create(path, 32);
        using LmsPrivateKey key = LmsPrivateKey.Generate(Small, store);
        for (int i = 0; i < 5; i++)
        {
            byte[] sig = key.Sign(Message);

            // A second, independent reader of the file sees the leaf as taken the moment Sign has returned.
            FileSignatureStateStore reader = FileSignatureStateStore.Open(path);
            Assert.True(reader.NextUnreserved(32) > Leaf(sig));
            Assert.Equal((ulong)Leaf(sig) + 1, reader.NextUnreserved(32));
        }
    }

    [Fact]
    public void RecordsInOrderAreWrittenBeforeUse()
    {
        // The wrapper checks the order of events itself: Reserve must have returned before any signature exists.
        var events = new List<string>();
        var store = new RecordingStore(new InMemorySignatureStateStore(), events);
        using LmsPrivateKey key = LmsPrivateKey.Generate(Small, store);
        events.Clear();
        byte[] sig = key.Sign(Message);
        events.Add("released");
        Assert.Equal(["reserve:1", "released"], events);
        Assert.Equal(0U, Leaf(sig));
    }

    [Fact]
    public void CrashBetweenReservationAndSignatureNeverReusesALeaf()
    {
        string path = NewStatePath();
        var used = new List<uint>();
        var crashing = new CrashingStore(FileSignatureStateStore.Create(path, 32));
        using LmsPrivateKey key = LmsPrivateKey.Generate(Small, crashing);
        byte[] saved = key.Export(); // a backup taken before any signature, as a deployment might keep

        used.Add(Leaf(key.Sign(Message)));
        used.Add(Leaf(key.Sign(Message)));

        // The process "dies" after the third reservation was made durable, before it produced anything.
        crashing.CrashAfterNextReserve = true;
        Assert.Throws<IOException>(() => key.Sign(Message));

        // Restart: a new store object over the same file and the old backup, whose counter (0) is behind the file's (3).
        FileSignatureStateStore reopened = FileSignatureStateStore.Open(path);
        using LmsPrivateKey restarted = LmsPrivateKey.Import(saved, reopened);
        Assert.Equal(29UL, restarted.RemainingSignatures);
        for (int i = 0; i < 4; i++)
        {
            used.Add(Leaf(restarted.Sign(Message)));
        }

        Assert.Equal(used.Count, used.Distinct().Count());
        Assert.Equal([0U, 1U, 3U, 4U, 5U, 6U], used); // leaf 2 was lost, never reused
    }

    [Fact]
    public void BatchedReservationLosesTheUnusedPartOfTheBatchAtACrash()
    {
        string path = NewStatePath();
        using LmsPrivateKey key = LmsPrivateKey.Generate(Small, FileSignatureStateStore.Create(path, 32), reservationSize: 8);
        Assert.Equal(0U, Leaf(key.Sign(Message)));
        Assert.Equal(1U, Leaf(key.Sign(Message)));
        Assert.Equal(30UL, key.RemainingSignatures); // 32 - 2 used; the other six of the batch are still this key's

        // Another process's view: eight leaves are gone from the file already.
        Assert.Equal(8UL, FileSignatureStateStore.Open(path).NextUnreserved(32));
        using LmsPrivateKey next = LmsPrivateKey.Import(key.Export(), FileSignatureStateStore.Open(path));
        Assert.Equal(8U, Leaf(next.Sign(Message)));
    }

    [Fact]
    public void ConcurrentSignersOnOneStoreNeverCollide()
    {
        var store = new InMemorySignatureStateStore();
        using LmsPrivateKey first = LmsPrivateKey.Generate(Small, store);
        RunSigners(first.Export(), () => store, 4, out List<uint> leaves, out int exhausted);
        Assert.Equal(Enumerable.Range(0, 32).Select(i => (uint)i).ToList(), leaves.Order().ToList());
        Assert.Equal(4, exhausted);
    }

    [Fact]
    public void ConcurrentSignersOnOneFileNeverCollide()
    {
        string path = NewStatePath();
        FileSignatureStateStore creator = FileSignatureStateStore.Create(path, 32);
        using LmsPrivateKey first = LmsPrivateKey.Generate(Small, creator);

        // Each signer has its own store object over the same file, as separate processes would.
        RunSigners(first.Export(), () => FileSignatureStateStore.Open(path), 4, out List<uint> leaves, out int exhausted);
        Assert.Equal(Enumerable.Range(0, 32).Select(i => (uint)i).ToList(), leaves.Order().ToList());
        Assert.Equal(4, exhausted);
    }

    private static void RunSigners(byte[] exported, Func<ISignatureStateStore> storeFor, int count, out List<uint> leaves, out int exhausted)
    {
        var all = new List<uint>();
        int done = 0;
        var gate = new object();
        Thread[] threads = Enumerable.Range(0, count).Select(_ => new Thread(() =>
        {
            using LmsPrivateKey key = LmsPrivateKey.Import(exported, storeFor());
            while (true)
            {
                try
                {
                    uint leaf = Leaf(key.Sign(Message));
                    lock (gate)
                    {
                        all.Add(leaf);
                    }
                }
                catch (SignatureStateExhaustedException)
                {
                    Interlocked.Increment(ref done);
                    return;
                }
            }
        })).ToArray();
        foreach (Thread t in threads)
        {
            t.Start();
        }

        foreach (Thread t in threads)
        {
            t.Join();
        }

        leaves = all;
        exhausted = done;
    }

    [Fact]
    public void FileStoreSurvivesATornNewestRecordAndRefusesGarbage()
    {
        string path = NewStatePath();
        FileSignatureStateStore store = FileSignatureStateStore.Create(path, 100);
        Assert.Equal(5UL, store.Reserve(100, 5, out _));
        Assert.Equal(3UL, store.Reserve(100, 3, out _));
        Assert.Equal(8UL, store.NextUnreserved(100));

        // Tear the newest record (as a crash in the middle of its write would): the previous record, 5, takes over.
        byte[] file = File.ReadAllBytes(path);
        int newest = BinaryPrimitives.ReadUInt64BigEndian(file) > BinaryPrimitives.ReadUInt64BigEndian(file.AsSpan(32)) ? 0 : 32;
        file[newest + 10] ^= 0xFF;
        File.WriteAllBytes(path, file);
        Assert.Equal(5UL, FileSignatureStateStore.Open(path).NextUnreserved(100));

        // With both records damaged the store reports it instead of starting over.
        file = File.ReadAllBytes(path);
        file[(newest ^ 32) + 10] ^= 0xFF;
        File.WriteAllBytes(path, file);
        Assert.Throws<SignatureStateException>(() => FileSignatureStateStore.Open(path).NextUnreserved(100));
        Assert.Throws<SignatureStateException>(() => FileSignatureStateStore.Open(path).Reserve(100, 1, out _));
    }

    [Fact]
    public void StoreRefusesAKeyOfAnotherSize()
    {
        string path = NewStatePath();
        FileSignatureStateStore store = FileSignatureStateStore.Create(path, 32);
        Assert.Throws<SignatureStateException>(() => store.NextUnreserved(1024));
        Assert.Throws<IOException>(() => FileSignatureStateStore.Create(path, 32));
        Assert.Throws<SignatureStateException>(() => HssPrivateKey.Generate([Small, Small], FileSignatureStateStore.Open(path)));
        Assert.Throws<FileNotFoundException>(() => FileSignatureStateStore.Open(path + ".missing"));
    }

    [Fact]
    public void ImportMovesTheStoreForwardAndNeverBack()
    {
        using LmsPrivateKey key = LmsPrivateKey.Generate(Small, new InMemorySignatureStateStore());
        for (int i = 0; i < 6; i++)
        {
            key.Sign(Message);
        }

        byte[] exported = key.Export();

        // A fresh store catches up with the counter inside the export, so the copy cannot repeat leaves 0-5.
        using LmsPrivateKey copy = LmsPrivateKey.Import(exported, new InMemorySignatureStateStore());
        Assert.Equal(6U, Leaf(copy.Sign(Message)));
        Assert.True(Lms.Verify(key.PublicKey, Message, copy.Sign(Message)));

        // A store that is already ahead is kept.
        using LmsPrivateKey ahead = LmsPrivateKey.Import(exported, new InMemorySignatureStateStore(20));
        Assert.Equal(20U, Leaf(ahead.Sign(Message)));
    }

    [Fact]
    public void ExportedKeysRoundTripForEveryKind()
    {
        using HssPrivateKey hss = HssPrivateKey.Generate([Small, Small], new InMemorySignatureStateStore());
        for (int i = 0; i < 33; i++)
        {
            hss.Sign(Message);
        }

        using HssPrivateKey hss2 = HssPrivateKey.Import(hss.Export(), new InMemorySignatureStateStore());
        Assert.Equal(hss.PublicKey.ToArray(), hss2.PublicKey.ToArray());
        Assert.Equal(hss.RemainingSignatures, hss2.RemainingSignatures);
        Assert.True(Hss.Verify(hss.PublicKey, Message, hss2.Sign(Message)));

        using XmssMtPrivateKey mt = XmssMtPrivateKey.Generate(XmssMtType.Sha2H20D4N192, new InMemorySignatureStateStore());
        mt.Sign(Message);
        using XmssMtPrivateKey mt2 = XmssMtPrivateKey.Import(mt.Export(), new InMemorySignatureStateStore());
        Assert.Equal(mt.PublicKey.ToArray(), mt2.PublicKey.ToArray());
        Assert.True(XmssMt.Verify(mt.PublicKey, Message, mt2.Sign(Message)));

        byte[] blob = hss.Export();
        blob[20] ^= 1;
        Assert.Throws<CryptographicException>(() => HssPrivateKey.Import(blob, new InMemorySignatureStateStore()));
        byte[] truncated = blob.AsSpan(0, 30).ToArray();
        Assert.Throws<CryptographicException>(() => HssPrivateKey.Import(truncated, new InMemorySignatureStateStore()));
        Assert.Throws<CryptographicException>(() => XmssPrivateKey.Import(mt.Export(), new InMemorySignatureStateStore())); // wrong kind
        Assert.Throws<CryptographicException>(() => LmsPrivateKey.Import(hss.Export(), new InMemorySignatureStateStore())); // two levels
    }

    [Fact]
    public void ImportedKeyWithTheWrongSeedIsCaughtAtFirstUse()
    {
        using LmsPrivateKey key = LmsPrivateKey.Generate(Small, new InMemorySignatureStateStore());
        byte[] blob = key.Export();
        int seedAt = 2 + 8; // version, level count, one pair of type codes, then the seed
        blob[seedAt] ^= 1;
        SHA256.HashData(blob.AsSpan(0, blob.Length - 8)).AsSpan(0, 8).CopyTo(blob.AsSpan(blob.Length - 8)); // a damaged seed with a valid check value
        using LmsPrivateKey bad = LmsPrivateKey.Import(blob, new InMemorySignatureStateStore());
        Assert.Throws<CryptographicException>(() => bad.Sign(Message));
    }

    private sealed class RecordingStore(ISignatureStateStore inner, List<string> events) : ISignatureStateStore
    {
        public ulong Reserve(ulong capacity, ulong requested, out ulong first)
        {
            ulong n = inner.Reserve(capacity, requested, out first);
            events.Add($"reserve:{n}");
            return n;
        }

        public ulong NextUnreserved(ulong capacity) => inner.NextUnreserved(capacity);

        public void AdvanceTo(ulong capacity, ulong minimum) => inner.AdvanceTo(capacity, minimum);
    }

    private sealed class CrashingStore(ISignatureStateStore inner) : ISignatureStateStore
    {
        public bool CrashAfterNextReserve { get; set; }

        public ulong Reserve(ulong capacity, ulong requested, out ulong first)
        {
            ulong n = inner.Reserve(capacity, requested, out first);
            if (CrashAfterNextReserve)
            {
                CrashAfterNextReserve = false;
                throw new IOException("simulated crash after the reservation was durable");
            }

            return n;
        }

        public ulong NextUnreserved(ulong capacity) => inner.NextUnreserved(capacity);

        public void AdvanceTo(ulong capacity, ulong minimum) => inner.AdvanceTo(capacity, minimum);
    }
}
