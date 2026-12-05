using System.Buffers.Binary;
using System.Security.Cryptography;

namespace RecursiveAI.OneCrypto.Primitives;

/// <summary>
/// Where a stateful hash-based signing key (LMS, HSS, XMSS, XMSS^MT) records which one-time leaves it has handed out.
/// </summary>
/// <remarks>
/// <para>Signing with the same one-time leaf twice breaks these schemes (NIST SP 800-208 section 9.1). A key therefore
/// reserves a leaf here <b>before</b> it computes anything with that leaf, and a reservation never goes back: when
/// <see cref="Reserve"/> returns, the advanced counter is durable, so a crash or power loss between the reservation and the
/// signature wastes leaves but can never make the next run hand out the same leaf again (SP 800-208 section 8.1: the
/// incremented index is stored in nonvolatile storage before a signature is exported).</para>
/// <para>One store belongs to one key. The counter is the key's leaf index; for HSS and XMSS^MT it is the global index over
/// the bottom-layer leaves, so one number carries the whole multi-tree state.</para>
/// <para>An implementation must make <see cref="Reserve"/> atomic with respect to every other caller that can reach the same
/// state, in this process and in others, and must not return before the new value is durable. Implementations must never
/// lower the counter.</para>
/// </remarks>
public interface ISignatureStateStore
{
    /// <summary>
    /// Durably reserves up to <paramref name="requested"/> consecutive leaves, starting at the first leaf not reserved yet.
    /// </summary>
    /// <param name="capacity">The number of leaves the key has in total. A store records it on first use and refuses a different
    /// value afterwards.</param>
    /// <param name="requested">How many leaves the caller would like; at least 1.</param>
    /// <param name="first">The index of the first reserved leaf; 0 when nothing was reserved.</param>
    /// <returns>How many leaves were reserved: <paramref name="requested"/>, fewer if the key is nearly exhausted, or 0 when it is
    /// exhausted.</returns>
    /// <exception cref="SignatureStateException">The store is damaged or belongs to a key with a different capacity.</exception>
    ulong Reserve(ulong capacity, ulong requested, out ulong first);

    /// <summary>The index of the first leaf that has not been reserved. Reading it does not reserve anything.</summary>
    /// <param name="capacity">The key's capacity, as for <see cref="Reserve"/>.</param>
    /// <exception cref="SignatureStateException">The store is damaged or belongs to a key with a different capacity.</exception>
    ulong NextUnreserved(ulong capacity);

    /// <summary>
    /// Durably moves the first unreserved leaf forward to at least <paramref name="minimum"/>; it never moves backwards. Used when a key
    /// is imported from a serialisation that records a counter.
    /// </summary>
    /// <param name="capacity">The key's capacity.</param>
    /// <param name="minimum">The wanted minimum, at most <paramref name="capacity"/>.</param>
    void AdvanceTo(ulong capacity, ulong minimum);
}

/// <summary>Thrown when a stateful signing key has no unused leaf left. Nothing was signed.</summary>
public sealed class SignatureStateExhaustedException : CryptographicException
{
    /// <summary>Creates the exception.</summary>
    public SignatureStateExhaustedException()
        : base("The stateful signing key has used every one-time leaf; it cannot sign again.")
    {
    }
}

/// <summary>Thrown when a signature state store is damaged, or does not match the key that uses it. Nothing was signed.</summary>
public sealed class SignatureStateException : CryptographicException
{
    /// <summary>Creates the exception.</summary>
    /// <param name="message">What is wrong.</param>
    public SignatureStateException(string message)
        : base(message)
    {
    }
}

/// <summary>
/// A <see cref="ISignatureStateStore"/> that lives in memory: for tests and for keys whose lifetime is the process. A restart
/// forgets everything, so never use it for a key that is stored anywhere.
/// </summary>
public sealed class InMemorySignatureStateStore : ISignatureStateStore
{
    private readonly object _lock = new();
    private ulong _next;
    private ulong _capacity;

    /// <summary>Creates a store whose first unreserved leaf is <paramref name="next"/>.</summary>
    /// <param name="next">The first leaf to hand out; 0 for a new key.</param>
    public InMemorySignatureStateStore(ulong next = 0)
    {
        _next = next;
    }

    /// <inheritdoc />
    public ulong Reserve(ulong capacity, ulong requested, out ulong first)
    {
        lock (_lock)
        {
            Bind(capacity);
            return SignatureStateMath.Take(ref _next, capacity, requested, out first);
        }
    }

    /// <inheritdoc />
    public ulong NextUnreserved(ulong capacity)
    {
        lock (_lock)
        {
            Bind(capacity);
            return _next;
        }
    }

    /// <inheritdoc />
    public void AdvanceTo(ulong capacity, ulong minimum)
    {
        lock (_lock)
        {
            Bind(capacity);
            if (minimum > capacity)
            {
                throw new SignatureStateException("The counter is beyond the key's capacity.");
            }

            if (minimum > _next)
            {
                _next = minimum;
            }
        }
    }

    private void Bind(ulong capacity)
    {
        if (_next > capacity)
        {
            // A counter beyond the capacity cannot belong to this key, and would make "remaining" wrap around to a huge number.
            throw new SignatureStateException("The store's counter is beyond the key's capacity.");
        }

        if (_capacity == 0)
        {
            _capacity = capacity;
        }
        else if (_capacity != capacity)
        {
            throw new SignatureStateException("The store belongs to a key with a different capacity.");
        }
    }
}

/// <summary>
/// A <see cref="ISignatureStateStore"/> kept in a small file, for applications and the command line.
/// </summary>
/// <remarks>
/// <para><b>Crash safety.</b> The file holds two 32-byte records, each with a sequence number, the counter, the capacity and a
/// check value. A reservation overwrites the record that is <em>not</em> the newest valid one, flushes it to the device
/// (<see cref="FileStream.Flush(bool)"/> with <c>flushToDisk</c>) and only then returns. A write torn by a crash can damage only the
/// record being written; the other still holds the previous counter, which is lower, so a torn reservation at worst
/// repeats a reservation that was never acted on. When the file cannot be read as at least one valid record it is reported, never
/// silently reset to zero.</para>
/// <para><b>Sharing.</b> Every operation opens the file exclusively (no sharing) and retries for a short time, and a lock covers
/// callers in this process, so concurrent signers, threads or processes cannot take the same leaf.</para>
/// <para><b>Limits.</b> The guarantee is as good as the file system's honouring of a flush. The directory entry of a new file is
/// not flushed separately: create the file (see <see cref="Create"/>) before the key is used. Copying the file, restoring a backup
/// or placing it on a network file system without working locks voids the guarantee.</para>
/// </remarks>
public sealed class FileSignatureStateStore : ISignatureStateStore
{
    private const int RecordSize = 32;
    private static readonly byte[] Magic = "OCSTATE1"u8.ToArray();
    private readonly object _lock = new();
    private readonly string _path;
    private readonly TimeSpan _lockTimeout;

    private FileSignatureStateStore(string path, TimeSpan lockTimeout)
    {
        _path = path;
        _lockTimeout = lockTimeout;
    }

    /// <summary>Creates the state file for a new key, with the first leaf at 0. Fails if the file already exists.</summary>
    /// <param name="path">The file to create.</param>
    /// <param name="capacity">The key's number of leaves, recorded so a different key cannot use the file.</param>
    /// <param name="lockTimeout">How long an operation waits for another holder of the file; 10 seconds when omitted.</param>
    /// <exception cref="IOException">The file exists or cannot be written.</exception>
    public static FileSignatureStateStore Create(string path, ulong capacity, TimeSpan? lockTimeout = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        using (var fs = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.WriteThrough))
        {
            Span<byte> both = stackalloc byte[RecordSize * 2]; // fixed small buffer
            both.Clear();
            Encode(both[..RecordSize], 1, 0, capacity);
            Encode(both[RecordSize..], 0, 0, capacity);
            fs.Write(both);
            fs.Flush(flushToDisk: true);
        }

        return new FileSignatureStateStore(path, lockTimeout ?? TimeSpan.FromSeconds(10));
    }

    /// <summary>Opens an existing state file.</summary>
    /// <param name="path">The file.</param>
    /// <param name="lockTimeout">How long an operation waits for another holder of the file; 10 seconds when omitted.</param>
    /// <exception cref="FileNotFoundException">There is no such file.</exception>
    public static FileSignatureStateStore Open(string path, TimeSpan? lockTimeout = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        if (!File.Exists(path))
        {
            throw new FileNotFoundException("The signature state file does not exist.", path);
        }

        return new FileSignatureStateStore(path, lockTimeout ?? TimeSpan.FromSeconds(10));
    }

    /// <inheritdoc />
    public ulong Reserve(ulong capacity, ulong requested, out ulong first)
    {
        ulong taken = 0;
        ulong firstLeaf = 0;
        Update(capacity, (ref ulong next) => taken = SignatureStateMath.Take(ref next, capacity, requested, out firstLeaf), write: true);
        first = firstLeaf;
        return taken;
    }

    /// <inheritdoc />
    public ulong NextUnreserved(ulong capacity)
    {
        ulong value = 0;
        Update(capacity, (ref ulong next) => value = next, write: false);
        return value;
    }

    /// <inheritdoc />
    public void AdvanceTo(ulong capacity, ulong minimum)
    {
        if (minimum > capacity)
        {
            throw new SignatureStateException("The counter is beyond the key's capacity.");
        }

        Update(capacity, (ref ulong current) =>
        {
            if (minimum > current)
            {
                current = minimum;
            }
        }, write: true);
    }

    private delegate void Change(ref ulong next);

    private void Update(ulong capacity, Change change, bool write)
    {
        lock (_lock)
        {
            using FileStream fs = OpenExclusive();
            Span<byte> both = stackalloc byte[RecordSize * 2]; // fixed small buffer
            fs.Position = 0;
            if (fs.Read(both) < both.Length || fs.Length < both.Length)
            {
                // A truncated file is damage like any other: report it as such, never as a bare end-of-stream error.
                throw new SignatureStateException("The signature state file is truncated; it is damaged and the key must not be used.");
            }
            bool okA = Decode(both[..RecordSize], out ulong seqA, out ulong nextA, out ulong capA);
            bool okB = Decode(both[RecordSize..], out ulong seqB, out ulong nextB, out ulong capB);
            if (!okA && !okB)
            {
                throw new SignatureStateException("The signature state file has no valid record; it is damaged and the key must not be used.");
            }

            // The newest valid record is the current state; the other record is the one to overwrite.
            bool newestIsA = okA && (!okB || seqA >= seqB);
            ulong seq = newestIsA ? seqA : seqB;
            ulong next = newestIsA ? nextA : nextB;
            ulong cap = newestIsA ? capA : capB;
            if (cap != capacity)
            {
                throw new SignatureStateException("The signature state file belongs to a key with a different capacity.");
            }

            ulong before = next;
            change(ref next);
            if (!write || next == before)
            {
                return;
            }

            Span<byte> record = stackalloc byte[RecordSize]; // fixed small buffer
            Encode(record, seq + 1, next, cap);
            fs.Position = newestIsA ? RecordSize : 0;
            fs.Write(record);
            fs.Flush(flushToDisk: true);
        }
    }

    private FileStream OpenExclusive()
    {
        long start = System.Diagnostics.Stopwatch.GetTimestamp();
        int delayMs = 1;
        while (true)
        {
            try
            {
                return new FileStream(_path, FileMode.Open, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.WriteThrough);
            }
            catch (IOException) when (System.Diagnostics.Stopwatch.GetElapsedTime(start) < _lockTimeout && File.Exists(_path))
            {
                // Another process or thread holds the file for its own reservation; wait and retry.
                Thread.Sleep(delayMs);
                delayMs = Math.Min(delayMs * 2, 50);
            }
        }
    }

    private static void Encode(Span<byte> record, ulong seq, ulong next, ulong capacity)
    {
        BinaryPrimitives.WriteUInt64BigEndian(record, seq);
        BinaryPrimitives.WriteUInt64BigEndian(record[8..], next);
        BinaryPrimitives.WriteUInt64BigEndian(record[16..], capacity);
        Span<byte> hash = stackalloc byte[32]; // fixed small buffer
        Check(record[..24], hash);
        hash[..8].CopyTo(record[24..]);
    }

    private static bool Decode(ReadOnlySpan<byte> record, out ulong seq, out ulong next, out ulong capacity)
    {
        seq = BinaryPrimitives.ReadUInt64BigEndian(record);
        next = BinaryPrimitives.ReadUInt64BigEndian(record[8..]);
        capacity = BinaryPrimitives.ReadUInt64BigEndian(record[16..]);
        Span<byte> hash = stackalloc byte[32]; // fixed small buffer
        Check(record[..24], hash);
        return seq != 0 && next <= capacity && record[24..].SequenceEqual(hash[..8]); // public data
    }

    private static void Check(ReadOnlySpan<byte> body, Span<byte> hash)
    {
        Span<byte> input = stackalloc byte[Magic.Length + 24]; // fixed small buffer
        Magic.CopyTo(input);
        body.CopyTo(input[Magic.Length..]);
        SHA256.HashData(input, hash);
    }
}

internal static class SignatureStateMath
{
    /// <summary>Takes up to <paramref name="requested"/> leaves from <paramref name="next"/>, never past <paramref name="capacity"/>.</summary>
    public static ulong Take(ref ulong next, ulong capacity, ulong requested, out ulong first)
    {
        if (requested == 0)
        {
            throw new ArgumentOutOfRangeException(nameof(requested), "At least one leaf must be requested.");
        }

        first = next;
        ulong remaining = next >= capacity ? 0 : capacity - next;
        ulong count = Math.Min(requested, remaining);
        next += count;
        if (count == 0)
        {
            first = 0;
        }

        return count;
    }
}
