using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace RecursiveAI.OneCrypto.Primitives.Internal;

/// <summary>
/// The working memory of one password hash, outside the garbage-collected heap, so that what one derivation used is there for
/// the next one, or given back to the system, without waiting for the collector. <see cref="Dispose"/> wipes it. A large block
/// is then kept for the next derivation of the same size, so that a busy server does not have the system map and clear the
/// same pages again for every password, and is freed once it has not been used for <see cref="IdleMilliseconds"/>. Spans from
/// <see cref="Slice{T}"/> must not be used after <see cref="Dispose"/>: dispose only when every thread that reads them has
/// finished.
/// </summary>
internal sealed class WorkMemory : IDisposable
{
    /// <summary>The most bytes kept between derivations.</summary>
    private const long SpareLimit = 512L << 20;

    /// <summary>Smaller blocks are cheap to allocate again and are freed at once.</summary>
    private const long SpareMinimum = 1L << 20;

    private const int IdleMilliseconds = 1000;

    private const int CollectionInterval = 200;

    private const long CollectionGrowth = 8L << 20;

    private const long OwnMapping = 33L << 20;

    private const long Margin = 4L << 20;

    private static readonly Lock s_gate = new();
    private static readonly List<(nint Address, long Length, long Since)> s_spares = [];
    private static Timer? s_timer;
    private static long s_spareBytes;

    // Bytes allocated and not freed: the blocks of the derivations in flight and the spare ones.
    private static long s_held;

    // Of those, the ones granted but perhaps not yet written to, which the system does not count as used until they are.
    private static long s_unfilled;

    // The last collection made to find room: when, how long to wait for the next, and how large the heap was after it.
    private static long s_collectedAt = long.MinValue / 2;
    private static long s_collectionInterval = CollectionInterval;
    private static long s_heapAfterCollection;

    private readonly long _length;
    private nint _address;
    private bool _unfilled;

    private WorkMemory(nint address, long length, bool unfilled)
    {
        _address = address;
        _length = length;
        _unfilled = unfilled;
    }

    /// <summary>The bytes kept, wiped, for later derivations.</summary>
    internal static long SpareBytes
    {
        get
        {
            lock (s_gate)
            {
                return s_spareBytes;
            }
        }
    }

    /// <summary>Allocates <paramref name="length"/> bytes, with undefined contents.</summary>
    /// <exception cref="OutOfMemoryException">The system refuses the memory, or all derivations together would need more than
    /// the runtime may use (the machine's memory, or the lower limit of a container or of the collector's heap).</exception>
    public static WorkMemory Allocate(long length)
    {
        // The collector does not see this memory, so its limit is applied here: in a container, going past it would end the
        // process instead of raising an exception.
        long available = GC.GetGCMemoryInfo().TotalAvailableMemoryBytes;
        if (available <= 0)
        {
            GC.Collect(0); // the figure is filled in by the first collection
            available = GC.GetGCMemoryInfo().TotalAvailableMemoryBytes;
        }

        // A small block cannot decide whether the process stays within its limit, and is not worth reading the system for.
        bool unfilled = length >= SpareMinimum;
        lock (s_gate)
        {
            for (int i = s_spares.Count - 1; i >= 0; i--)
            {
                if (s_spares[i].Length == length)
                {
                    nint spare = s_spares[i].Address;
                    s_spares.RemoveAt(i);
                    s_spareBytes -= length;
                    return new WorkMemory(spare, length, unfilled: false);
                }
            }

            if (length > nint.MaxValue || !MakeRoom(length, available))
            {
                throw new InsufficientMemoryException("There is not enough memory for the password hash's working memory.");
            }

            s_held += length;
            if (unfilled)
            {
                s_unfilled += length;
            }
        }

        try
        {
            try
            {
                return new WorkMemory(Map(length), length, unfilled);
            }
            catch (OutOfMemoryException)
            {
                // The system may have room once the spare blocks are given back.
                lock (s_gate)
                {
                    Release(olderThan: long.MaxValue);
                }

                return new WorkMemory(Map(length), length, unfilled);
            }
        }
        catch (OutOfMemoryException)
        {
            lock (s_gate)
            {
                s_held -= length;
                if (unfilled)
                {
                    s_unfilled -= length;
                }
            }

            throw;
        }
    }

    // A freed block must leave the process, or the system's limit goes on counting it and later derivations are refused.
    // glibc keeps freed blocks of up to 32 MiB (DEFAULT_MMAP_THRESHOLD_MAX on 64-bit, mallopt(3)) but maps each larger request
    // on its own and unmaps it on free. So on 64-bit Linux a large block asks for more than that. Only address space is added:
    // the pages past the block are never written.
    private static nint Map(long length)
    {
        bool raise = length >= SpareMinimum && Environment.Is64BitProcess && OperatingSystem.IsLinux();
        return Marshal.AllocHGlobal((nint)(raise ? Math.Max(length, OwnMapping) : length));
    }

    // Whether a new block fits, after giving back what can be given back if it does not at first. The caller holds the gate.
    private static bool MakeRoom(long length, long available)
    {
        long missing = Missing(length, available);
        if (missing <= 0)
        {
            return true;
        }

        if (s_spares.Count > 0)
        {
            Release(olderThan: long.MaxValue);
            missing = Missing(length, available);
            if (missing <= 0)
            {
                return true;
            }
        }

        // Much of the heap may be garbage. A collection costs time, so it is made only here, and not again for a while unless the
        // heap has grown by as much as is missing. The wait is long enough that collections take at most about a tenth of the time.
        long heap = GC.GetTotalMemory(forceFullCollection: false);
        if (length >= SpareMinimum
            && (Environment.TickCount64 - s_collectedAt >= s_collectionInterval || heap - s_heapAfterCollection >= Math.Max(missing, CollectionGrowth)))
        {
            long start = Environment.TickCount64;
            GC.Collect(2, GCCollectionMode.Aggressive, blocking: true, compacting: true);
            s_collectedAt = Environment.TickCount64;
            s_collectionInterval = Math.Max(CollectionInterval, 10 * (s_collectedAt - start));
            s_heapAfterCollection = GC.GetTotalMemory(forceFullCollection: false);
            return Missing(length, available) <= 0;
        }

        return false;
    }

    // The bytes by which a new block does not fit; zero or less if it does. The collector does not see these blocks, so both
    // its own limit and, on Linux, the system's are applied here.
    private static long Missing(long length, long available)
    {
        // The collector's limit (the machine's memory, a share of a container's, or the configured heap limit) covers the
        // managed heap and all blocks.
        long missing = available > 0 ? length - (available - s_held - GC.GetTotalMemory(forceFullCollection: false)) : 0;

        // The system's limit covers everything the process uses. Going past it ends the process instead of raising an
        // exception, so a margin is left for what the derivation needs besides the block.
        if (length >= SpareMinimum && OperatingSystem.IsLinux())
        {
            long room = MemoryHeadroom.Read("/proc", "/sys/fs/cgroup");
            if (room != long.MaxValue)
            {
                missing = Math.Max(missing, length + s_unfilled + Margin + (length / 64) - room);
            }
        }

        return missing;
    }

    /// <summary>
    /// Says that every page of the block has been written, so that the system now counts it as used.
    /// </summary>
    public void MarkFilled()
    {
        if (_unfilled)
        {
            _unfilled = false;
            lock (s_gate)
            {
                s_unfilled -= _length;
            }
        }
    }

    // Frees the spare blocks that were returned before the given tick count. The caller holds the gate.
    private static void Release(long olderThan)
    {
        for (int i = s_spares.Count - 1; i >= 0; i--)
        {
            (nint address, long length, long since) = s_spares[i];
            if (since < olderThan)
            {
                Marshal.FreeHGlobal(address);
                s_spares.RemoveAt(i);
                s_spareBytes -= length;
                s_held -= length;
            }
        }
    }

    private static void Trim(object? state)
    {
        lock (s_gate)
        {
            Release(olderThan: Environment.TickCount64 - IdleMilliseconds);
            if (s_spares.Count > 0)
            {
                s_timer!.Change(IdleMilliseconds, Timeout.Infinite);
            }
        }
    }

    /// <summary>
    /// The <paramref name="count"/> elements that start <paramref name="offset"/> bytes into the block. The offset must be a
    /// multiple of the element size; the range is checked against the length of the block.
    /// </summary>
    public Span<T> Slice<T>(long offset, int count)
        where T : unmanaged
    {
        ObjectDisposedException.ThrowIf(_address == 0, this);
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(offset, _length - ((long)count * Unsafe.SizeOf<T>()));

        // Bounds: [offset, offset + count * sizeof(T)) lies inside the block, as checked above.
        ref byte start = ref Unsafe.AddByteOffset(ref Unsafe.NullRef<byte>(), _address + (nint)offset);
        return MemoryMarshal.CreateSpan(ref Unsafe.As<byte, T>(ref start), count);
    }

    public void Dispose()
    {
        if (_address == 0)
        {
            return;
        }

        // Chunks of 1 MiB keep each span far below the 2 GiB span limit. ZeroMemory is not removed by the compiler.
        const int Chunk = 1 << 20;
        for (long offset = 0; offset < _length; offset += Chunk)
        {
            CryptographicOperations.ZeroMemory(Slice<byte>(offset, (int)Math.Min(Chunk, _length - offset)));
        }

        MarkFilled();
        nint address = _address;
        _address = 0;
        lock (s_gate)
        {
            if (_length < SpareMinimum || _length > SpareLimit - s_spareBytes)
            {
                Marshal.FreeHGlobal(address);
                s_held -= _length;
                return;
            }

            s_spares.Add((address, _length, Environment.TickCount64));
            s_spareBytes += _length;
            if (s_timer is null)
            {
                // The timer outlives this call, so it must not carry the caller's execution context with it.
                using AsyncFlowControl? flow = ExecutionContext.IsFlowSuppressed() ? null : ExecutionContext.SuppressFlow();
                s_timer = new Timer(Trim, null, IdleMilliseconds, Timeout.Infinite);
            }
            else if (s_spares.Count == 1)
            {
                s_timer.Change(IdleMilliseconds, Timeout.Infinite);
            }
        }
    }
}
