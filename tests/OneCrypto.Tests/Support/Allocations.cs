namespace OneCrypto.Tests.Support;

internal static class Allocations
{
    // The bytes the calling thread allocates while running action. The runtime's per-thread counter can jump when other threads
    // force collections, never downwards, so the smallest of several measurements is the honest one.
    public static long Smallest(Action action)
    {
        long smallest = long.MaxValue;
        for (int i = 0; i < 10 && smallest != 0; i++)
        {
            long before = GC.GetAllocatedBytesForCurrentThread();
            action();
            smallest = Math.Min(smallest, GC.GetAllocatedBytesForCurrentThread() - before);
        }

        return smallest;
    }
}
