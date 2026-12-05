using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Fuzz;

/// <summary>
/// The signature state file: whatever bytes are on disk, reading and reserving either works with a counter inside the key's capacity or raises
/// <see cref="SignatureStateException"/>; nothing else may escape, and a reservation never moves the counter backwards.
/// </summary>
internal static class StateFileTarget
{
    private const ulong Capacity = 1024;
    private static readonly string s_path = Path.Combine(Path.GetTempPath(), "onecrypto-fuzz-state-" + Environment.ProcessId);

    public static void Run(ReadOnlySpan<byte> data)
    {
        File.WriteAllBytes(s_path, data.ToArray());
        try
        {
            FileSignatureStateStore store = FileSignatureStateStore.Open(s_path, TimeSpan.FromMilliseconds(50));
            ulong before = store.NextUnreserved(Capacity);
            if (before > Capacity)
            {
                throw new InvalidOperationException("The counter is beyond the capacity.");
            }

            ulong got = store.Reserve(Capacity, 3, out ulong first);
            if (got > 3 || (got > 0 && first != before) || store.NextUnreserved(Capacity) != before + got)
            {
                throw new InvalidOperationException("A reservation did not advance the counter by what it returned.");
            }
        }
        catch (SignatureStateException)
        {
        }
    }

    public static IEnumerable<byte[]> Seeds()
    {
        string path = s_path + ".seed";
        File.Delete(path);
        FileSignatureStateStore store = FileSignatureStateStore.Create(path, Capacity);
        yield return File.ReadAllBytes(path);
        _ = store.Reserve(Capacity, 7, out _);
        yield return File.ReadAllBytes(path);
        File.Delete(path);
        yield return [];
        yield return new byte[64];
    }
}
