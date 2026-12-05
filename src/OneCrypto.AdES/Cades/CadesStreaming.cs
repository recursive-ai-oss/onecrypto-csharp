using System.Security.Cryptography;

namespace RecursiveAI.OneCrypto.AdES.Cades;

/// <summary>Hashes a stream once through several algorithms in constant memory.</summary>
internal static class CadesStreaming
{
    private const int Chunk = 1 << 16;

    internal static async ValueTask<Dictionary<HashAlgorithmName, byte[]>> HashAsync(Stream content, IEnumerable<HashAlgorithmName> algorithms, CancellationToken ct)
    {
        var hashes = new Dictionary<HashAlgorithmName, IncrementalHash>();
        try
        {
            foreach (HashAlgorithmName a in algorithms)
            {
                if (!hashes.ContainsKey(a))
                {
                    hashes[a] = IncrementalHash.CreateHash(a);
                }
            }

            byte[] buffer = new byte[Chunk];
            int n;
            while ((n = await content.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
            {
                foreach (IncrementalHash h in hashes.Values)
                {
                    h.AppendData(buffer, 0, n);
                }
            }

            return hashes.ToDictionary(static p => p.Key, static p => p.Value.GetHashAndReset());
        }
        finally
        {
            foreach (IncrementalHash h in hashes.Values)
            {
                h.Dispose();
            }
        }
    }
}
