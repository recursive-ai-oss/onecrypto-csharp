using RecursiveAI.OneCrypto.Tsp;

namespace RecursiveAI.OneCrypto.AdES.Pades;

// What the .Pdf package needs of the core time-stamp verifier beyond its public surface.
internal static class PadesTimeStamps
{
    internal static TimeStampReport Verify(TimeStampRequest request, ReadOnlyMemory<byte> token, TimeStampVerifyOptions options, DateTimeOffset? existedBy) =>
        TimeStampVerifier.Verify(request, token, options, existedBy);

    internal static bool IsSetAside(TimeStampReport report) => report.IsSetAside;
}
