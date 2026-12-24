using RecursiveAI.OneCrypto.OpenPgp.CertD;
using RecursiveAI.OneCrypto.OpenPgp.Packets;
using static RecursiveAI.OneCrypto.OpenPgp.Tests.Crafted;

namespace RecursiveAI.OneCrypto.OpenPgp.Tests;

/// <summary>Merging takes space and time in proportion to its input, also when a subkey or User ID is repeated many times.</summary>
public class RepeatedCopiesMergeTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ManyCopiesOfOneComponentCostNoMoreThanAsManyComponents(bool subkey)
    {
        PgpCertificate one = Generate("a", PgpKeyProfile.Rfc4880Curve25519).ToPublicCertificate();
        List<Packet> packets = [.. one.Transferable.Packets];
        List<Packet> component = subkey
            ? [one.Transferable.Subkeys[0].Key, .. one.Transferable.Subkeys[0].Signatures]
            : [one.Transferable.Users[0].Identity, .. one.Transferable.Users[0].Signatures];
        List<Packet> repeated = [.. Enumerable.Repeat(component, 2000).SelectMany(static c => c)];
        packets.InsertRange(packets.IndexOf(component[0]), repeated);
        PgpCertificate many = Rebuild(packets);

        // Gathering what all copies hold once for each of them would take well over a gigabyte here.
        long before = GC.GetAllocatedBytesForCurrentThread();
        PgpCertificate merged = PgpKeyEditor.Merge(many, many);
        TransferableKey stored = CertMerge.Merge(many.Transferable, many.Transferable, out bool changed);
        Assert.InRange(GC.GetAllocatedBytesForCurrentThread() - before, 0, 300_000_000);

        Assert.Equal(many.Transferable.Packets.Count, merged.Transferable.Packets.Count);
        Assert.False(changed);
        Assert.Equal(many.Transferable.Packets.Count, stored.Packets.Count);
    }
}
