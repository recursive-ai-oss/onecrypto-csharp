using RecursiveAI.OneCrypto.OpenPgp.Packets;
using RecursiveAI.OneCrypto.Policy;

namespace RecursiveAI.OneCrypto.OpenPgp.Tests;

/// <summary>Certificates and signatures the writing API does not produce, for tests of what reading accepts.</summary>
internal static class Crafted
{
    internal static readonly DateTimeOffset Created = new(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);
    internal static readonly DateTimeOffset Signed = Created.AddDays(10);
    internal static readonly DateTimeOffset Now = Created.AddDays(40);
    internal static readonly byte[] Data = "data"u8.ToArray();
    internal static readonly CryptoPolicy AnyHash = CryptoPolicy.Standard with { HashRules = [] };

    internal static PgpCertificate Generate(string name, PgpKeyProfile profile) => PgpKeyGenerator.Generate(new PgpKeyGenerationOptions { Now = Created, UserIds = [name], Profile = profile });

    internal static SignaturePacket Sign(PgpCertificate signer, SignatureType type, DateTimeOffset at, PgpHashAlgorithm? hash,
        SignatureSubpacket[] hashed, SignatureSubpacket[] unhashed, params byte[][] parts)
    {
        PgpSecretKey key = PgpSecretKey.Unlock(signer.Primary, []);
        PendingSignature p = KeySignatures.Begin(signer.Primary.Packet, type, hashed, unhashed, at, AnyHash, hash, h =>
        {
            foreach (byte[] part in parts)
            {
                h.Append(part);
            }
        });
        return p.Assemble(SignatureMaterialBuilder.Sign(key, p.Hash, p.Version, p.Digest));
    }

    internal static PgpCertificate Rebuild(IEnumerable<Packet> packets)
    {
        using var ms = new MemoryStream();
        PacketParser.Write(packets.ToList(), ms, false);
        return PgpCertificate.Parse(ms.ToArray());
    }

    internal static PgpCertificate Insert(PgpCertificate cert, int at, Packet packet)
    {
        var list = cert.Transferable.Packets.ToList();
        list.Insert(at, packet);
        return Rebuild(list);
    }

    internal sealed class At(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
