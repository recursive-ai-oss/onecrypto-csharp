using RecursiveAI.OneCrypto.OpenPgp.Packets;
using RecursiveAI.OneCrypto.Policy;
using Xunit;
using static RecursiveAI.OneCrypto.OpenPgp.Tests.Crafted;

namespace RecursiveAI.OneCrypto.OpenPgp.Tests;

/// <summary>Hashes of post-quantum subkey bindings (RFC 9980 §7.2).</summary>
public sealed class PostQuantumBindingTests
{
    [Theory]
    [InlineData(PgpHashAlgorithm.Sha1, false)]
    [InlineData(PgpHashAlgorithm.Ripemd160, false)]
    [InlineData(PgpHashAlgorithm.Sha256, true)]
    public void APostQuantumSubkeyBindingNeedsAStrongHash(PgpHashAlgorithm hash, bool bound)
    {
        PgpCertificate alice = Generate("alice", PgpKeyProfile.Rfc9580V4);
        PgpCertificate pq = Generate("pq", PgpKeyProfile.Rfc9980Pqc);
        PgpKey subkey = pq.Keys.Single(k => k.Algorithm == PublicKeyAlgorithm.MlKem768X25519);
        SignaturePacket binding = Sign(alice, SignatureType.SubkeyBinding, Created, hash,
            [Subpackets.KeyFlags(PgpKeyUsage.EncryptStorage)], [], SignatureEngine.KeyInput(alice.Primary.Packet), SignatureEngine.KeyInput(subkey.Packet));
        var list = alice.Transferable.Packets.ToList();
        list.Add(subkey.Packet);
        list.Add(binding);
        Assert.Equal(bound, Rebuild(list).Keys[^1].StateAt(Now).IsValid);
    }
}
