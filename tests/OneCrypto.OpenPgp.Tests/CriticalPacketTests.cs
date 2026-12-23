using RecursiveAI.OneCrypto.OpenPgp.Packets;
using RecursiveAI.OneCrypto.Policy;
using Xunit;
using static RecursiveAI.OneCrypto.OpenPgp.Tests.Crafted;

namespace RecursiveAI.OneCrypto.OpenPgp.Tests;

/// <summary>Unknown critical packets (RFC 9580 §4.3).</summary>
public sealed class CriticalPacketTests
{
    [Theory]
    [InlineData((byte)0)]
    [InlineData((byte)15)]
    [InlineData((byte)22)]
    [InlineData((byte)39)]
    public void AnUnknownCriticalPacketRefusesTheSequence(byte tag)
    {
        PgpCertificate alice = Generate("alice", PgpKeyProfile.Rfc9580);
        byte[] signature = Armor.Decode(Pgp.SignDetached(Data, alice, armor: true, time: new At(Signed)), ArmorReadOptions.Lenient).Data;
        byte[] critical = [(byte)(0xC0 | tag), 1, 0];
        foreach (byte[] sequence in new byte[][] { [.. critical, .. signature], [.. signature, .. critical] })
        {
            Assert.ThrowsAny<Exception>(() => Pgp.VerifyDetached(Data, sequence, [alice], time: new At(Now)));
        }
    }

    [Fact]
    public void AnUnknownNonCriticalPacketIsIgnored()
    {
        PgpCertificate alice = Generate("alice", PgpKeyProfile.Rfc9580);
        byte[] signature = Armor.Decode(Pgp.SignDetached(Data, alice, armor: true, time: new At(Signed)), ArmorReadOptions.Lenient).Data;
        byte[] sequence = [0xC0 | 40, 1, 0, .. signature];
        Assert.True(Pgp.VerifyDetached(Data, sequence, [alice], time: new At(Now)).HasValidSignature);
        Assert.True(PgpCertificate.Parse((byte[])[.. alice.ExportPublic(), 0xC0 | 40, 1, 0]).Primary.StateAt(Now).IsValid);
    }
}
