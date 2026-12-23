using RecursiveAI.OneCrypto.OpenPgp.Packets;
using RecursiveAI.OneCrypto.Policy;
using Xunit;
using static RecursiveAI.OneCrypto.OpenPgp.Tests.Crafted;

namespace RecursiveAI.OneCrypto.OpenPgp.Tests;

/// <summary>Bounds on signatures and packets read from one input.</summary>
public sealed class ReadLimitTests
{
    [Fact]
    public void TheNumberOfSignaturesAndPacketsIsBounded()
    {
        PgpCertificate alice = Generate("alice", PgpKeyProfile.Rfc9580);
        byte[] signature = Armor.Decode(Pgp.SignDetached(Data, alice, armor: true, time: new At(Signed)), ArmorReadOptions.Lenient).Data;
        byte[] Repeat(int n) => Enumerable.Repeat(signature, n).SelectMany(s => s).ToArray();
        Assert.Equal(256, Pgp.VerifyDetached(Data, Repeat(256), [alice], time: new At(Now)).Signatures.Count);
        Assert.Equal(PgpFailure.LimitExceeded, Assert.Throws<PgpException>(() => Pgp.VerifyDetached(Data, Repeat(257), [alice], time: new At(Now))).Failure);

        using var reader = new PacketReader(Repeat(3), new OpenPgpLimits { MaxPackets = 2 });
        Assert.NotNull(reader.ReadPacket());
        Assert.NotNull(reader.ReadPacket());
        Assert.Equal(OpenPgpError.TooManyPackets, Assert.Throws<OpenPgpParseException>(() => reader.ReadPacket()).Failure.Error);
    }
}
