using RecursiveAI.OneCrypto.OpenPgp.Packets;
using Xunit;
using static RecursiveAI.OneCrypto.OpenPgp.Tests.Crafted;

namespace RecursiveAI.OneCrypto.OpenPgp.Tests;

/// <summary>Key and subkey revocations whose signature check cannot be carried out are named beside the key state, which they do not change.</summary>
public sealed class UncheckedRevocationTests
{
    private const byte UnassignedHash = 100;

    private static readonly DateTimeOffset Created = new(2025, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset Signed = Created.AddDays(30);
    private static readonly DateTimeOffset Now = Created.AddDays(60);
    private static readonly byte[] Data = "the data"u8.ToArray();

    private static PgpCertificate Generate(string name) =>
        PgpKeyGenerator.Generate(new PgpKeyGenerationOptions { Profile = PgpKeyProfile.Rfc9580V4, Now = Created, UserIds = [name + " <" + name + "@example.org>"] });

    // The certificate with a revocation of its primary key, or of its subkey, signed by signer; with unassignedHash its hash algorithm octet is
    // then set to one nobody has been assigned, which is what a reader sees of a hash it does not implement.
    private static PgpCertificate Revoked(PgpCertificate certificate, PgpCertificate signer, bool subkey, bool unassignedHash, byte[]? signedData = null)
    {
        byte[] pk = SignatureEngine.KeyInput(certificate.Primary.Packet);
        byte[][] parts = subkey ? [signedData ?? pk, SignatureEngine.KeyInput(certificate.Keys[1].Packet)] : [signedData ?? pk];
        SignatureType type = subkey ? SignatureType.SubkeyRevocation : SignatureType.KeyRevocation;
        SignaturePacket revocation = Sign(signer, type, Created.AddDays(20), null, [], [], parts);
        PgpCertificate result = Insert(certificate, subkey ? certificate.Transferable.Packets.Count : 1, revocation);
        if (!unassignedHash)
        {
            return result;
        }

        using var ms = new MemoryStream();
        PacketParser.Write(result.Transferable.Packets.ToList(), ms, false);
        byte[] octets = ms.ToArray();
        ReadOnlySpan<byte> start = [4, (byte)type, (byte)signer.Primary.Algorithm];
        int at = octets.AsSpan().IndexOf(start);
        Assert.True(at >= 0);
        Assert.Equal(-1, octets.AsSpan(at + 1).IndexOf(start));
        octets[at + 3] = UnassignedHash;
        return PgpCertificate.Parse(octets);
    }

    private static PgpSignatureResult Check(PgpCertificate signer, params PgpCertificate[] certificates)
    {
        byte[] signature = Pgp.SignDetached(Data, signer, time: new At(Signed));
        return Assert.Single(Pgp.VerifyDetached(Data, signature, certificates, time: new At(Now)).Signatures);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ARevocationThatCannotBeCheckedIsNamedAndTheKeyStaysValid(bool subkey)
    {
        PgpCertificate alice = Generate("alice");
        PgpCertificate certificate = Revoked(alice, alice, subkey, unassignedHash: true);
        PgpKeyState state = certificate.Keys[subkey ? 1 : 0].StateAt(Now);
        Assert.True(state.IsValid);
        Assert.Contains(subkey ? "revocation of this subkey" : "revocation of the primary key", state.Reason, StringComparison.Ordinal);
        Assert.Contains("could not be checked", state.Reason, StringComparison.Ordinal);

        PgpSignatureResult result = Check(alice, certificate);
        Assert.Equal(PgpSignatureStatus.Valid, result.Status);
        Assert.Equal(!subkey, result.Reasons.Any(static r => r.Contains("could not be checked", StringComparison.Ordinal)));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ARevocationThatIsCheckedAndFailsIsNotNamed(bool subkey)
    {
        PgpCertificate alice = Generate("alice"), bob = Generate("bob");

        // Signed by the key itself, but over another key.
        PgpCertificate certificate = Revoked(alice, alice, subkey, unassignedHash: false, SignatureEngine.KeyInput(bob.Primary.Packet));
        PgpKeyState state = certificate.Keys[subkey ? 1 : 0].StateAt(Now);
        Assert.True(state.IsValid);
        Assert.Null(state.Reason);
    }

    [Fact]
    public void ARevocationThatNamesAnotherIssuerIsNotTakenForTheKeysOwn()
    {
        PgpCertificate alice = Generate("alice"), bob = Generate("bob");
        PgpKeyState state = Revoked(alice, bob, subkey: false, unassignedHash: true).Primary.StateAt(Now);
        Assert.True(state.IsValid);
        Assert.Null(state.Reason);
    }

    [Fact]
    public void ADesignatedRevocationThatCannotBeCheckedIsNamedWhenTheRevokersCertificateIsAtHand()
    {
        PgpCertificate alice = Generate("alice"), revoker = Generate("revoker");
        SignatureSubpacket name = SignatureSubpacket.Create((byte)SubpacketType.RevocationKey, false, (byte[])[0x80, (byte)revoker.Primary.Algorithm, .. revoker.Fingerprint]);
        PgpCertificate named = Insert(alice, 1, Sign(alice, SignatureType.DirectKey, Created, null, [name], [], SignatureEngine.KeyInput(alice.Primary.Packet)));
        PgpCertificate certificate = Revoked(named, revoker, subkey: false, unassignedHash: true, SignatureEngine.KeyInput(alice.Primary.Packet));

        PgpKeyState state = certificate.Primary.StateAt(Now, [revoker]);
        Assert.True(state.IsValid);
        Assert.Contains(Convert.ToHexString(revoker.Fingerprint), state.Reason, StringComparison.Ordinal);
        Assert.DoesNotContain("without that key's certificate", state.Reason, StringComparison.Ordinal);
        Assert.Contains(Check(alice, certificate, revoker).Reasons, static r => r.Contains("could not be checked", StringComparison.Ordinal));
    }
}
