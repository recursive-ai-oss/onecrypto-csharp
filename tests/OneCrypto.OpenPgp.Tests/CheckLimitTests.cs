using System.Text;
using RecursiveAI.OneCrypto.OpenPgp.Packets;
using RecursiveAI.OneCrypto.Policy;

namespace RecursiveAI.OneCrypto.OpenPgp.Tests;

/// <summary>The limit on the signature checks of one judgement of a certificate, set low here.</summary>
public class CheckLimitTests
{
    private static readonly DateTimeOffset T0 = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset T1 = T0.AddDays(10);
    private const string Alice = "Alice <alice@example.org>";

    private static PgpCertificate Generate(string uid = Alice) =>
        PgpKeyGenerator.Generate(new PgpKeyGenerationOptions { Now = T0, Profile = PgpKeyProfile.Rfc4880Curve25519, UserIds = [uid] });

    // A fresh reading, so that nothing judged before is at hand.
    private static PgpCertificate Limited(PgpCertificate c, int limit)
    {
        PgpCertificate copy = PgpCertificate.Parse(c.Export());
        copy.CheckLimit = limit;
        return copy;
    }

    private static void Encrypt(PgpCertificate to) =>
        PgpMessageWriter.Write(new MemoryStream("hi"u8.ToArray()), new MemoryStream(), new PgpWriteOptions { Now = T1, Recipients = [to] });

    private static PgpCertificate With(PgpCertificate c, int at, IEnumerable<Packet> added)
    {
        var packets = c.Transferable.Packets.ToList();
        packets.InsertRange(at, added);
        return PgpCertificate.FromTransferable(TransferableKey.Parse(packets));
    }

    // Two User IDs' worth of history: a new expiry, a second encryption subkey and the first one revoked.
    private static PgpCertificate WithHistory()
    {
        PgpCertificate key = Generate();
        using PgpSecretKey primary = PgpSecretKey.Unlock(key.Primary, []);
        byte[] first = key.Keys[^1].Fingerprint;
        key = PgpKeyEditor.SetExpiry(key, primary, T0.AddDays(400), T0.AddDays(1));
        key = PgpKeyEditor.AddSubkey(key, primary, PgpSubkeyKind.Encryption, T0.AddDays(2), null);
        return PgpKeyEditor.RevokeSubkey(key, primary, first, PgpRevocationReason.Retired, "rolled over", T0.AddDays(3)).ToPublicCertificate();
    }

    [Fact]
    public void StrangersCertificationsCostNothing()
    {
        PgpCertificate cert = Generate().ToPublicCertificate();
        PgpCertificate stranger = Generate("Bob");
        using PgpSecretKey bob = PgpSecretKey.Unlock(stranger.Primary, []);
        for (int i = 1; i <= 40; i++)
        {
            cert = PgpKeyEditor.Certify(cert, Alice, bob, T0.AddSeconds(i));
        }

        PgpCertificate judged = Limited(cert, 8);
        Assert.All(judged.Keys, k => Assert.True(k.StateAt(T1).IsValid));
        Encrypt(Limited(cert, 8));
    }

    [Fact]
    public void RunningOutNeverMakesAKeyBetter()
    {
        PgpCertificate cert = WithHistory();
        PgpKeyState[] full = cert.Keys.Select(k => k.StateAt(T1)).ToArray();
        Assert.True(full[0].IsValid);
        Assert.Equal(T0.AddDays(400), full[0].ExpiresAt);
        Assert.Contains(full, s => s.Reason == "The key is revoked.");
        Assert.True(full[^1].IsValid);

        bool limited = false;
        for (int limit = 0; limit <= 20; limit++)
        {
            PgpKeyState[] states = Limited(cert, limit).Keys.Select(k => k.StateAt(T1)).ToArray();
            for (int i = 0; i < states.Length; i++)
            {
                if (states[i].IsValid || limit == 20)
                {
                    Assert.Equal(full[i], states[i]);
                }
                else
                {
                    limited |= states[i].Reason == PgpKey.LimitReason;
                }
            }
        }

        Assert.True(limited);
        PgpException e = Assert.Throws<PgpException>(() => Encrypt(Limited(cert, 2)));
        Assert.Equal(PgpFailure.LimitExceeded, e.Failure);
        Encrypt(Limited(cert, 20));
    }

    [Fact]
    public void SignaturesThatDoNotCheckAreBounded()
    {
        PgpCertificate cert = Generate().ToPublicCertificate();
        SignaturePacket genuine = cert.Transferable.Users[0].Signatures[0];
        byte[] body = genuine.Body.ToArray();
        body[^1] ^= 1;
        Packet junk = Packet.Create((byte)PacketTag.Signature, body);
        int afterUserId = cert.Transferable.Packets.ToList().FindIndex(static p => p is UserIdPacket) + 1;

        // On a User ID they have an allowance of their own, as large as the limit.
        Assert.True(Limited(With(cert, afterUserId, Enumerable.Repeat(junk, 300)), 8192).Primary.StateAt(T1).IsValid);
        Assert.Equal(PgpKey.LimitReason, Limited(With(cert, afterUserId, Enumerable.Repeat(junk, 30)), 10).Primary.StateAt(T1).Reason);
    }

    // The older User ID sets no expiry; the newer one says the key has expired. Junk on the newer one does not leave the older one to decide.
    [Theory]
    [InlineData(SignatureType.PositiveCertification, true)]
    [InlineData(SignatureType.PositiveCertification, false)]
    [InlineData(SignatureType.CertificationRevocation, true)]
    [InlineData(SignatureType.CertificationRevocation, false)]
    public void AUserIdThatCannotBeJudgedIsNotPassedOverForAnOlderOne(SignatureType junkType, bool junkFirst)
    {
        PgpCertificate key = Generate();
        using PgpSecretKey primary = PgpSecretKey.Unlock(key.Primary, []);
        key = PgpKeyEditor.AddUserId(key, primary, "Newer", T0.AddDays(1), makePrimary: true);
        PgpCertificate expiring = PgpKeyEditor.SetExpiry(key, primary, T0.AddDays(5), T0.AddDays(2));
        SignaturePacket newer = expiring.Transferable.Users[1].Signatures[^1];
        PgpCertificate cert = With(key, key.Transferable.Packets.ToList().IndexOf(key.Transferable.Users[1].Signatures[0]) + 1, [newer]).ToPublicCertificate();
        Assert.Equal(T0.AddDays(5), Limited(cert, 100).Primary.StateAt(T1).ExpiresAt);
        Assert.False(Limited(cert, 100).Primary.StateAt(T1).IsValid);

        byte[] body = newer.Body.ToArray();
        body[^1] ^= 1;
        body[1] = (byte)junkType;
        int at = cert.Transferable.Packets.ToList().FindIndex(p => p is UserIdPacket u && u.Text == "Newer") + (junkFirst ? 1 : 3);
        PgpCertificate flooded = With(cert, at, Enumerable.Repeat(Packet.Create((byte)PacketTag.Signature, body), 40));
        PgpKeyState state = Limited(flooded, 10).Primary.StateAt(T1);
        Assert.False(state.IsValid);
        Assert.Equal(PgpKey.LimitReason, state.Reason);
        Assert.All(Limited(flooded, 10).Keys, k => Assert.False(k.StateAt(T1).IsValid));
        Assert.Equal(PgpFailure.LimitExceeded, Assert.Throws<PgpException>(() => Encrypt(Limited(flooded, 10))).Failure);
    }

    [Fact]
    public void ARevocationThatNamesAnotherIssuerStillRevokesAndRunningOutOnItChangesNothing()
    {
        PgpCertificate key = Generate();
        PgpCertificate cert = key.ToPublicCertificate();

        // The primary key's own secret under another creation time: it signs as the primary key and names a different one.
        var secret = (SecretKeyPacket)key.Primary.Packet;
        byte[] body = secret.Body.ToArray();
        body[4] ^= 1;
        var other = (SecretKeyPacket)PacketParser.ParseAll(Packet.Create(secret.TagId, body).ToArray())[0];
        PgpCertificate renamed = PgpCertificate.FromTransferable(TransferableKey.Parse([other]));
        using PgpSecretKey signer = PgpSecretKey.Unlock(renamed.Primary, []);
        SignaturePacket revocation = KeySignatures.Make(signer, SignatureType.KeyRevocation, [], T0.AddDays(1), CryptoPolicy.Standard,
            SignatureEngine.KeyInput(cert.Primary.Packet));
        PgpCertificate revoked = With(cert, 1, [revocation]);

        Assert.Equal("The key is revoked.", Limited(revoked, 8192).Primary.StateAt(T1).Reason);

        // Its own signatures are one self-signature here, so a limit of one leaves nothing for the other.
        Assert.True(Limited(revoked, 1).Primary.StateAt(T1).IsValid);
    }
}
