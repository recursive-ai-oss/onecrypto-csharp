using RecursiveAI.OneCrypto.OpenPgp.Packets;
using RecursiveAI.OneCrypto.Policy;
using Xunit;
using static RecursiveAI.OneCrypto.OpenPgp.Tests.Crafted;

namespace RecursiveAI.OneCrypto.OpenPgp.Tests;

/// <summary>How a session key that cannot be used is reported (RFC 9580 §13.5).</summary>
public sealed class SessionKeyFailureTests
{
    [Fact]
    public void EveryFormOfAnRsaCiphertextGivesTheSameResult()
    {
        // An MPI may be shorter than the modulus, and leading zero octets do not change its value (RFC 9580 §3.2).
        PgpCertificate alice = Generate("alice", PgpKeyProfile.Rfc4880Rsa);
        PgpKey recipient = alice.Keys.Single(k => !k.IsPrimary);
        PgpSecretKey secret = PgpSecretKey.Unlock(recipient, []);
        int n = recipient.Packet.Material.Values[0].Length;
        byte[] sessionKey = new byte[32];
        sessionKey[0] = 7;

        PublicKeyEncryptedSessionKeyPacket good;
        do
        {
            good = (PublicKeyEncryptedSessionKeyPacket)SessionKeys.Encrypt(recipient, sessionKey, SymmetricAlgorithm.Aes256, 3);
        }
        while (good.Values[0].Length == n);

        byte[] bad = new byte[n - 1];
        bad.AsSpan().Fill(0x11);
        foreach (byte[] value in new[] { good.Values[0].ToArray(), bad })
        {
            byte[] full = [.. new byte[n - value.Length], .. value];
            byte[][] forms = [value, full, [0, .. full], [0, 0, .. full]];
            var results = forms.Select(form =>
            {
                byte[] body = [.. good.Body.Span[..10], (byte)((form.Length * 8) >> 8), (byte)(form.Length * 8), .. form];
                var packet = (PublicKeyEncryptedSessionKeyPacket)Packet.Create((byte)PacketTag.PublicKeyEncryptedSessionKey, body);
                return (Convert.ToHexString(SessionKeys.Decrypt(secret, packet)?.Key ?? []), Convert.ToHexString(MessageProcessor.SubstituteKey(secret, packet)));
            }).Distinct().ToList();
            (string key, _) = Assert.Single(results);
            Assert.Equal(value.Length == bad.Length && value.SequenceEqual(bad) ? "" : Convert.ToHexString(sessionKey), key);
        }
    }

    [Fact]
    public void ALockedSecondKeyDoesNotTellHowASessionKeyFailed()
    {
        PgpCertificate alice = Generate("alice", PgpKeyProfile.Rfc9580V4);
        PgpCertificate locked = PgpKeyGenerator.Generate(new PgpKeyGenerationOptions { Now = Created, UserIds = ["locked"], Profile = PgpKeyProfile.Rfc9580V4, Password = "pw"u8.ToArray() });
        byte[] message = Pgp.Encrypt(Data, [alice, locked], null, time: new At(Now));
        byte[] damagedData = (byte[])message.Clone();
        damagedData[^1] ^= 1;
        // The last octet of the first session-key packet belongs to its wrapped key.
        byte[] damagedKey = (byte[])message.Clone();
        damagedKey[1 + damagedKey[1]] ^= 1;

        foreach (byte[] input in new[] { damagedData, damagedKey })
        {
            var e = Assert.Throws<PgpException>(() => PgpMessageReader.Read(new MemoryStream(input), Stream.Null,
                new PgpReadOptions { Now = Now, SecretKeys = [alice, locked] }));
            Assert.Equal(PgpFailure.KeyIsProtected, e.Failure);
        }
    }
}
