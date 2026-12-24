using RecursiveAI.OneCrypto.OpenPgp.Packets;
using static RecursiveAI.OneCrypto.OpenPgp.Tests.Crafted;

namespace RecursiveAI.OneCrypto.OpenPgp.Tests;

/// <summary>A revoked key, or a subkey of a revoked primary key, does not sign, by any route and wherever the call holds the revocation.</summary>
public class RevokedSignerTests
{
    private static readonly DateTimeOffset Earlier = Signed.AddDays(-5);

    private static (PgpCertificate Key, PgpSecretKey Primary, byte[] Subkey) WithSigningSubkey()
    {
        PgpCertificate key = Generate("a", PgpKeyProfile.Rfc4880Curve25519);
        PgpSecretKey primary = PgpSecretKey.Unlock(key.Primary, []);
        key = PgpKeyEditor.AddSubkey(key, primary, PgpSubkeyKind.Signing, Created.AddDays(1), null);
        return (key, primary, key.Keys[^1].Fingerprint);
    }

    // Every route that signs, each with the output it wrote to.
    private static IEnumerable<(string Route, Action<MemoryStream> Sign)> Routes(PgpSecretKey signer, IReadOnlyList<PgpCertificate> others)
    {
        PgpWriteOptions Options(IReadOnlyList<PgpCertificate>? recipients = null, bool armor = false) =>
            new() { Now = Signed, Signers = [signer], Recipients = recipients ?? [], RevokerCertificates = others, Armor = armor };
        PgpCertificate recipient = Generate("r", PgpKeyProfile.Rfc4880Curve25519).ToPublicCertificate();
        yield return ("signed", o => PgpMessageWriter.Write(new MemoryStream(Data), o, Options(armor: true)));
        yield return ("encrypted", o => PgpMessageWriter.Write(new MemoryStream(Data), o, Options([recipient])));
        yield return ("detached", o => PgpMessageWriter.SignDetached(new MemoryStream(Data), o, Options()));
        yield return ("cleartext", o => PgpMessageWriter.SignCleartext(new MemoryStream(Data), o, Options()));
    }

    private static void AssertRefused(PgpSecretKey signer, IReadOnlyList<PgpCertificate> others)
    {
        foreach ((string route, Action<MemoryStream> sign) in Routes(signer, others))
        {
            var output = new MemoryStream();
            PgpException? e = Record.Exception(() => sign(output)) as PgpException;
            Assert.True(e is { Failure: PgpFailure.KeyCannotPerform }, route);
            Assert.True(output.Length == 0, route + " wrote output");
        }
    }

    private static void AssertSigns(PgpSecretKey signer)
    {
        foreach ((string route, Action<MemoryStream> sign) in Routes(signer, []))
        {
            var output = new MemoryStream();
            sign(output);
            Assert.True(output.Length > 0, route);
        }

        PgpPreparedSignature.PrepareDetached(signer.Key, new MemoryStream(Data), Signed);
    }

    private static PgpKey Find(PgpCertificate c, byte[] fingerprint) => c.FindKey(fingerprint)!;

    [Fact]
    public void ASubkeyOfARevokedPrimaryKeyDoesNotSign()
    {
        (PgpCertificate key, PgpSecretKey primary, byte[] subkey) = WithSigningSubkey();
        using PgpSecretKey held = primary;
        using PgpSecretKey signer = PgpSecretKey.Unlock(Find(key, subkey), []);
        AssertSigns(signer);

        PgpCertificate revoked = PgpKeyEditor.RevokeKey(key, primary, PgpRevocationReason.Compromised, "x", Earlier);
        using PgpSecretKey own = PgpSecretKey.Unlock(Find(revoked, subkey), []);
        AssertRefused(own, []);
        AssertRefused(signer, [revoked.ToPublicCertificate()]);
        PgpException e = Assert.Throws<PgpException>(() => PgpPreparedSignature.PrepareDetached(own.Key, new MemoryStream(Data), Signed));
        Assert.Equal(PgpFailure.KeyCannotPerform, e.Failure);
    }

    [Fact]
    public void ARevokedKeyDoesNotSignWhenNothingBindsItAnyMore()
    {
        (PgpCertificate key, PgpSecretKey primary, byte[] subkey) = WithSigningSubkey();
        using PgpSecretKey held = primary;
        PgpCertificate revoked = PgpKeyEditor.RevokeUserId(key, primary, "a", PgpRevocationReason.UserIdNoLongerValid, "x", Earlier);
        revoked = PgpKeyEditor.RevokeKey(revoked, primary, PgpRevocationReason.Compromised, "x", Earlier);
        using PgpSecretKey own = PgpSecretKey.Unlock(Find(revoked, subkey), []);
        using PgpSecretKey ownPrimary = PgpSecretKey.Unlock(revoked.Primary, []);
        AssertRefused(own, []);
        AssertRefused(ownPrimary, []);
    }

    [Fact]
    public void ARevokedSubkeyOfAnExpiredPrimaryKeyDoesNotSignAndAnUnrevokedOneStillDoes()
    {
        (PgpCertificate key, PgpSecretKey primary, byte[] subkey) = WithSigningSubkey();
        using PgpSecretKey held = primary;
        PgpCertificate expired = PgpKeyEditor.SetExpiry(key, primary, Created.AddDays(2), Earlier);
        using PgpSecretKey unrevoked = PgpSecretKey.Unlock(Find(expired, subkey), []);
        AssertSigns(unrevoked);

        PgpCertificate revoked = PgpKeyEditor.RevokeSubkey(expired, primary, subkey, PgpRevocationReason.Compromised, "x", Earlier);
        using PgpSecretKey own = PgpSecretKey.Unlock(Find(revoked, subkey), []);
        AssertRefused(own, []);
    }
}
