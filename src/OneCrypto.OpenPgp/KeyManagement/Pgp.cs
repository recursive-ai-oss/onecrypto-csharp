using System.ComponentModel;
using System.Text;
using RecursiveAI.OneCrypto.OpenPgp;
using RecursiveAI.OneCrypto.Policy;

namespace RecursiveAI.OneCrypto;

/// <summary>
/// The happy path for OpenPGP keys: one call each, no algorithm choices (the key version and algorithms come from the library's policy). Drop to
/// <see cref="PgpKeyGenerator"/> and <see cref="PgpKeyEditor"/> to choose a profile, a reference time or a policy.
/// </summary>
public static partial class Pgp
{
    /// <summary>
    /// Generates a key for one User ID with the default profile, <see cref="PgpKeyGenerator.StandardProfile"/>: a version 4 Ed25519 key that
    /// certifies and signs, with a Curve25519 subkey for encryption, protected by <paramref name="password"/> when it is given. GnuPG 2.4, RNP and
    /// OpenPGP.js all read this form. For another key version or other algorithms use <see cref="PgpKeyGenerator"/>, or pass a stricter policy to
    /// <see cref="GenerateKey(string, CryptoPolicy, string?, TimeProvider?)"/>.
    /// </summary>
    /// <param name="userId">The User ID, for example <c>Alice &lt;alice@example.org&gt;</c>.</param>
    /// <param name="password">The password, or null to leave the key unprotected.</param>
    /// <param name="time">The clock for the creation time. <see cref="TimeProvider.System"/> when null.</param>
    public static PgpCertificate GenerateKey(string userId, string? password = null, TimeProvider? time = null) =>
        GenerateKey(userId, DefaultProfile, password, time);

    private const PgpKeyProfile DefaultProfile = PgpKeyGenerator.StandardProfile;

    /// <summary>
    /// Generates a key for one User ID with the algorithms and key version of <paramref name="profile"/>, protected by <paramref name="password"/> when it is given.
    /// This overload predates the one-call API and is hidden from it: choosing algorithms belongs to <see cref="PgpKeyGenerator"/> (with <see cref="PgpKeyGenerationOptions"/>),
    /// and the one-call path chooses through <see cref="GenerateKey(string, CryptoPolicy, string?, TimeProvider?)"/>. It stays callable so existing code keeps working.
    /// </summary>
    /// <param name="userId">The User ID, for example <c>Alice &lt;alice@example.org&gt;</c>.</param>
    /// <param name="profile">Which algorithms and key version; for example <see cref="PgpKeyProfile.Rfc9580"/> (version 6) or <see cref="PgpKeyProfile.Rfc4880Curve25519"/> (version 4).</param>
    /// <param name="password">The password, or null to leave the key unprotected.</param>
    /// <param name="time">The clock for the creation time. <see cref="TimeProvider.System"/> when null.</param>
    /// <exception cref="AlgorithmNotSupportedException">The platform lacks an algorithm the profile needs (the post-quantum profiles).</exception>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public static PgpCertificate GenerateKey(string userId, PgpKeyProfile profile, string? password = null, TimeProvider? time = null) =>
        PgpKeyGenerator.Generate(new PgpKeyGenerationOptions
        {
            Now = (time ?? TimeProvider.System).GetUtcNow(),
            UserIds = [userId],
            Profile = profile,
            Password = password is null ? null : Encoding.UTF8.GetBytes(password),
        });

    /// <summary>
    /// Generates a key for one User ID with the profile the policy names (<see cref="PgpKeyGenerator.ProfileFor(CryptoPolicy)"/>): the classical
    /// default under <c>Standard</c>, and under <c>Cnsa2</c> the post-quantum high profile (ML-DSA-87 with Ed448, ML-KEM-1024 with X448).
    /// </summary>
    /// <param name="userId">The User ID, for example <c>Alice &lt;alice@example.org&gt;</c>.</param>
    /// <param name="policy">The policy that names the profile.</param>
    /// <param name="password">The password, or null to leave the key unprotected.</param>
    /// <param name="time">The clock for the creation time. <see cref="TimeProvider.System"/> when null.</param>
    /// <returns>The certificate with its secret key material.</returns>
    public static PgpCertificate GenerateKey(string userId, CryptoPolicy policy, string? password = null, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(policy);
        return GenerateKey(userId, PgpKeyGenerator.ProfileFor(policy), password, time);
    }

    /// <summary>Changes the password of every secret key in <paramref name="key"/>; a null <paramref name="newPassword"/> removes the protection.</summary>
    /// <exception cref="PgpException">The old password does not open the key (<see cref="PgpFailure.KeyIsProtected"/>).</exception>
    public static PgpCertificate ChangePassword(PgpCertificate key, string? oldPassword, string? newPassword) =>
        PgpKeyEditor.SetPassword(key, oldPassword is null ? [] : [Encoding.UTF8.GetBytes(oldPassword)], newPassword is null ? null : Encoding.UTF8.GetBytes(newPassword));

    /// <summary>Revokes a key: the returned certificate carries a hard key revocation (reason "no reason given") and can be published.</summary>
    /// <exception cref="PgpException">The password does not open the key.</exception>
    public static PgpCertificate Revoke(PgpCertificate key, string? password = null, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        using PgpSecretKey primary = PgpSecretKey.Unlock(key.Primary, password is null ? [] : [Encoding.UTF8.GetBytes(password)]);
        return PgpKeyEditor.RevokeKey(key.ToPublicCertificate(), primary, PgpRevocationReason.None, string.Empty, (time ?? TimeProvider.System).GetUtcNow());
    }

    /// <summary>Certifies a User ID of <paramref name="target"/> with <paramref name="certifierKey"/> and returns the certificate with the certification added.</summary>
    /// <exception cref="PgpException">The User ID is not on the certificate, or the password does not open the certifier's key.</exception>
    public static PgpCertificate Certify(PgpCertificate target, string userId, PgpCertificate certifierKey, string? password = null, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(certifierKey);
        using PgpSecretKey primary = PgpSecretKey.Unlock(certifierKey.Primary, password is null ? [] : [Encoding.UTF8.GetBytes(password)]);
        return PgpKeyEditor.Certify(target, userId, primary, (time ?? TimeProvider.System).GetUtcNow());
    }
}
