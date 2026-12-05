using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.OpenPgp.Packets;
using RecursiveAI.OneCrypto.Policy;

namespace RecursiveAI.OneCrypto.OpenPgp;

/// <summary>
/// Builds an OpenPGP certificate around a key whose private half is somewhere else (a cloud key vault, a token, an agent) and cannot be exported: the
/// public key goes into a version 4 primary key packet, and the key itself, through its signing interface, makes the self-signatures.
/// </summary>
public static class PgpExternalKeys
{
    /// <summary>
    /// Creates a version 4 certificate for an RSA or NIST-curve ECDSA key held elsewhere: the key packet, one User ID packet per entry and a positive
    /// certification of each by the key (RFC 9580 §10.1, §5.2.1). The first User ID is marked primary. With no User ID the certificate carries a direct-key
    /// signature instead. The creation time of the key packet is <paramref name="now"/>; pass the time the key was made when it must match another tool's view.
    /// </summary>
    /// <param name="publicKey">The key's public key (an RSA modulus and exponent, or a P-256, P-384 or P-521 point).</param>
    /// <param name="signer">The key's signing interface; it must hold the private half of <paramref name="publicKey"/>.</param>
    /// <param name="userIds">User IDs, for example <c>Name &lt;name@example.org&gt;</c>.</param>
    /// <param name="now">The creation time of the key and its signatures.</param>
    /// <param name="usage">What the key is flagged for; certification and signing by default.</param>
    /// <param name="policy">The policy that picks the self-signature hash; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <exception cref="PgpException">The key is not one OpenPGP carries this way, or the signing interface does not hold it.</exception>
    public static PgpCertificate CreateCertificate(PublicKeyInfo publicKey, ISigningKey signer, IReadOnlyList<string> userIds, DateTimeOffset now,
        PgpKeyUsage usage = PgpKeyUsage.Certify | PgpKeyUsage.Sign, CryptoPolicy? policy = null)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        ArgumentNullException.ThrowIfNull(signer);
        ArgumentNullException.ThrowIfNull(userIds);
        policy ??= CryptoPolicy.Standard;
        if (!signer.PublicKey.Equals(publicKey))
        {
            throw new PgpException(PgpFailure.KeyMismatch, "The signing interface does not hold the public key.");
        }

        (PublicKeyAlgorithm algorithm, byte[] material) = Material(publicKey);
        PublicKeyPacket pub = PublicKeyPacket.Create(4, PgpTime.ToSeconds(now), algorithm, material);
        var packets = new List<Packet> { pub };
        PgpCertificate bare = PgpCertificate.FromTransferable(TransferableKey.Parse(packets));
        using PgpSecretKey external = PgpSecretKey.FromExternalKey(bare.Primary, signer);
        byte[] pkInput = SignatureEngine.KeyInput(pub);

        var selfHashed = new List<SignatureSubpacket> { Subpackets.KeyFlags(usage) };
        if (userIds.Count == 0)
        {
            packets.Add(KeySignatures.Make(external, SignatureType.DirectKey, selfHashed, now, policy, pkInput));
        }

        for (int i = 0; i < userIds.Count; i++)
        {
            Packet uid = Packet.Create((byte)PacketTag.UserId, System.Text.Encoding.UTF8.GetBytes(userIds[i]));
            var hashed = new List<SignatureSubpacket>(selfHashed);
            if (i == 0)
            {
                hashed.Add(Subpackets.PrimaryUserId(true));
            }

            packets.Add(uid);
            packets.Add(KeySignatures.Make(external, SignatureType.PositiveCertification, hashed, now, policy, pkInput, SignatureEngine.UserIdInput(uid)));
        }

        return PgpCertificate.FromTransferable(TransferableKey.Parse(packets));
    }

    private static (PublicKeyAlgorithm Algorithm, byte[] Material) Material(PublicKeyInfo key)
    {
        var r = new Asn1Reader(key.KeyBits.Span, Asn1Rules.Der);
        switch (key.KeyAlgorithm)
        {
            case KeyAlgorithm.Rsa:
                {
                    // RFC 8017 Appendix A.1.1 RSAPublicKey, carried as two MPIs (RFC 9580 §5.6.5.1).
                    Asn1Reader seq = r.ReadSequence();
                    ReadOnlySpan<byte> n = seq.ReadUnsignedIntegerBytes();
                    ReadOnlySpan<byte> e = seq.ReadUnsignedIntegerBytes();
                    return (PublicKeyAlgorithm.Rsa, [.. SignatureEngine.Mpi(n), .. SignatureEngine.Mpi(e)]);
                }

            case KeyAlgorithm.EllipticCurve:
                {
                    // RFC 9580 §5.6.5.2: the curve's OID without its tag, then the point as an MPI.
                    byte[] oid = key.CurveOid switch
                    {
                        KnownOids.P256 => [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07],
                        KnownOids.P384 => [0x2B, 0x81, 0x04, 0x00, 0x22],
                        KnownOids.P521 => [0x2B, 0x81, 0x04, 0x00, 0x23],
                        _ => throw new PgpException(PgpFailure.Unsupported, "Only the NIST curves P-256, P-384 and P-521 are written to an OpenPGP key packet from an external key."),
                    };
                    return (PublicKeyAlgorithm.Ecdsa, [(byte)oid.Length, .. oid, .. SignatureEngine.Mpi(key.KeyBits.Span)]);
                }

            default:
                throw new PgpException(PgpFailure.Unsupported, "Only RSA and NIST-curve ECDSA external keys are written to an OpenPGP key packet.");
        }
    }
}
