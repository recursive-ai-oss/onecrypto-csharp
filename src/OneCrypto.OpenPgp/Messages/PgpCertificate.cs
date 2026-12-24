using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.OpenPgp.Packets;
using RecursiveAI.OneCrypto.Validation;

namespace RecursiveAI.OneCrypto.OpenPgp;

/// <summary>What a key may be used for, from its Key Flags subpacket (RFC 9580 §5.2.3.29).</summary>
[Flags]
public enum PgpKeyUsage
{
    /// <summary>No usage.</summary>
    None = 0,

    /// <summary>Certify other keys.</summary>
    Certify = 1,

    /// <summary>Sign data.</summary>
    Sign = 2,

    /// <summary>Encrypt communications.</summary>
    EncryptCommunications = 4,

    /// <summary>Encrypt storage.</summary>
    EncryptStorage = 8,

    /// <summary>Authenticate.</summary>
    Authenticate = 0x20,
}

/// <summary>The state of a key at one instant: whether it is bound, unexpired and unrevoked, and what it may do.</summary>
/// <param name="IsValid">True when the key is bound to its certificate, already created, not expired and not revoked at the reference time.</param>
/// <param name="Reason">Why the key is not valid. On a valid key, a note that a revocation is present and could not be checked; otherwise null.</param>
/// <param name="Usage">The key flags in force from the newest valid binding or self-signature that carries them.</param>
/// <param name="ExpiresAt">When the key expires, or null if it does not.</param>
public sealed record PgpKeyState(bool IsValid, string? Reason, PgpKeyUsage Usage, DateTimeOffset? ExpiresAt);

// What one judgement of a certificate has spent.
internal sealed class PgpJudgement(int limit)
{
    internal int Limit { get; } = limit;
    internal int Spent { get; private set; }
    internal int OthersCost { get; set; }
    internal bool PrimaryCharged { get; set; }
    internal bool PrimaryOthers { get; set; }
    internal bool Exhausted { get; set; }

    // What designated revocations of a joined certificate have spent of their own allowance.
    internal int AllowanceCost { get; set; }

    // Some key was not judged because of the limit.
    internal bool Refused { get; set; }

    internal bool TryCharge(int cost)
    {
        if (cost > Limit - Spent)
        {
            return false;
        }

        Spent += cost;
        return true;
    }
}

/// <summary>One key packet of a certificate, the primary key or a subkey, with the signatures that bind it.</summary>
public sealed class PgpKey
{
    private readonly object _gate = new();
    private Checked? _own;
    private Checked? _others;
    private int _rsaCost;
    private readonly Dictionary<(SignaturePacket, KeyPacket), (bool? Made, string? Why)> _checked = [];

    internal PgpKey(PgpCertificate certificate, KeyPacket packet, bool isPrimary, IReadOnlyList<SignaturePacket> signatures)
    {
        Certificate = certificate;
        Packet = packet;
        IsPrimary = isPrimary;
        Signatures = signatures;
    }

    /// <summary>The certificate this key belongs to.</summary>
    public PgpCertificate Certificate { get; }

    /// <summary>The key packet as read.</summary>
    public KeyPacket Packet { get; }

    /// <summary>True for the primary key.</summary>
    public bool IsPrimary { get; }

    internal IReadOnlyList<SignaturePacket> Signatures { get; }

    /// <summary>The fingerprint (20 octets for v4, 32 for v6).</summary>
    public byte[] Fingerprint => Packet.GetFingerprint();

    /// <summary>The eight-octet key ID.</summary>
    public byte[] KeyId => Packet.GetKeyId();

    /// <summary>The public-key algorithm.</summary>
    public PublicKeyAlgorithm Algorithm => Packet.Algorithm;

    // RFC 9580 §5.2.3.12: issuer subpackets are hints. A binding is judged by whether the primary key verifies it, so a wrong or foreign
    // hint neither makes a good binding fail nor makes a bad one pass. A critical subpacket we do not understand voids the signature (§5.2.3.7).
    private static bool Usable(SignaturePacket s) => SignatureChecker.HasNoUnknownCritical(s);

    // RFC 9980 §7.2: a subkey binding over a post-quantum algorithm made with MD5, SHA-1 or RIPEMD-160 is invalid.
    private bool WeakForPostQuantum(SignaturePacket s) =>
        PqcSessionKeys.IsPostQuantum(Packet.Algorithm) && s.Hash is PgpHashAlgorithm.Md5 or PgpHashAlgorithm.Sha1 or PgpHashAlgorithm.Ripemd160;

    private static bool Verifies(SignaturePacket s, KeyPacket signer, params ReadOnlyMemory<byte>[] parts) => TryVerify(s, signer, parts).Made == true;

    // Made is null when the check could not be carried out (an unknown hash or signature algorithm, say), and Why then says why.
    private static (bool? Made, string? Why) TryVerify(SignaturePacket s, KeyPacket signer, ReadOnlyMemory<byte>[] parts)
    {
        try
        {
            bool made = SignatureEngine.VerifyDigest(signer, s, SignatureEngine.Digest(s, parts));

            // A key that is refused verifies nothing, which says nothing about the signature.
            return !made && Refused(signer) is { } why ? (null, why) : (made, null);
        }
        catch (Exception e) when (e is PgpException or CryptographicException or ArgumentException or AlgorithmNotSupportedException)
        {
            return (null, e.Message);
        }
    }

    // What the signature checks over this key found, and what they cost.
    internal sealed class Checked(int limit)
    {
        internal readonly int Limit = limit;
        internal readonly List<SignaturePacket> Bindings = [];
        internal readonly List<SignaturePacket> Revocations = [];
        internal readonly List<(SignaturePacket Signature, string Why)> Unchecked = [];
        internal readonly Dictionary<UserComponent, List<SignaturePacket>> UserIdRevocations = [];
        internal readonly Dictionary<SignaturePacket, UserComponent> FromUserId = [];
        internal readonly Dictionary<SignaturePacket, SignaturePacket> BackSignatures = [];
        // Keys named by a self-signature that could not be checked: not revokers, but a revocation by one of them is reported.
        internal readonly List<byte[]> UncheckedRevokers = [];

        // The signatures come from several certificates, so those that do not check have an allowance of their own wherever they stand.
        internal bool Joined;
        internal int Cost;
        internal int Failed;
        internal int JunkChecks;
        internal int JunkCost;

        // A check did not fit, or too many failed: what was left unread may revoke or restrict the key.
        internal bool Limited;
    }

    // Signatures over one key that may fail before the rest are left unread.
    private const int MaxFailedChecks = 256;

    // Signatures of one list that name only other keys and are tried all the same.
    private const int MaxOtherIssuerChecks = 32;

    internal const string RevokedReason = "The key is revoked.";
    internal const string LimitReason = "The signature check limit of the certificate was reached, so the key is not judged.";

    // What one check with this key costs (see SignatureBudget); a signature longer than an RSA modulus is refused without arithmetic.
    private int CostOf(SignaturePacket? s)
    {
        if (Packet.Algorithm is not (PublicKeyAlgorithm.Rsa or PublicKeyAlgorithm.RsaSignOnly) || !Packet.Material.IsKnown || Packet.Material.Values.Count < 2)
        {
            return 1;
        }

        ReadOnlySpan<byte> n = Packet.Material.Values[0].Span.TrimStart((byte)0);
        if (s is not null && s.Material.IsKnown && s.Material.Values.Count > 0 && s.Material.Values[0].Length > n.Length)
        {
            return 1;
        }

        if (_rsaCost == 0)
        {
            byte[] key = DerWriter.Sequence(DerWriter.UnsignedInteger(n), DerWriter.UnsignedInteger(Packet.Material.Values[1].Span));
            byte[] spki = DerWriter.Sequence(DerWriter.Sequence(DerWriter.Oid(KnownOids.RsaEncryption), DerWriter.Null()), DerWriter.Tlv(0x03, [0, .. key]));
            _rsaCost = PublicKeyInfo.TryParse(spki, out PublicKeyInfo? info) ? SignatureBudget.Units(info!, n.Length, 0) : 1;
        }

        return _rsaCost;
    }

    internal int CheckCost => CostOf(null);

    // One check charged to the tally; false when it failed or was not made. named is false for a signature that names only other keys: running out
    // on one of those leaves the key as its own signatures say.
    private static bool Check(Checked tally, bool named, bool onUserId, SignaturePacket s, PgpKey signer, ReadOnlyMemory<byte>[] parts, out string? notMade)
    {
        notMade = null;
        if (tally.Limited)
        {
            return false;
        }

        int cost = signer.CostOf(s);
        if (tally.Failed >= MaxFailedChecks || cost > tally.Limit - tally.Cost)
        {
            tally.Limited = true;
            return false;
        }

        tally.Cost += cost;
        (bool? made, notMade) = TryVerify(s, signer.Packet, parts);
        if (named && (made == false || (made is null && tally.Joined)))
        {
            // Anyone can append User IDs with signatures that do not check, or anything at all to a copy of a certificate: up to an allowance of
            // their own they cost the certificate nothing.
            if ((onUserId || tally.Joined) && tally.JunkChecks < tally.Limit && cost <= (2L * tally.Limit) - tally.JunkCost)
            {
                tally.Cost -= cost;
                tally.JunkCost += cost;
                tally.JunkChecks++;
            }
            else if (made == false)
            {
                tally.Failed++;
            }
        }

        return made == true;
    }

    // RFC 9580 §5.2.3.35: true when an issuer subpacket names the primary key, or there is none.
    private bool NamesPrimaryOrNobody(SignaturePacket s)
    {
        KeyPacket primary = Certificate.Primary.Packet;
        byte[] fingerprint = primary.GetFingerprint();
        byte[] keyId = primary.GetKeyId();
        bool silent = true;
        foreach (SubpacketArea area in new[] { s.HashedSubpackets, s.UnhashedSubpackets })
        {
            foreach (SignatureSubpacket p in area.FindAll(SubpacketType.IssuerFingerprint))
            {
                silent = false;
                if (p.Data.Length > 1 && p.Data.Span[1..].SequenceEqual(fingerprint))
                {
                    return true;
                }
            }

            foreach (SignatureSubpacket p in area.FindAll(SubpacketType.IssuerKeyId))
            {
                silent = false;
                if (p.Data.Span.SequenceEqual(keyId))
                {
                    return true;
                }
            }
        }

        return silent;
    }

    // The signatures of the certificate's own that bear on this key: those naming the primary key or nobody (named), or those naming only other keys.
    private Checked Walk(int limit, bool named)
    {
        var tally = new Checked(limit) { Joined = Certificate.IsJoined };
        PgpKey primary = Certificate.Primary;
        byte[] pk = SignatureEngine.KeyInput(primary.Packet);
        ReadOnlyMemory<byte>[] parts = IsPrimary ? [pk] : [pk, SignatureEngine.KeyInput(Packet)];
        IReadOnlyList<SignaturePacket> list = IsPrimary ? Certificate.Transferable.DirectSignatures : Signatures;

        IEnumerable<SignaturePacket> Candidates(IReadOnlyList<SignaturePacket> from, Func<SignaturePacket, bool> wanted)
        {
            IEnumerable<SignaturePacket> found = from.Where(s => wanted(s) && Usable(s) && NamesPrimaryOrNobody(s) == named);
            return named ? found : found.Take(MaxOtherIssuerChecks);
        }

        // Revocations are read first, so that nothing else takes their share of the limit.
        SignatureType type = IsPrimary ? SignatureType.KeyRevocation : SignatureType.SubkeyRevocation;
        foreach (SignaturePacket s in Candidates(list, x => x.Type == type))
        {
            if (Check(tally, named, false, s, primary, parts, out string? why))
            {
                tally.Revocations.Add(s);
            }
            else if (why is not null && named)
            {
                tally.Unchecked.Add((s, why));
            }
        }

        if (IsPrimary)
        {
            foreach (SignaturePacket s in Candidates(list, static x => x.Type == SignatureType.DirectKey))
            {
                if (Check(tally, named, false, s, primary, parts, out string? why))
                {
                    tally.Bindings.Add(s);
                }
                else if (why is not null && named)
                {
                    tally.UncheckedRevokers.AddRange(RevocationKeys(s).Select(static r => r.Fingerprint));
                }
            }

            if (named)
            {
                foreach (SignaturePacket s in list.Concat(Certificate.Users.SelectMany(static u => u.Signatures)).Where(s => !Usable(s) && NamesPrimaryOrNobody(s)))
                {
                    tally.UncheckedRevokers.AddRange(RevocationKeys(s).Select(static r => r.Fingerprint));
                }
            }

            foreach (UserComponent u in Certificate.Users)
            {
                byte[] uid = SignatureEngine.UserIdInput(u.Identity);
                List<SignaturePacket> revocations = tally.UserIdRevocations[u] = [];
                foreach (SignaturePacket s in Candidates(u.Signatures, static x => x.Type == SignatureType.CertificationRevocation))
                {
                    if (Check(tally, named, true, s, primary, [pk, uid], out _))
                    {
                        revocations.Add(s);
                    }
                }

                // A certification that names only other keys is a stranger's: it says nothing about this key and is not checked.
                if (!named)
                {
                    continue;
                }

                foreach (SignaturePacket s in Candidates(u.Signatures, static x => x.Type is SignatureType.GenericCertification or SignatureType.PersonaCertification
                    or SignatureType.CasualCertification or SignatureType.PositiveCertification))
                {
                    if (Check(tally, named, true, s, primary, [pk, uid], out string? why))
                    {
                        tally.Bindings.Add(s);
                        tally.FromUserId[s] = u;
                    }
                    else if (why is not null)
                    {
                        tally.UncheckedRevokers.AddRange(RevocationKeys(s).Select(static r => r.Fingerprint));
                    }
                }
            }
        }
        else
        {
            foreach (SignaturePacket s in Candidates(list, static x => x.Type == SignatureType.SubkeyBinding))
            {
                if (WeakForPostQuantum(s) || !Check(tally, named, false, s, primary, parts, out _))
                {
                    continue;
                }

                // RFC 9580 §5.2.1.8 / §10.1: a signing-capable subkey proves it consents with an embedded primary key binding signature made by the subkey.
                if (s.KeyFlags is { Length: > 0 } f && (f.Span[0] & 2) != 0)
                {
                    SignaturePacket? back = s.EmbeddedSignatures.FirstOrDefault(e => e.Type == SignatureType.PrimaryKeyBinding && Usable(e) && Check(tally, named, false, e, this, parts, out _));
                    if (back is null)
                    {
                        continue;
                    }

                    tally.BackSignatures[s] = back;
                }

                tally.Bindings.Add(s);
            }
        }

        return tally;
    }

    // Both depend only on the certificate and its limit, never on what was asked before, so they are computed once.
    private Checked Own()
    {
        int limit = Certificate.CheckLimit - (IsPrimary ? 0 : Certificate.Primary.Own().Cost);
        lock (_gate)
        {
            return _own ??= Walk(limit, named: true);
        }
    }

    private Checked Others()
    {
        int limit = Certificate.CheckLimit - Own().Cost - (IsPrimary ? 0 : Certificate.Primary.Own().Cost);
        lock (_gate)
        {
            return _others ??= Walk(limit, named: false);
        }
    }

    private static string? Refused(KeyPacket key)
    {
        if (!key.Material.IsKnown)
        {
            return "The key's material is not understood.";
        }

        if (key.Algorithm is not (PublicKeyAlgorithm.Rsa or PublicKeyAlgorithm.RsaSignOnly) || key.Material.Values.Count < 2)
        {
            return null;
        }

        // The platforms take moduli to 16,384 bits, and above 3,072 bits exponents to 64 bits.
        int modulus = PgpAlgorithms.BitLength(key.Material.Values[0].Span);
        return modulus > 16384 || (modulus > 3072 && PgpAlgorithms.BitLength(key.Material.Values[1].Span) > 64)
            ? "The RSA key is of a size that is not supported."
            : null;
    }

    /// <summary>RFC 9580 §10.1: the signatures that bind this key and carry its flags and expiry, already verified by the primary key.</summary>
    private IReadOnlyList<SignaturePacket> Bindings() => [.. Own().Bindings, .. Others().Bindings];

    // RFC 9580 §5.2.3.23: the keys the owner allows to revoke this certificate, named in the hashed area of a self-signature the primary key
    // verifies. The naming stays in force whatever happens to that self-signature later, so expiry and user ID revocation are not applied.
    private IEnumerable<(byte Algorithm, byte[] Fingerprint)> Revokers() =>
        Certificate.Primary.Bindings().SelectMany(RevocationKeys).DistinctBy(static r => (r.Algorithm, Convert.ToHexString(r.Fingerprint)));

    private static IEnumerable<(byte Algorithm, byte[] Fingerprint)> RevocationKeys(SignaturePacket s)
    {
        foreach (SignatureSubpacket p in s.HashedSubpackets.FindAll(SubpacketType.RevocationKey))
        {
            ReadOnlySpan<byte> d = p.Data.Span;
            if (d.Length is 22 or 34 && (d[0] & 0x80) != 0)
            {
                yield return (d[1], d[2..].ToArray());
            }
        }
    }

    // Revocations of this key that claim to come from a designated revoker. The issuer subpackets are only hints: nothing here is verified yet.
    private SignaturePacket[] DesignatedRevocations(IReadOnlyList<SignaturePacket> own, List<(byte Algorithm, byte[] Fingerprint)> revokers)
    {
        if (revokers.Count == 0)
        {
            return [];
        }

        SignatureType type = IsPrimary ? SignatureType.KeyRevocation : SignatureType.SubkeyRevocation;
        var made = new HashSet<SignaturePacket>(own);
        return (IsPrimary ? Certificate.Transferable.DirectSignatures : Signatures)
            .Where(s => s.Type == type && Usable(s) && !made.Contains(s) && revokers.Any(r => Claims(s, r.Algorithm, r.Fingerprint)))
            .ToArray();
    }

    // A key that only an uncheckable self-signature names as revoker, and that a revocation of this key in force claims to come from.
    private byte[]? UncheckedRevoker(List<byte[]> doubtful, List<(byte Algorithm, byte[] Fingerprint)> named, Func<SignaturePacket, bool> inForce)
    {
        var issuers = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        foreach (byte[] fingerprint in doubtful.Where(f => !named.Any(r => r.Fingerprint.AsSpan().SequenceEqual(f))))
        {
            issuers[Convert.ToHexString(fingerprint)] = fingerprint;
            issuers[Convert.ToHexString(fingerprint.Length == 20 ? fingerprint.AsSpan(12) : fingerprint.AsSpan(0, 8))] = fingerprint;
        }

        SignatureType type = IsPrimary ? SignatureType.KeyRevocation : SignatureType.SubkeyRevocation;
        foreach (SignaturePacket s in (IsPrimary ? Certificate.Transferable.DirectSignatures : Signatures).Where(s => s.Type == type && inForce(s)))
        {
            foreach (SubpacketArea area in new[] { s.HashedSubpackets, s.UnhashedSubpackets })
            {
                foreach (SignatureSubpacket p in area.FindAll(SubpacketType.IssuerFingerprint).Concat(area.FindAll(SubpacketType.IssuerKeyId)))
                {
                    ReadOnlySpan<byte> id = p.TypeId == (byte)SubpacketType.IssuerFingerprint && p.Data.Length > 1 ? p.Data.Span[1..] : p.Data.Span;
                    if (issuers.TryGetValue(Convert.ToHexString(id), out byte[]? fingerprint))
                    {
                        return fingerprint;
                    }
                }
            }
        }

        return null;
    }

    private static bool Claims(SignaturePacket s, byte algorithm, byte[] fingerprint)
    {
        return (byte)s.Algorithm == algorithm && NamesIssuer(s, fingerprint);
    }

    private static bool NamesIssuer(SignaturePacket s, byte[] fingerprint)
    {
        // A signature may carry several issuer subpackets (RFC 9580 §5.2.3.35): one naming this revoker is enough. The fingerprint subpacket
        // starts with a version octet. A version 4 key ID is the low eight octets of the fingerprint, a later one the high eight (§5.5.4).
        byte[] keyId = fingerprint.Length == 20 ? fingerprint[12..] : fingerprint[..8];
        foreach (SubpacketArea area in new[] { s.HashedSubpackets, s.UnhashedSubpackets })
        {
            if (area.FindAll(SubpacketType.IssuerFingerprint).Any(p => p.Data.Length > 1 && p.Data.Span[1..].SequenceEqual(fingerprint))
                || area.FindAll(SubpacketType.IssuerKeyId).Any(p => p.Data.Span.SequenceEqual(keyId)))
            {
                return true;
            }
        }

        return false;
    }

    // (true, ..): a named revoker made it. (false, ..): every revoker it claims is at hand and none made it. (null, fingerprint, null): it claims a named
    // revoker whose certificate was not supplied. (null, fingerprint, why): the revoker's certificate is at hand but the check could not be carried out.
    private (bool? Made, byte[]? Revoker, string? Why) CheckDesignated(SignaturePacket s, List<(byte Algorithm, byte[] Fingerprint)> revokers, IReadOnlyList<PgpCertificate>? certificates, Func<int, bool> charge)
    {
        byte[]? missing = null;
        byte[]? failed = null;
        string? failure = null;
        byte[] pk = SignatureEngine.KeyInput(Certificate.Primary.Packet);
        ReadOnlyMemory<byte>[] parts = IsPrimary ? [pk] : [pk, SignatureEngine.KeyInput(Packet)];
        foreach ((byte algorithm, byte[] fingerprint) in revokers)
        {
            if (!Claims(s, algorithm, fingerprint))
            {
                continue;
            }

            PgpKey? revoker = certificates is PgpCertificateSet set
                ? set.FindKey(fingerprint)
                : certificates?.Select(c => c.FindKey(fingerprint)).FirstOrDefault(static k => k is not null);
            if (revoker is null)
            {
                missing = fingerprint;
            }
            else
            {
                if (!charge(revoker.CostOf(s)))
                {
                    return (null, fingerprint, LimitReason);
                }

                (bool? made, string? why) = CheckedBy(s, revoker.Packet, parts);
                if (made == true)
                {
                    return (true, fingerprint, null);
                }

                if (made is null)
                {
                    (failed, failure) = (fingerprint, why);
                }
            }
        }

        return missing is not null ? (null, missing, null) : failed is not null ? (null, failed, failure) : (false, null, null);
    }

    // The key state is asked for again and again: one public-key operation per revocation and revoker key, however often.
    private (bool? Made, string? Why) CheckedBy(SignaturePacket s, KeyPacket revoker, ReadOnlyMemory<byte>[] parts)
    {
        lock (_gate)
        {
            if (!_checked.TryGetValue((s, revoker), out (bool? Made, string? Why) result))
            {
                _checked[(s, revoker)] = result = TryVerify(s, revoker, parts);
            }

            return result;
        }
    }

    private static bool ExpiredAt(SignaturePacket s, long at) => s.ExpirationSeconds is { } e and > 0 && (long)(s.CreationTime ?? 0) + e <= at;

    // RFC 9580 §5.2.3.31: no reason, "key is compromised" and any code we do not know are hard revocations, which invalidate the key at every time;
    // superseded, retired and "user ID no longer valid" only take effect from the moment they were made.
    private static bool IsHardRevocation(SignaturePacket r) => r.ReasonForRevocation is not { Code: 1 or 3 or 32 };

    /// <summary>
    /// Evaluates the key at <paramref name="at"/>: created, bound by its newest valid self-signature then in force, not expired, not revoked.
    /// A soft revocation made later than <paramref name="at"/> does not count, so old signatures stay good; a hard one does (RFC 9580 §5.2.3.31).
    /// Binding signatures and revocations that have themselves expired by then are ignored, as are bindings of a user ID revoked since, and subkey
    /// bindings whose primary key binding signature has expired.
    /// <para>
    /// A key or subkey revocation whose signature cannot be checked (a hash or signature algorithm that is not available, say) leaves
    /// <see cref="PgpKeyState.IsValid"/> as it would otherwise be, and <see cref="PgpKeyState.Reason"/> says that it is there. One that is checked
    /// and fails, or has a critical subpacket that is not understood, is ignored.
    /// </para>
    /// <para>
    /// A revocation by a designated revoker (RFC 9580 §5.2.3.23) can only be checked with that revoker's certificate, which this overload does not
    /// have: such a revocation leaves <see cref="PgpKeyState.IsValid"/> as it would otherwise be, and <see cref="PgpKeyState.Reason"/> says that it
    /// is there and names the revoker's key. Use <see cref="StateAt(DateTimeOffset, IReadOnlyList{PgpCertificate})"/> to have it checked.
    /// </para>
    /// <para>
    /// The signature checks of one call are limited: the primary key and this key together may cost 8,192 units, where one check costs one unit and more
    /// for an RSA key over 4096 bits or with a long exponent, and 256 checks may fail over one key. Past that the key is not valid and
    /// <see cref="PgpKeyState.Reason"/> says that the limit was reached; a revocation that was checked first is still reported.
    /// </para>
    /// </summary>
    public PgpKeyState StateAt(DateTimeOffset at)
    {
        return Evaluate(at, out _);
    }

    /// <summary>
    /// Like <see cref="StateAt(DateTimeOffset)"/>, checking revocations by designated revokers (RFC 9580 §5.2.3.23) with their certificates: one the
    /// named revoker made revokes the key, one it did not make is ignored, and one whose revoker is not among <paramref name="revokers"/> is noted in
    /// <see cref="PgpKeyState.Reason"/> without changing the key's validity.
    /// </summary>
    /// <param name="at">The reference time.</param>
    /// <param name="revokers">Certificates that may hold designated revokers' keys. Only a key the owner named in a valid self-signature counts.</param>
    public PgpKeyState StateAt(DateTimeOffset at, IReadOnlyList<PgpCertificate> revokers)
    {
        ArgumentNullException.ThrowIfNull(revokers);
        return Evaluate(at, out _, revokers);
    }

    // noBinding is true when no binding signature is in force at the time, as opposed to a key that is bound but expired or revoked.
    // With revocationOnly the key is read for its own revocations: the state of the primary key and the lack of a binding do not end the reading early,
    // and only a RevokedReason or an exhausted judgement in the result means anything.
    internal PgpKeyState Evaluate(DateTimeOffset at, out bool noBinding, IReadOnlyList<PgpCertificate>? certificates = null, PgpJudgement? judgement = null,
        bool revocationOnly = false)
    {
        judgement ??= new PgpJudgement(Certificate.CheckLimit);
        noBinding = false;
        DateTimeOffset created = DateTimeOffset.FromUnixTimeSeconds(Packet.CreationTime);
        if (at < created && !revocationOnly)
        {
            return new PgpKeyState(false, "The key did not exist yet at the reference time.", PgpKeyUsage.None, null);
        }

        PgpKeyState? primaryState = IsPrimary || revocationOnly ? null : Certificate.Primary.Evaluate(at, out _, certificates, judgement);
        if (primaryState is { IsValid: false })
        {
            string why = primaryState.Reason == LimitReason ? LimitReason : "The primary key is not valid at the reference time.";
            return new PgpKeyState(false, why, PgpKeyUsage.None, null);
        }

        // One judgement counts the primary key once and then each key asked about, whether or not the checks were made before.
        bool charged = IsPrimary && judgement.PrimaryCharged;
        if (!IsPrimary && judgement.Exhausted)
        {
            judgement.Refused = true;
            return new PgpKeyState(false, LimitReason, PgpKeyUsage.None, null);
        }

        Checked own = Own();
        bool limited = own.Limited;
        if (!charged)
        {
            limited |= !judgement.TryCharge(own.Cost);
        }

        // Signatures that name only other keys count while they fit; they never make a key unusable by not fitting.
        Checked? others = null;
        if (!limited && (charged ? judgement.PrimaryOthers : judgement.OthersCost < judgement.Limit))
        {
            Checked found = Others();
            if (charged || found.Cost <= judgement.Limit - judgement.OthersCost)
            {
                others = found;
                if (!charged)
                {
                    judgement.OthersCost += found.Cost;
                    judgement.PrimaryOthers |= IsPrimary;
                }
            }
        }

        judgement.PrimaryCharged |= IsPrimary;
        List<SignaturePacket> revocations = others is null ? own.Revocations : [.. own.Revocations, .. others.Revocations];

        long now = at.ToUnixTimeSeconds();
        var eligible = new List<SignaturePacket>();
        var revokedUntil = new Dictionary<UserComponent, long>();
        long RevokedUntil(UserComponent user)
        {
            if (!revokedUntil.TryGetValue(user, out long newest))
            {
                newest = own.UserIdRevocations[user].Concat(others?.UserIdRevocations.GetValueOrDefault(user) ?? [])
                    .Where(r => (r.CreationTime ?? 0) <= now && !ExpiredAt(r, now))
                    .Aggregate(-1L, static (max, r) => Math.Max(max, r.CreationTime ?? 0));
                revokedUntil[user] = newest;
            }

            return newest;
        }

        foreach (SignaturePacket s in others is null ? own.Bindings : own.Bindings.Concat(others.Bindings))
        {
            long t = s.CreationTime ?? 0;
            if (t > now || ExpiredAt(s, now))
            {
                continue;
            }

            if (own.FromUserId.TryGetValue(s, out UserComponent? user) && RevokedUntil(user) >= t)
            {
                continue;
            }

            if ((own.BackSignatures.TryGetValue(s, out SignaturePacket? back) || others?.BackSignatures.TryGetValue(s, out back) == true) && ExpiredAt(back!, now))
            {
                continue;
            }

            eligible.Add(s);
        }

        // A revocation found before the limit still revokes; anything else is unknown.
        if (limited)
        {
            judgement.Refused = true;
            judgement.Exhausted = true;
            bool revoked = revocations.Any(r => (r.CreationTime ?? 0) <= now ? !ExpiredAt(r, now) : IsHardRevocation(r));
            return new PgpKeyState(false, revoked ? RevokedReason : LimitReason, PgpKeyUsage.None, null);
        }

        if (eligible.Count == 0 && !revocationOnly)
        {
            noBinding = true;
            return new PgpKeyState(false, IsPrimary ? "No valid self-signature binds the primary key." : "No valid binding signature binds the subkey.", PgpKeyUsage.None, null);
        }

        // RFC 9580 §5.2.3.19: when a user ID is marked primary, the other user IDs do not decide the key's flags or expiry.
        bool primaryUidMarked = eligible.Any(x => own.FromUserId.ContainsKey(x) && x.IsPrimaryUserId);
        PgpKeyUsage? usage = null;
        uint? expiry = null;
        long newestFlagTime = -1;
        long newestExpiryTime = -1;
        foreach (SignaturePacket s in eligible)
        {
            if (primaryUidMarked && own.FromUserId.ContainsKey(s) && !s.IsPrimaryUserId)
            {
                continue;
            }

            long t = s.CreationTime ?? 0;
            if (s.KeyFlags is { } f && t >= newestFlagTime)
            {
                // An empty Key Flags subpacket says the key may do nothing.
                usage = f.Length > 0 ? (PgpKeyUsage)(f.Span[0] & 0x2F) : PgpKeyUsage.None;
                newestFlagTime = t;
            }

            if (t >= newestExpiryTime && (s.KeyFlags is not null || s.KeyExpirationSeconds is not null || IsPrimary))
            {
                expiry = s.KeyExpirationSeconds;
                newestExpiryTime = t;
            }
        }

        foreach (SignaturePacket r in revocations)
        {
            long rt = r.CreationTime ?? 0;
            if (rt <= now && ExpiredAt(r, now))
            {
                continue;
            }

            if (rt <= now || IsHardRevocation(r))
            {
                return new PgpKeyState(false, RevokedReason, PgpKeyUsage.None, null);
            }
        }

        // A revocation that cannot be checked is reported beside the state and does not change it: anyone can add such a packet to a copy of the key.
        var notes = new List<string>();
        if (primaryState?.Reason is { } inherited)
        {
            notes.Add(inherited);
        }

        bool InForce(SignaturePacket r) => (r.CreationTime ?? 0) <= now ? !ExpiredAt(r, now) : IsHardRevocation(r);

        List<(byte Algorithm, byte[] Fingerprint)> named = Revokers().ToList();
        SignaturePacket[] designated = DesignatedRevocations(revocations, named);
        foreach ((SignaturePacket r, string why) in own.Unchecked)
        {
            if (InForce(r))
            {
                notes.Add($"A revocation of {(IsPrimary ? "the primary key" : "this subkey")} is present and could not be checked: {why}");
            }
        }

        foreach (SignaturePacket r in designated)
        {
            if (!InForce(r))
            {
                continue;
            }

            bool fits = true;
            (bool? made, byte[]? revoker, string? why) = CheckDesignated(r, named, certificates, cost =>
            {
                if (charged)
                {
                    return true;
                }

                if (Certificate.IsJoined && cost <= judgement.Limit - judgement.AllowanceCost)
                {
                    judgement.AllowanceCost += cost;
                    return true;
                }

                return fits = judgement.TryCharge(cost);
            });
            if (!fits)
            {
                judgement.Refused = true;
                judgement.Exhausted = true;
                return new PgpKeyState(false, LimitReason, PgpKeyUsage.None, null);
            }

            if (made == true)
            {
                return new PgpKeyState(false, RevokedReason, PgpKeyUsage.None, null);
            }

            if (made is null)
            {
                string name = Convert.ToHexString(revoker!);
                notes.Add(why is null
                    ? $"A revocation by the designated revoker {name} is present and could not be checked without that key's certificate (RFC 9580 §5.2.3.23)."
                    : $"A revocation by the designated revoker {name} is present and could not be checked: {why}");
            }
        }

        if (Certificate.Primary.Own().UncheckedRevokers is { Count: > 0 } doubtful && UncheckedRevoker(doubtful, named, InForce) is { } other)
        {
            notes.Add($"A revocation by the key {Convert.ToHexString(other)} is present and could not be checked: the self-signature that names it as designated revoker could not be checked (RFC 9580 §5.2.3.23).");
        }

        string? note = notes.Count == 0 ? null : string.Join(' ', notes.Distinct());

        DateTimeOffset? expires = expiry is { } e and > 0 ? created.AddSeconds(e) : null;
        usage ??= InferUsage(Packet.Algorithm);
        if (expires is { } x && at >= x)
        {
            return new PgpKeyState(false, "The key has expired.", usage.Value, expires);
        }

        return new PgpKeyState(true, note, usage.Value, expires);
    }

    private static PgpKeyUsage InferUsage(PublicKeyAlgorithm a) => a switch
    {
        PublicKeyAlgorithm.Rsa => PgpKeyUsage.Certify | PgpKeyUsage.Sign | PgpKeyUsage.EncryptCommunications | PgpKeyUsage.EncryptStorage,
        PublicKeyAlgorithm.RsaSignOnly or PublicKeyAlgorithm.Dsa or PublicKeyAlgorithm.Ecdsa or PublicKeyAlgorithm.EdDsaLegacy or PublicKeyAlgorithm.Ed25519 or PublicKeyAlgorithm.Ed448 =>
            PgpKeyUsage.Certify | PgpKeyUsage.Sign,
        _ => PgpKeyUsage.EncryptCommunications | PgpKeyUsage.EncryptStorage,
    };

    /// <summary>The Features octet of the newest valid self-signature (RFC 9580 §5.2.3.32): bit 0x01 SEIPD v1, 0x08 SEIPD v2. Zero when absent.</summary>
    internal byte Features(DateTimeOffset at)
    {
        byte result = 0;
        long newest = -1;
        foreach (SignaturePacket s in Certificate.Primary.Bindings().Concat(Bindings()))
        {
            long t = s.CreationTime ?? 0;
            if (t <= at.ToUnixTimeSeconds() && t >= newest && s.Features is { Length: > 0 } f)
            {
                result = f.Span[0];
                newest = t;
            }
        }

        return result;
    }

    /// <summary>The newest valid self-signature's Preferred Symmetric Algorithms (RFC 9580 §5.2.3.14), most preferred first; empty when absent.</summary>
    internal ReadOnlyMemory<byte> PreferredSymmetric(DateTimeOffset at)
    {
        ReadOnlyMemory<byte> result = default;
        long newest = -1;
        foreach (SignaturePacket s in Certificate.Primary.Bindings().Concat(Bindings()))
        {
            long t = s.CreationTime ?? 0;
            if (t <= at.ToUnixTimeSeconds() && t >= newest && s.PreferredSymmetricAlgorithms is { } p)
            {
                result = p;
                newest = t;
            }
        }

        return result;
    }

    /// <summary>The newest valid self-signature's legacy Preferred AEAD Algorithms (subpacket 34); empty when the key lists none.</summary>
    internal ReadOnlyMemory<byte> PreferredAeadModes(DateTimeOffset at)
    {
        ReadOnlyMemory<byte> result = default;
        long newest = -1;
        foreach (SignaturePacket s in Certificate.Primary.Bindings().Concat(Bindings()))
        {
            long t = s.CreationTime ?? 0;
            if (t <= at.ToUnixTimeSeconds() && t >= newest && s.PreferredAeadAlgorithms is { } p)
            {
                result = p;
                newest = t;
            }
        }

        return result;
    }

    /// <summary>The newest valid self-signature's preferred AEAD ciphersuites (RFC 9580 §5.2.3.15), as pairs of cipher and AEAD identifiers.</summary>
    internal ReadOnlyMemory<byte> PreferredAeadSuites(DateTimeOffset at)
    {
        ReadOnlyMemory<byte> result = default;
        long newest = -1;
        foreach (SignaturePacket s in Certificate.Primary.Bindings().Concat(Bindings()))
        {
            long t = s.CreationTime ?? 0;
            if (t <= at.ToUnixTimeSeconds() && t >= newest && s.PreferredAeadCiphersuites is { } p)
            {
                result = p;
                newest = t;
            }
        }

        return result;
    }
}

/// <summary>
/// An OpenPGP certificate (Transferable Public Key, RFC 9580 §10.1), possibly with secret key material: the primary key and subkeys with their binding
/// data, over a lossless <see cref="TransferableKey"/>. Binding is checked lazily and against the reference time you ask about.
/// </summary>
public sealed class PgpCertificate
{
    private PgpCertificate(TransferableKey key)
    {
        Transferable = key;
        var all = new List<PgpKey>();
        Primary = new PgpKey(this, key.Primary, true, key.DirectSignatures);
        all.Add(Primary);

        // Copies of a subkey (the same fingerprint, so the same key material and creation time) are one key: judged alone, a copy without
        // the revocation that follows another would pass.
        foreach (List<SubkeyComponent> copies in Copies(key.Subkeys, static s => Convert.ToHexString(s.Key.GetFingerprint())))
        {
            all.Add(new PgpKey(this, SecretCopy(copies), false, Union(copies, static s => s.Signatures)));
        }

        Keys = all;

        var users = new List<UserComponent>();
        foreach (List<UserComponent> copies in Copies(key.Users, static u => u.Identity.TagId + ":" + Convert.ToBase64String(u.Identity.Body.Span)))
        {
            UserComponent user = copies[0];
            if (copies.Count > 1)
            {
                user = new UserComponent(user.Identity);
                user.SignatureList.AddRange(Union(copies, static u => u.Signatures));
            }

            users.Add(user);
        }

        Users = users;
    }

    // The User IDs as they are judged: one for all copies of the same packet, with the signatures of all of them.
    internal IReadOnlyList<UserComponent> Users { get; }

    // The components that share an identity, in the order each first appears.
    private static List<List<T>> Copies<T>(IReadOnlyList<T> components, Func<T, string> identity)
    {
        var found = new Dictionary<string, List<T>>(StringComparer.Ordinal);
        var order = new List<List<T>>();
        foreach (T component in components)
        {
            string id = identity(component);
            if (!found.TryGetValue(id, out List<T>? copies))
            {
                found[id] = copies = [];
                order.Add(copies);
            }

            copies.Add(component);
        }

        return order;
    }

    // The signatures of the first copy, then those of each later copy that no earlier one has.
    private static IReadOnlyList<SignaturePacket> Union<T>(List<T> copies, Func<T, IReadOnlyList<SignaturePacket>> signatures)
    {
        if (copies.Count == 1)
        {
            return signatures(copies[0]);
        }

        var all = new List<SignaturePacket>(signatures(copies[0]));
        var seen = new HashSet<string>(all.Select(static s => Convert.ToBase64String(s.Body.Span)), StringComparer.Ordinal);
        foreach (T copy in copies.Skip(1))
        {
            all.AddRange(signatures(copy).Where(s => seen.Add(Convert.ToBase64String(s.Body.Span))));
        }

        return all;
    }

    // The packet that stands for the copies: one that holds the secret key, if any does.
    private static KeyPacket SecretCopy(List<SubkeyComponent> copies) =>
        (copies.FirstOrDefault(static c => c.Key is SecretKeyPacket s && s.Protection.S2k is not { TypeId: (byte)S2kType.GnuExtension })
            ?? copies.FirstOrDefault(static c => c.Key is SecretKeyPacket) ?? copies[0]).Key;

    // True for the certificate that stands for several with one primary key in one call.
    internal bool IsJoined { get; private init; }

    // One certificate with the public packets of all of them. Repeated subkeys and User IDs are judged together as in any certificate.
    internal static PgpCertificate Join(IReadOnlyList<PgpCertificate> copies)
    {
        KeyPacket primary = copies[0].Transferable.Primary;
        var packets = new List<Packet> { primary is SecretKeyPacket secret ? secret.ToPublic() : primary };
        var seen = new HashSet<string>(StringComparer.Ordinal);
        packets.AddRange(copies.SelectMany(static c => c.Transferable.DirectSignatures).Where(s => seen.Add(Convert.ToBase64String(s.Body.Span))));
        foreach (List<UserComponent> same in Copies([.. copies.SelectMany(static c => c.Transferable.Users)], static u => u.Identity.TagId + ":" + Convert.ToBase64String(u.Identity.Body.Span)))
        {
            packets.Add(same[0].Identity);
            packets.AddRange(Union(same, static u => u.Signatures));
        }

        foreach (List<SubkeyComponent> same in Copies([.. copies.SelectMany(static c => c.Transferable.Subkeys)], static k => Convert.ToHexString(k.Key.GetFingerprint())))
        {
            packets.Add(same[0].Key is SecretKeyPacket s ? s.ToPublic() : same[0].Key);
            packets.AddRange(Union(same, static k => k.Signatures));
        }

        return new PgpCertificate(TransferableKey.Parse(packets)) { IsJoined = true, CheckLimit = copies[0].CheckLimit };
    }

    // The newest key of this certificate that may sign, judged with every certificate of the call. A secret certificate offers only its secret keys.
    internal PgpKey? FindSigningKey(DateTimeOffset at, PgpCertificateSet given)
    {
        PgpCertificate judged = given.Judged(this);
        PgpKey? best = judged.FindSigningKey(at, given, new PgpJudgement(judged.CheckLimit), k =>
            FindKey(k.Fingerprint) is { } own && (!HasSecretKeyMaterial || own.Packet is SecretKeyPacket));
        return best is null ? null : FindKey(best.Fingerprint);
    }

    // One copy of a key packet by itself, for work on that packet alone.
    internal PgpKey Copy(KeyPacket packet) => new(this, packet, false, []);

    // The cost of the signature checks one judgement of a certificate may take, in units of an ordinary check. Set lower by tests, before first use.
    internal int CheckLimit { get; set; } = 8192;

    // The keys in order, judged together: the primary key and all subkeys share one limit, as choosing among them needs.
    internal IEnumerable<(PgpKey Key, PgpKeyState State)> JudgeKeys(DateTimeOffset at, IReadOnlyList<PgpCertificate> revokers, PgpJudgement judgement)
    {
        foreach (PgpKey k in Keys)
        {
            yield return (k, k.Evaluate(at, out _, revokers, judgement));
        }
    }

    /// <summary>The underlying packets.</summary>
    public TransferableKey Transferable { get; }

    /// <summary>
    /// Subkeys left out of <see cref="Keys"/> because they did not decode or use a key version this library does not know, with the reason for
    /// each. Their packets stay in <see cref="Transferable"/>, so the certificate writes back unchanged. Empty for a usual certificate.
    /// </summary>
    public IReadOnlyList<SkippedSubkeyComponent> SkippedSubkeys => Transferable.SkippedSubkeys;

    /// <summary>The primary key.</summary>
    public PgpKey Primary { get; }

    /// <summary>
    /// The primary key then the subkeys, in file order. A subkey that appears more than once (the same fingerprint) is one key here, at the place of its
    /// first copy, judged with the signatures of all copies, revocations included; it has the secret part if any copy does. User IDs that repeat are
    /// judged the same way. <see cref="Transferable"/> keeps every packet as read.
    /// </summary>
    public IReadOnlyList<PgpKey> Keys { get; }

    /// <summary>
    /// The User ID texts, in file order. This lists every User ID packet in the certificate, including ones that carry no valid self-signature (anyone can
    /// attach a User ID to a public key, so an uncertified one proves nothing). To list or check only the certified ones, use
    /// <see cref="PgpUserIds.HasSelfSignature"/>.
    /// </summary>
    public IEnumerable<string> UserIds => Transferable.Users.Where(u => u.Identity is UserIdPacket).Select(u => ((UserIdPacket)u.Identity).Text);

    /// <summary>The fingerprint of the primary key.</summary>
    public byte[] Fingerprint => Primary.Fingerprint;

    /// <summary>True when the certificate carries secret key packets.</summary>
    public bool HasSecretKeyMaterial => Transferable.IsSecret;

    /// <summary>This certificate without its secret key material (the same object when it has none).</summary>
    public PgpCertificate ToPublicCertificate() => HasSecretKeyMaterial ? new PgpCertificate(Transferable.ToPublic()) : this;

    /// <summary>Wraps a parsed transferable key.</summary>
    public static PgpCertificate FromTransferable(TransferableKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        return new PgpCertificate(key);
    }

    /// <summary>
    /// Parses the first certificate in binary or ASCII-armored data. Every certificate and armored block of the data is read. Where later ones have the
    /// first one's primary key, the result is all of them merged as <see cref="PgpKeyEditor.Merge"/> does, so that none of their revocations or newer
    /// self-signatures is passed over; a single certificate keeps exactly its packets. Certificates with other primary keys are not returned; use
    /// <see cref="ParseAll"/> to have them.
    /// </summary>
    /// <exception cref="OpenPgpParseException">The data is not a well-formed key ring.</exception>
    public static PgpCertificate Parse(ReadOnlyMemory<byte> data)
    {
        IReadOnlyList<PgpCertificate> all = ParseAll(data);
        PgpCertificate first = all.Count > 0 ? all[0] : throw new OpenPgpParseException(OpenPgpError.Truncated, 0, "no key");
        byte[] fingerprint = first.Fingerprint;
        List<PgpCertificate> copies = [.. all.Skip(1).Where(c => c.Fingerprint.AsSpan().SequenceEqual(fingerprint))];
        return copies.Count == 0 ? first : PgpKeyEditor.Merge(first, Join(copies));
    }

    /// <summary>Parses every certificate in binary or ASCII-armored data (armor blocks may be concatenated).</summary>
    /// <exception cref="OpenPgpParseException">The data is not a well-formed key ring.</exception>
    public static IReadOnlyList<PgpCertificate> ParseAll(ReadOnlyMemory<byte> data)
    {
        var result = new List<PgpCertificate>();
        foreach (byte[] block in PgpFormat.Unarmor(data))
        {
            foreach (TransferableKey k in TransferableKey.ParseAll(PacketParser.ParseAll(block)))
            {
                result.Add(new PgpCertificate(k));
            }
        }

        return result;
    }

    /// <summary>Finds the key whose fingerprint or key ID matches, or null.</summary>
    public PgpKey? FindKey(ReadOnlySpan<byte> fingerprintOrKeyId)
    {
        foreach (PgpKey k in Keys)
        {
            if (fingerprintOrKeyId.Length == 8 ? fingerprintOrKeyId.SequenceEqual(k.KeyId) : fingerprintOrKeyId.SequenceEqual(k.Fingerprint))
            {
                return k;
            }
        }

        return null;
    }

    /// <summary>The newest key that is valid at <paramref name="at"/> and may sign, or null.</summary>
    public PgpKey? FindSigningKey(DateTimeOffset at) => FindSigningKey(at, []);

    /// <summary>
    /// The newest key that is valid at <paramref name="at"/> and may sign, or null, with revocations by designated revokers checked as
    /// <see cref="PgpKey.StateAt(DateTimeOffset, IReadOnlyList{PgpCertificate})"/> does.
    /// </summary>
    public PgpKey? FindSigningKey(DateTimeOffset at, IReadOnlyList<PgpCertificate> revokers) => FindSigningKey(at, revokers, new PgpJudgement(CheckLimit));

    internal PgpKey? FindSigningKey(DateTimeOffset at, IReadOnlyList<PgpCertificate> revokers, PgpJudgement judgement, Func<PgpKey, bool>? held = null)
    {
        ArgumentNullException.ThrowIfNull(revokers);
        PgpKey? best = null;
        foreach ((PgpKey k, PgpKeyState st) in JudgeKeys(at, revokers, judgement))
        {
            bool algOk = k.Algorithm is PublicKeyAlgorithm.Rsa or PublicKeyAlgorithm.RsaSignOnly or PublicKeyAlgorithm.Ecdsa or PublicKeyAlgorithm.EdDsaLegacy or PublicKeyAlgorithm.Ed25519 or PublicKeyAlgorithm.Ed448
                or PublicKeyAlgorithm.MlDsa65Ed25519 or PublicKeyAlgorithm.MlDsa87Ed448
                or PublicKeyAlgorithm.SlhDsaShake128s or PublicKeyAlgorithm.SlhDsaShake128f or PublicKeyAlgorithm.SlhDsaShake256s;
            // A stripped secret key keeps some components as public packets: only a component with secret material can sign (RFC 9580 §10.2).
            bool canUse = held?.Invoke(k) ?? (!HasSecretKeyMaterial || k.Packet is SecretKeyPacket);
            if (st.IsValid && algOk && canUse && (st.Usage & PgpKeyUsage.Sign) != 0 && (best is null || k.Packet.CreationTime > best.Packet.CreationTime))
            {
                best = k;
            }
        }

        return best;
    }

    /// <summary>
    /// The public form of this certificate, written as binary packets, for handing to others: certifications that other keys made as not exportable
    /// (RFC 9580 §5.2.3.19) are left out, and so is a User ID that had no other signature. <see cref="Export(bool)"/> keeps everything.
    /// </summary>
    public byte[] ExportPublic() => ExportPublic(false);

    /// <summary>
    /// The public form of this certificate, as binary packets or as an ASCII-armored <c>PGP PUBLIC KEY BLOCK</c> (RFC 9580 §6.2). Local certifications are left
    /// out as in <see cref="ExportPublic()"/>.
    /// </summary>
    public byte[] ExportPublic(bool armor) => Write(Transferable.ToPublic().WithoutLocalCertifications(), armor, "PGP PUBLIC KEY BLOCK");

    /// <summary>
    /// The certificate as it is held: with its secret key packets when it has them (an ASCII-armored <c>PGP PRIVATE KEY BLOCK</c>), otherwise the public form.
    /// Secret keys are written as they are, protected or not.
    /// </summary>
    public byte[] Export(bool armor = false) => Write(Transferable, armor, HasSecretKeyMaterial ? "PGP PRIVATE KEY BLOCK" : "PGP PUBLIC KEY BLOCK");

    private static byte[] Write(TransferableKey key, bool armor, string label)
    {
        using var ms = new MemoryStream();
        if (armor)
        {
            using var a = new ArmorWriteStream(ms, label, leaveOpen: true);
            key.WriteTo(a);
            a.Complete();
        }
        else
        {
            key.WriteTo(ms);
        }

        return ms.ToArray();
    }
}

/// <summary>Armor handling shared by the message layer: detects armored input and decodes concatenated blocks.</summary>
internal static class PgpFormat
{
    internal static IEnumerable<byte[]> Unarmor(ReadOnlyMemory<byte> data)
    {
        if (data.IsEmpty)
        {
            yield break;
        }

        if (!Armor.LooksArmored(data.Span[0]))
        {
            yield return data.ToArray();
            yield break;
        }

        // Every block is read, each up to where the next begins; one that does not decode is an error.
        List<int> starts = BlockStarts(data.Span);
        if (starts.Count < 2)
        {
            yield return Armor.Decode(data.Span, ArmorReadOptions.Lenient).Data;
            yield break;
        }

        for (int i = 0; i < starts.Count; i++)
        {
            int from = i == 0 ? 0 : starts[i];
            int to = i + 1 < starts.Count ? starts[i + 1] : data.Length;
            yield return Armor.Decode(data.Span[from..to], ArmorReadOptions.Lenient).Data;
        }
    }

    // Where armor header lines begin: at the start of a line, or directly after the closing dashes of the block before.
    private static List<int> BlockStarts(ReadOnlySpan<byte> data)
    {
        var starts = new List<int>();
        ReadOnlySpan<byte> begin = "-----BEGIN PGP "u8;
        for (int at = 0, found; (found = data[at..].IndexOf(begin)) >= 0; at += found + begin.Length)
        {
            int start = at + found;
            ReadOnlySpan<byte> before = data[..start].TrimEnd(" \t\r"u8);
            if (before.IsEmpty || before[^1] == (byte)'\n' || before.EndsWith("-----"u8))
            {
                starts.Add(start);
            }
        }

        return starts;
    }
}

/// <summary>The set of conversions between <see cref="DateTimeOffset"/> and OpenPGP's four-octet times.</summary>
internal static class PgpTime
{
    internal static uint ToSeconds(DateTimeOffset t) => (uint)t.ToUnixTimeSeconds();

    internal static byte[] FourOctets(DateTimeOffset t)
    {
        byte[] b = new byte[4];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(b, ToSeconds(t));
        return b;
    }
}
