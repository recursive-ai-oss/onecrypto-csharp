using System.Security.Cryptography;
using RecursiveAI.OneCrypto.OpenPgp.Packets;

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

/// <summary>One key packet of a certificate, the primary key or a subkey, with the signatures that bind it.</summary>
public sealed class PgpKey
{
    private readonly object _gate = new();
    private IReadOnlyList<SignaturePacket>? _bindings;
    private IReadOnlyList<SignaturePacket>? _revocations;
    private IReadOnlyList<(SignaturePacket Signature, string Why)>? _unchecked;
    private IReadOnlyList<SignaturePacket>? _designated;
    private List<(byte Algorithm, byte[] Fingerprint)>? _revokers;
    private readonly Dictionary<(SignaturePacket, KeyPacket), (bool? Made, string? Why)> _checked = [];
    private readonly Dictionary<SignaturePacket, List<SignaturePacket>> _uidRevocations = [];
    private readonly Dictionary<SignaturePacket, SignaturePacket> _backSignatures = [];
    private readonly HashSet<SignaturePacket> _fromUserId = [];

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
            return (SignatureEngine.VerifyDigest(signer, s, SignatureEngine.Digest(s, parts)), null);
        }
        catch (PgpException e)
        {
            return (null, e.Message);
        }
    }

    /// <summary>RFC 9580 §10.1: the signatures that bind this key and carry its flags and expiry, already verified by the primary key.</summary>
    private IReadOnlyList<SignaturePacket> Bindings()
    {
        lock (_gate)
        {
            if (_bindings is not null)
            {
                return _bindings;
            }

            KeyPacket primary = Certificate.Primary.Packet;
            byte[] pk = SignatureEngine.KeyInput(primary);
            var good = new List<SignaturePacket>();
            if (IsPrimary)
            {
                foreach (SignaturePacket s in Certificate.Transferable.DirectSignatures)
                {
                    if (s.Type == SignatureType.DirectKey && Usable(s) && Verifies(s, primary, pk))
                    {
                        good.Add(s);
                    }
                }

                foreach (UserComponent u in Certificate.Transferable.Users)
                {
                    byte[] uid = SignatureEngine.UserIdInput(u.Identity);
                    var revs = new List<SignaturePacket>();
                    var certs = new List<SignaturePacket>();
                    foreach (SignaturePacket s in u.Signatures)
                    {
                        if (s.Type is SignatureType.GenericCertification or SignatureType.PersonaCertification or SignatureType.CasualCertification or SignatureType.PositiveCertification
                            && Usable(s) && Verifies(s, primary, pk, uid))
                        {
                            certs.Add(s);
                        }
                        else if (s.Type == SignatureType.CertificationRevocation && Usable(s) && Verifies(s, primary, pk, uid))
                        {
                            revs.Add(s);
                        }
                    }

                    foreach (SignaturePacket c in certs)
                    {
                        good.Add(c);
                        _fromUserId.Add(c);
                        _uidRevocations[c] = revs;
                    }
                }
            }
            else
            {
                byte[] sk = SignatureEngine.KeyInput(Packet);
                foreach (SignaturePacket s in Signatures)
                {
                    if (s.Type != SignatureType.SubkeyBinding || !Usable(s) || WeakForPostQuantum(s) || !Verifies(s, primary, pk, sk))
                    {
                        continue;
                    }

                    // RFC 9580 §5.2.1.8 / §10.1: a signing-capable subkey proves it consents with an embedded primary key binding signature made by the subkey.
                    bool signs = s.KeyFlags is { Length: > 0 } f && (f.Span[0] & 2) != 0;
                    if (signs)
                    {
                        SignaturePacket? back = s.EmbeddedSignatures.FirstOrDefault(e => e.Type == SignatureType.PrimaryKeyBinding && Usable(e) && Verifies(e, Packet, pk, sk));
                        if (back is null)
                        {
                            continue;
                        }

                        _backSignatures[s] = back;
                    }

                    good.Add(s);
                }
            }

            _bindings = good;
            return good;
        }
    }

    private IReadOnlyList<SignaturePacket> Revocations()
    {
        lock (_gate)
        {
            if (_revocations is not null)
            {
                return _revocations;
            }

            KeyPacket primary = Certificate.Primary.Packet;
            byte[] pk = SignatureEngine.KeyInput(primary);
            var good = new List<SignaturePacket>();
            var unchecked_ = new List<(SignaturePacket, string)>();
            SignatureType type = IsPrimary ? SignatureType.KeyRevocation : SignatureType.SubkeyRevocation;
            ReadOnlyMemory<byte>[] parts = IsPrimary ? [pk] : [pk, SignatureEngine.KeyInput(Packet)];
            foreach (SignaturePacket s in IsPrimary ? Certificate.Transferable.DirectSignatures : Signatures)
            {
                if (s.Type != type || !Usable(s))
                {
                    continue;
                }

                (bool? made, string? why) = TryVerify(s, primary, parts);
                if (made == true)
                {
                    good.Add(s);
                }
                else if (made is null && MayBeFrom(s, Certificate.Primary.Fingerprint))
                {
                    unchecked_.Add((s, why!));
                }
            }

            _unchecked = unchecked_;
            _revocations = good;
            return good;
        }
    }

    // RFC 9580 §5.2.3.23: the keys the owner allows to revoke this certificate, named in the hashed area of a self-signature the primary key
    // verifies. The naming stays in force whatever happens to that self-signature later, so expiry and user ID revocation are not applied.
    private IEnumerable<(byte Algorithm, byte[] Fingerprint)> Revokers()
    {
        foreach (SignaturePacket s in Certificate.Primary.Bindings())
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
    }

    // Revocations of this key that claim to come from a designated revoker. The issuer subpackets are only hints: nothing here is verified yet.
    private IReadOnlyList<SignaturePacket> DesignatedRevocations()
    {
        IReadOnlyList<SignaturePacket> own = Revocations();
        lock (_gate)
        {
            if (_designated is not null)
            {
                return _designated;
            }

            _revokers = Revokers().ToList();
            SignatureType type = IsPrimary ? SignatureType.KeyRevocation : SignatureType.SubkeyRevocation;
            _designated = _revokers.Count == 0
                ? []
                : (IsPrimary ? Certificate.Transferable.DirectSignatures : Signatures)
                    .Where(s => s.Type == type && Usable(s) && !own.Contains(s) && _revokers.Any(r => Claims(s, r.Algorithm, r.Fingerprint)))
                    .ToArray();
            return _designated;
        }
    }

    private static bool Claims(SignaturePacket s, byte algorithm, byte[] fingerprint)
    {
        return (byte)s.Algorithm == algorithm && NamesIssuer(s, fingerprint);
    }

    // True when the signature names this key as its issuer, or names no issuer at all. A revocation that names only other keys is not this key's.
    private static bool MayBeFrom(SignaturePacket s, ReadOnlyMemory<byte> fingerprint)
    {
        bool silent = new[] { s.HashedSubpackets, s.UnhashedSubpackets }.All(static a => !a.FindAll(SubpacketType.IssuerFingerprint).Any() && !a.FindAll(SubpacketType.IssuerKeyId).Any());
        return silent || NamesIssuer(s, fingerprint.ToArray());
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
    private (bool? Made, byte[]? Revoker, string? Why) CheckDesignated(SignaturePacket s, IReadOnlyList<PgpCertificate>? certificates)
    {
        byte[]? missing = null;
        byte[]? failed = null;
        string? failure = null;
        byte[] pk = SignatureEngine.KeyInput(Certificate.Primary.Packet);
        ReadOnlyMemory<byte>[] parts = IsPrimary ? [pk] : [pk, SignatureEngine.KeyInput(Packet)];
        foreach ((byte algorithm, byte[] fingerprint) in _revokers!)
        {
            if (!Claims(s, algorithm, fingerprint))
            {
                continue;
            }

            PgpKey? revoker = certificates?.Select(c => c.FindKey(fingerprint)).FirstOrDefault(static k => k is not null);
            if (revoker is null)
            {
                missing = fingerprint;
            }
            else
            {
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
    internal PgpKeyState Evaluate(DateTimeOffset at, out bool noBinding, IReadOnlyList<PgpCertificate>? certificates = null)
    {
        noBinding = false;
        DateTimeOffset created = DateTimeOffset.FromUnixTimeSeconds(Packet.CreationTime);
        if (at < created)
        {
            return new PgpKeyState(false, "The key did not exist yet at the reference time.", PgpKeyUsage.None, null);
        }

        PgpKeyState? primaryState = IsPrimary ? null : Certificate.Primary.Evaluate(at, out _, certificates);
        if (primaryState is { IsValid: false })
        {
            return new PgpKeyState(false, "The primary key is not valid at the reference time.", PgpKeyUsage.None, null);
        }

        long now = at.ToUnixTimeSeconds();
        var eligible = new List<SignaturePacket>();
        foreach (SignaturePacket s in Bindings())
        {
            long t = s.CreationTime ?? 0;
            if (t > now || ExpiredAt(s, now))
            {
                continue;
            }

            if (_uidRevocations.TryGetValue(s, out List<SignaturePacket>? revs) && revs.Any(r => (r.CreationTime ?? 0) >= t && (r.CreationTime ?? 0) <= now && !ExpiredAt(r, now)))
            {
                continue;
            }

            if (_backSignatures.TryGetValue(s, out SignaturePacket? back) && ExpiredAt(back, now))
            {
                continue;
            }

            eligible.Add(s);
        }

        if (eligible.Count == 0)
        {
            noBinding = true;
            return new PgpKeyState(false, IsPrimary ? "No valid self-signature binds the primary key." : "No valid binding signature binds the subkey.", PgpKeyUsage.None, null);
        }

        // RFC 9580 §5.2.3.19: when a user ID is marked primary, the other user IDs do not decide the key's flags or expiry.
        bool primaryUidMarked = eligible.Any(x => _fromUserId.Contains(x) && x.IsPrimaryUserId);
        PgpKeyUsage? usage = null;
        uint? expiry = null;
        long newestFlagTime = -1;
        long newestExpiryTime = -1;
        foreach (SignaturePacket s in eligible)
        {
            if (primaryUidMarked && _fromUserId.Contains(s) && !s.IsPrimaryUserId)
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

        foreach (SignaturePacket r in Revocations())
        {
            long rt = r.CreationTime ?? 0;
            if (rt <= now && ExpiredAt(r, now))
            {
                continue;
            }

            if (rt <= now || IsHardRevocation(r))
            {
                return new PgpKeyState(false, "The key is revoked.", PgpKeyUsage.None, null);
            }
        }

        // A revocation that cannot be checked is reported beside the state and does not change it: anyone can add such a packet to a copy of the key.
        var notes = new List<string>();
        if (primaryState?.Reason is { } inherited)
        {
            notes.Add(inherited);
        }

        bool InForce(SignaturePacket r) => (r.CreationTime ?? 0) <= now ? !ExpiredAt(r, now) : IsHardRevocation(r);

        IReadOnlyList<SignaturePacket> designated = DesignatedRevocations();
        foreach ((SignaturePacket r, string why) in _unchecked!)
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

            (bool? made, byte[]? revoker, string? why) = CheckDesignated(r, certificates);
            if (made == true)
            {
                return new PgpKeyState(false, "The key is revoked.", PgpKeyUsage.None, null);
            }

            if (made is null)
            {
                string name = Convert.ToHexString(revoker!);
                notes.Add(why is null
                    ? $"A revocation by the designated revoker {name} is present and could not be checked without that key's certificate (RFC 9580 §5.2.3.23)."
                    : $"A revocation by the designated revoker {name} is present and could not be checked: {why}");
            }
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
        foreach (SubkeyComponent s in key.Subkeys)
        {
            all.Add(new PgpKey(this, s.Key, false, s.Signatures));
        }

        Keys = all;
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

    /// <summary>The primary key then the subkeys, in file order.</summary>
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

    /// <summary>Parses the first certificate in binary or ASCII-armored data.</summary>
    /// <exception cref="OpenPgpParseException">The data is not a well-formed key.</exception>
    public static PgpCertificate Parse(ReadOnlyMemory<byte> data)
    {
        IReadOnlyList<PgpCertificate> all = ParseAll(data);
        return all.Count > 0 ? all[0] : throw new OpenPgpParseException(OpenPgpError.Truncated, 0, "no key");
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
    public PgpKey? FindSigningKey(DateTimeOffset at, IReadOnlyList<PgpCertificate> revokers)
    {
        ArgumentNullException.ThrowIfNull(revokers);
        PgpKey? best = null;
        foreach (PgpKey k in Keys)
        {
            PgpKeyState st = k.StateAt(at, revokers);
            bool algOk = k.Algorithm is PublicKeyAlgorithm.Rsa or PublicKeyAlgorithm.RsaSignOnly or PublicKeyAlgorithm.Ecdsa or PublicKeyAlgorithm.EdDsaLegacy or PublicKeyAlgorithm.Ed25519 or PublicKeyAlgorithm.Ed448
                or PublicKeyAlgorithm.MlDsa65Ed25519 or PublicKeyAlgorithm.MlDsa87Ed448
                or PublicKeyAlgorithm.SlhDsaShake128s or PublicKeyAlgorithm.SlhDsaShake128f or PublicKeyAlgorithm.SlhDsaShake256s;
            // A stripped secret key keeps some components as public packets: only a component with secret material can sign (RFC 9580 §10.2).
            bool canUse = !HasSecretKeyMaterial || k.Packet is SecretKeyPacket;
            if (st.IsValid && algOk && canUse && (st.Usage & PgpKeyUsage.Sign) != 0 && (best is null || k.Packet.CreationTime > best.Packet.CreationTime))
            {
                best = k;
            }
        }

        return best;
    }

    /// <summary>The public form of this certificate, written as binary packets.</summary>
    public byte[] ExportPublic() => ExportPublic(false);

    /// <summary>The public form of this certificate, as binary packets or as an ASCII-armored <c>PGP PUBLIC KEY BLOCK</c> (RFC 9580 §6.2).</summary>
    public byte[] ExportPublic(bool armor) => Write(Transferable.ToPublic(), armor, "PGP PUBLIC KEY BLOCK");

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

        yield return Armor.Decode(data.Span, ArmorReadOptions.Lenient).Data;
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
