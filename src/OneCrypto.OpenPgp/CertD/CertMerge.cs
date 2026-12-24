using RecursiveAI.OneCrypto.OpenPgp.Packets;

namespace RecursiveAI.OneCrypto.OpenPgp.CertD;

/// <summary>
/// The merge the shared certificate directory applies on insert: the union of two copies of one certificate. Components and signatures that
/// the stored copy already has stay exactly as stored; those only the new copy has are appended in the new copy's order. Nothing is
/// re-encoded, so every kept packet keeps its original bytes and a copy that adds nothing leaves the stored certificate unchanged. Where the
/// stored copy repeats a User ID or subkey, a signature that any of the copies has counts as present.
/// </summary>
public static class CertMerge
{
    /// <summary>
    /// Merges <paramref name="incoming"/> into <paramref name="existing"/>. The two must have the same primary key. Trust packets of the incoming
    /// copy are dropped (they belong to the keyring they came from); those of the stored copy are kept.
    /// </summary>
    /// <param name="existing">The stored certificate, or null when there is none (the result is then the incoming certificate without trust packets).</param>
    /// <param name="incoming">The certificate being inserted.</param>
    /// <param name="changed">True when the result differs from <paramref name="existing"/>; always true when there is none.</param>
    /// <returns>The merged certificate.</returns>
    /// <exception cref="ArgumentException">The primary keys differ.</exception>
    public static TransferableKey Merge(TransferableKey? existing, TransferableKey incoming, out bool changed)
    {
        ArgumentNullException.ThrowIfNull(incoming);
        if (existing is null)
        {
            changed = true;
            return StripTrust(incoming);
        }

        if (!existing.Primary.GetFingerprint().AsSpan().SequenceEqual(incoming.Primary.GetFingerprint())) // public data
        {
            throw new ArgumentException("The certificates have different primary keys.", nameof(incoming));
        }

        var packets = new List<Packet>(existing.Packets);
        changed = false;

        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (SignaturePacket s in existing.DirectSignatures)
        {
            seen.Add(Identity(s));
        }

        int insertAt = IndexAfterDirect(packets, existing);
        foreach (SignaturePacket s in incoming.DirectSignatures)
        {
            if (seen.Add(Identity(s)))
            {
                packets.Insert(insertAt++, s);
                changed = true;
            }
        }

        // The stored copies of each component and what they hold, gathered once, so that repeated copies cost no more than the first.
        static string UserKey(UserComponent u) => u.Identity.TagId + ":" + Convert.ToBase64String(u.Identity.Body.Span);
        Dictionary<string, (UserComponent First, HashSet<string> Held)> users = existing.Users.GroupBy(UserKey, StringComparer.Ordinal)
            .ToDictionary(static g => g.Key, static g => (g.First(), g.SelectMany(static u => u.Signatures).Select(Identity).ToHashSet(StringComparer.Ordinal)), StringComparer.Ordinal);
        Dictionary<string, (SubkeyComponent First, HashSet<string> Held)> subkeys = existing.Subkeys.GroupBy(static k => k.Key.FingerprintHex, StringComparer.Ordinal)
            .ToDictionary(static g => g.Key, static g => (g.First(), g.SelectMany(static k => k.Signatures).Select(Identity).ToHashSet(StringComparer.Ordinal)), StringComparer.Ordinal);

        foreach (UserComponent u in incoming.Users)
        {
            if (!users.TryGetValue(UserKey(u), out (UserComponent First, HashSet<string> Held) stored))
            {
                // RFC 9580 §10.1: user IDs come before the first subkey.
                int userAt = packets.FindIndex(p => p.TagId is (byte)PacketTag.PublicSubkey or (byte)PacketTag.SecretSubkey);
                if (userAt < 0)
                {
                    userAt = packets.Count;
                }

                packets.Insert(userAt, u.Identity);
                packets.InsertRange(userAt + 1, u.Signatures);
                changed = true;
                continue;
            }

            if (AddSignatures(packets, stored.First.Identity, stored.First.Signatures, stored.Held, u.Signatures))
            {
                changed = true;
            }
        }

        foreach (SubkeyComponent sk in incoming.Subkeys)
        {
            if (!subkeys.TryGetValue(sk.Key.FingerprintHex, out (SubkeyComponent First, HashSet<string> Held) stored))
            {
                packets.Add(sk.Key);
                packets.AddRange(sk.Signatures);
                changed = true;
                continue;
            }

            if (AddSignatures(packets, stored.First.Key, stored.First.Signatures, stored.Held, sk.Signatures))
            {
                changed = true;
            }
        }

        return changed ? TransferableKey.Parse(packets) : existing;
    }

    /// <summary>Returns the certificate without its trust packets, as the directory stores it.</summary>
    /// <param name="key">The certificate.</param>
    public static TransferableKey StripTrust(TransferableKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (!key.Packets.Any(p => p.TagId == (byte)PacketTag.Trust))
        {
            return key;
        }

        return TransferableKey.Parse(key.Packets.Where(p => p.TagId != (byte)PacketTag.Trust).ToList());
    }

    // Adds the signatures of the incoming component that no copy of the stored component (held) has, right after the last signature of the copy
    // they go to (have).
    private static bool AddSignatures(List<Packet> packets, Packet owner, IReadOnlyList<SignaturePacket> have, HashSet<string> held,
        IReadOnlyList<SignaturePacket> add)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        int at = packets.IndexOf(owner) + 1;
        foreach (SignaturePacket s in have)
        {
            int i = packets.IndexOf(s);
            if (i >= at)
            {
                at = i + 1;
            }
        }

        bool any = false;
        foreach (SignaturePacket s in add)
        {
            string id = Identity(s);
            if (!held.Contains(id) && seen.Add(id))
            {
                packets.Insert(at++, s);
                any = true;
            }
        }

        return any;
    }

    private static int IndexAfterDirect(List<Packet> packets, TransferableKey existing)
    {
        int at = 1;
        foreach (SignaturePacket s in existing.DirectSignatures)
        {
            at = Math.Max(at, packets.IndexOf(s) + 1);
        }

        return at;
    }

    // A signature is the same signature when everything it covers and its values agree; the unhashed subpackets are not part of that, since
    // anyone may add to them without invalidating it.
    private static string Identity(SignaturePacket s)
    {
        using var ms = new MemoryStream();
        ms.Write(s.SignedHeader.Span);
        ms.Write(s.HashPrefix.Span);
        ms.Write(s.Salt.Span);
        ms.Write(s.Material.Raw.Span);
        return Convert.ToHexString(ms.ToArray());
    }
}
