using System.Security.Cryptography;
using RecursiveAI.OneCrypto.OpenPgp.Packets;
using RecursiveAI.OneCrypto.Policy;

namespace RecursiveAI.OneCrypto.OpenPgp;

/// <summary>A running signature hash that can canonicalise text on the way in (RFC 9580 §5.2.1: type 0x01 hashes line endings as CR LF).</summary>
internal sealed class SigHasher : IDisposable
{
    private readonly PgpHash _h;
    private readonly bool _text;
    private bool _lastWasCr;
    private readonly bool _unsupported;

    internal SigHasher(PgpHashAlgorithm hash, ReadOnlySpan<byte> salt, bool text)
    {
        try
        {
            _h = SignatureEngine.Start(hash, salt);
        }
        catch (PgpException)
        {
            // A signature with a hash we do not know is skipped rather than failing the whole message (RFC 9580 §9.5: unknown algorithms are ignored);
            // its digest is never produced, so the signature is reported as not matched.
            _h = new PgpHash(PgpHashAlgorithm.Sha256);
            _unsupported = true;
        }

        _text = text;
    }

    internal void Append(ReadOnlySpan<byte> data)
    {
        if (!_text)
        {
            _h.Append(data);
            return;
        }

        int start = 0;
        for (int i = 0; i < data.Length; i++)
        {
            byte b = data[i];
            if (b == (byte)'\n')
            {
                // A line feed after a carriage return is the second half of CR LF, already emitted; a bare one becomes CR LF.
                _h.Append(data[start..i]);
                if (!_lastWasCr)
                {
                    _h.Append("\r\n"u8);
                }

                start = i + 1;
                _lastWasCr = false;
            }
            else if (b == (byte)'\r')
            {
                _h.Append(data[start..i]);
                _h.Append("\r\n"u8);
                start = i + 1;
                _lastWasCr = true;
            }
            else
            {
                _lastWasCr = false;
            }
        }

        _h.Append(data[start..]);
    }

    internal byte[] Finish(byte version, ReadOnlySpan<byte> signedHeader, ReadOnlySpan<byte> literalMeta = default) =>
        _unsupported ? throw new PgpException(PgpFailure.Unsupported, "The hash algorithm is not supported.") : SignatureEngine.Finish(_h, version, signedHeader, literalMeta);

    /// <summary>The digest, or null when the hash algorithm is one we do not support.</summary>
    internal byte[]? FinishOrNull(byte version, ReadOnlySpan<byte> signedHeader, ReadOnlySpan<byte> literalMeta = default) => _unsupported ? null : SignatureEngine.Finish(_h, version, signedHeader, literalMeta);

    public void Dispose() => _h.Dispose();
}

/// <summary>Turns a signature, its digest and the supplied certificates into a <see cref="PgpSignatureResult"/>.</summary>
internal static class SignatureChecker
{
    // Every signature over some data hashes all of it again (a version 6 salt keeps hash states from being shared), so their number bounds the work.
    internal const int MaxSignatures = 256;

    internal static void RequireCount(int signatures)
    {
        if (signatures > MaxSignatures)
        {
            throw new PgpException(PgpFailure.LimitExceeded, $"More than {MaxSignatures} signatures over the same data.");
        }
    }

    internal static PgpSignatureResult Check(SignaturePacket sig, byte[]? digest, IReadOnlyList<PgpCertificate> certificates, CryptoPolicy policy, DateTimeOffset now,
        IReadOnlyList<byte[]>? openedFor = null, bool acceptUnintended = false,
        PgpCertificateSet? given = null)
    {
        // Keys are found in the certificates to verify with, and judged with every certificate the call was given.
        given ??= new PgpCertificateSet(certificates);
        var reasons = new List<string>();
        List<PgpKey> candidates = Find(sig, certificates);
        bool hinted = candidates.Count > 0;
        if (!hinted)
        {
            candidates = AnySigningKey(sig, certificates);
        }

        if (candidates.Count == 0)
        {
            reasons.Add("None of the supplied certificates contains the issuing key.");
            return new PgpSignatureResult(sig, PgpSignatureStatus.UnknownKey, null, null, reasons);
        }

        if (digest is null)
        {
            reasons.Add("The signature could not be matched to the signed data.");
            return new PgpSignatureResult(sig, PgpSignatureStatus.Invalid, candidates[0], null, reasons);
        }

        if (!HasNoUnknownCritical(sig))
        {
            reasons.Add("The signature has a critical subpacket that is not understood (RFC 9580 §5.2.3.7).");
            return new PgpSignatureResult(sig, PgpSignatureStatus.Invalid, candidates[0], null, reasons);
        }

        if (sig.CreationTime is not { } created)
        {
            reasons.Add("The signature has no creation time (RFC 9580 §5.2.3.11).");
            return new PgpSignatureResult(sig, PgpSignatureStatus.Invalid, candidates[0], null, reasons);
        }

        DateTimeOffset at = DateTimeOffset.FromUnixTimeSeconds(created);
        PolicyDecision hashDecision;
        try
        {
            hashDecision = policy.CheckHash(PgpAlgorithms.PolicyHashName(sig.Hash), CryptoUse.Verify, at);
        }
        catch (PgpException e)
        {
            reasons.Add(e.Message);
            return new PgpSignatureResult(sig, PgpSignatureStatus.Unsupported, candidates[0], null, reasons);
        }

        if (hashDecision.Verdict == PolicyVerdict.Rejected)
        {
            reasons.Add(hashDecision.Reason + " " + hashDecision.Reference);
            return new PgpSignatureResult(sig, PgpSignatureStatus.Rejected, candidates[0], hashDecision, reasons);
        }

        if (hashDecision.Verdict == PolicyVerdict.Flagged)
        {
            reasons.Add(hashDecision.Reason);
        }

        PgpSignatureStatus worst = PgpSignatureStatus.Invalid;
        PgpKey? tried = null;
        foreach (PgpKey k in candidates)
        {
            tried = k;
            PgpKeyState state = given.Judged(k).Evaluate(at, out _, given);
            if (!state.IsValid)
            {
                reasons.Add(state.Reason ?? "The key was not valid when the signature was made.");
                worst = PgpSignatureStatus.KeyNotValid;
                continue;
            }

            if ((state.Usage & PgpKeyUsage.Sign) == 0)
            {
                reasons.Add("The key's flags do not allow signing (RFC 9580 §5.2.3.29).");
                worst = PgpSignatureStatus.KeyNotValid;
                continue;
            }

            if (k.Packet.Material.IsKnown && k.Algorithm is PublicKeyAlgorithm.Rsa or PublicKeyAlgorithm.RsaSignOnly)
            {
                int bits = PgpAlgorithms.BitLength(k.Packet.Material.Values[0].Span);
                if (bits < policy.MinRsaBitsVerify)
                {
                    reasons.Add($"The RSA key has {bits} bits; the policy requires {policy.MinRsaBitsVerify}.");
                    worst = PgpSignatureStatus.Rejected;
                    continue;
                }
            }

            if (policy.FipsMode && PqcSessionKeys.IsPostQuantum(k.Algorithm))
            {
                // FIPS mode never runs the library's own post-quantum code, and the platform has no OpenPGP composite.
                reasons.Add($"FIPS mode refuses OpenPGP post-quantum algorithms ({k.Algorithm}): OpenPGP is not routed to the platform, and the library's own code is not used in FIPS mode.");
                return new PgpSignatureResult(sig, PgpSignatureStatus.Unsupported, k, hashDecision, reasons);
            }

            bool ok;
            try
            {
                ok = SignatureEngine.VerifyDigest(k.Packet, sig, digest);
            }
            catch (PgpException e)
            {
                reasons.Add(e.Message);
                return new PgpSignatureResult(sig, PgpSignatureStatus.Unsupported, k, hashDecision, reasons);
            }

            if (!ok)
            {
                continue;
            }

            if (state.Reason is { } note)
            {
                reasons.Add(note);
            }

            if (created > (ulong)now.ToUnixTimeSeconds())
            {
                reasons.Add("The signature was made after the reference time.");
                return new PgpSignatureResult(sig, PgpSignatureStatus.KeyNotValid, k, hashDecision, reasons);
            }

            if (sig.ExpirationSeconds is { } exp and > 0 && (long)created + exp <= now.ToUnixTimeSeconds())
            {
                reasons.Add("The signature has expired (RFC 9580 §5.2.3.18).");
                return new PgpSignatureResult(sig, PgpSignatureStatus.KeyNotValid, k, hashDecision, reasons);
            }

            bool unintended = !MeantFor(sig, openedFor);
            if (unintended)
            {
                reasons.Add(openedFor is null
                    ? "The signature verifies, but it names its intended recipients and was not read from a message encrypted to one of them (RFC 9580 §5.2.3.36)."
                    : "The signature verifies, but it was made for someone else: the key that opened this message is not among the intended recipients it names (RFC 9580 §5.2.3.36).");
                if (!acceptUnintended)
                {
                    return new PgpSignatureResult(sig, PgpSignatureStatus.Rejected, k, hashDecision, reasons) { NotIntendedRecipient = true };
                }
            }

            if (policy.PostQuantum != PostQuantumMode.Off && policy.FlagQuantumVulnerable && !IsPostQuantumSignature(k.Algorithm))
            {
                // The verdict stays valid: the note says a large quantum computer could forge this kind of signature (NIST IR 8547 §4; rule key.quantum-vulnerable).
                reasons.Add("key.quantum-vulnerable: the signing key's algorithm is broken by a large quantum computer; a post-quantum or hybrid signature is not.");
            }

            return new PgpSignatureResult(sig, PgpSignatureStatus.Valid, k, hashDecision, reasons) { NotIntendedRecipient = unintended };
        }

        if (!hinted)
        {
            reasons.Clear();
            reasons.Add("None of the supplied certificates contains the issuing key.");
            return new PgpSignatureResult(sig, PgpSignatureStatus.UnknownKey, null, null, reasons);
        }

        if (worst == PgpSignatureStatus.Invalid)
        {
            reasons.Add("The signature does not match the data.");
        }

        return new PgpSignatureResult(sig, worst, tried, hashDecision, reasons);
    }

    // RFC 9580 §5.2.3.36: with Intended Recipient Fingerprint subpackets, the signature holds only inside encryption to one of the named primary keys or their
    // subkeys. Only the hashed area counts: what is outside it is not the signer's statement.
    internal static bool MeantFor(SignaturePacket sig, IReadOnlyList<byte[]>? openedFor)
    {
        var named = sig.HashedSubpackets.FindAll(SubpacketType.IntendedRecipientFingerprint).ToList();
        return named.Count == 0
            || (openedFor is not null && named.Any(s => s.Data.Length > 1 && openedFor.Any(f => s.Data.Span[1..].SequenceEqual(f))));
    }

    /// <summary>The RFC 9980 signature algorithms: the ML-DSA composites hold a post-quantum component, SLH-DSA is post-quantum alone.</summary>
    private static bool IsPostQuantumSignature(PublicKeyAlgorithm a) =>
        a is PublicKeyAlgorithm.MlDsa65Ed25519 or PublicKeyAlgorithm.MlDsa87Ed448 or PublicKeyAlgorithm.SlhDsaShake128s or PublicKeyAlgorithm.SlhDsaShake128f or PublicKeyAlgorithm.SlhDsaShake256s;

    private static List<PgpKey> Find(SignaturePacket sig, IReadOnlyList<PgpCertificate> certificates)
    {
        var found = new List<PgpKey>();
        foreach (PgpCertificate c in certificates)
        {
            foreach (PgpKey k in c.Keys)
            {
                if (Matches(sig, k))
                {
                    found.Add(k);
                }
            }
        }

        return found;
    }

    /// <summary>
    /// RFC 9580 §5.2.3.7: a signature with a critical subpacket we do not understand is not valid. Notations are never acted on here, so a critical
    /// notation is one we do not understand either.
    /// </summary>
    internal static bool HasNoUnknownCritical(SignaturePacket sig) =>
        sig.HashedSubpackets.UnrecognizedCritical().Count == 0 && !sig.HashedSubpackets.FindAll(SubpacketType.NotationData).Any(n => n.IsCritical);

    // RFC 9580 §5.2.3.12 and §5.2.3.35: issuer subpackets are hints, and a signature may carry several. A key is a candidate when any of them names it.
    internal static bool Matches(SignaturePacket sig, PgpKey k)
    {
        if (!AlgorithmFits(sig, k))
        {
            return false;
        }

        if (sig.Version == 3)
        {
            return sig.V3IssuerKeyId.Span.SequenceEqual(k.KeyId);
        }

        foreach (SignatureSubpacket s in sig.HashedSubpackets.FindAll(SubpacketType.IssuerFingerprint).Concat(sig.UnhashedSubpackets.FindAll(SubpacketType.IssuerFingerprint)))
        {
            if (s.Data.Length > 1 && s.Data.Span[1..].SequenceEqual(k.Fingerprint))
            {
                return true;
            }
        }

        foreach (SignatureSubpacket s in sig.HashedSubpackets.FindAll(SubpacketType.IssuerKeyId).Concat(sig.UnhashedSubpackets.FindAll(SubpacketType.IssuerKeyId)))
        {
            if (s.Data.Length == 8 && s.Data.Span.SequenceEqual(k.KeyId))
            {
                return true;
            }
        }

        return false;
    }

    private static bool AlgorithmFits(SignaturePacket sig, PgpKey k) =>
        sig.Algorithm == k.Algorithm || (sig.Algorithm is PublicKeyAlgorithm.Rsa or PublicKeyAlgorithm.RsaSignOnly && k.Algorithm is PublicKeyAlgorithm.Rsa or PublicKeyAlgorithm.RsaSignOnly);

    // When the hints name none of the supplied keys (wrong, missing or foreign), every key of the right algorithm is tried: only a key that
    // really verifies the signature can make it valid.
    private static List<PgpKey> AnySigningKey(SignaturePacket sig, IReadOnlyList<PgpCertificate> certificates) =>
        certificates.SelectMany(c => c.Keys).Where(k => AlgorithmFits(sig, k)).ToList();
}
