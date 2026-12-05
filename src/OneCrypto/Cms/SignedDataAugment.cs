using System.Linq;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.X509;
using RecursiveAI.OneCrypto.Wire.Cms;

namespace RecursiveAI.OneCrypto;

public sealed partial class SignedData
{
    /// <summary>
    /// A copy of this message with more certificates and revocation values in the <c>certificates</c> and <c>crls</c> fields. Everything already
    /// there stays byte for byte and in its place; signed parts and signer infos are untouched, so existing signatures and time-stamps stay valid.
    /// New elements are appended, and an element already present (same octets) is not added twice.
    /// </summary>
    /// <param name="certificates">Certificates to add.</param>
    /// <param name="revocationChoices">Complete encoded <c>RevocationInfoChoice</c> elements to add: a <c>CertificateList</c> (RFC 5652 §10.2.1), or an
    /// <c>[1] OtherRevocationInfoFormat</c> such as an OCSP response (RFC 5940). Adding one of the second kind raises the version to 5, as RFC 5652 §5.1 asks.</param>
    /// <returns>The new message, re-encoded as definite-length BER; this instance when nothing is new.</returns>
    public SignedData WithValidationData(IEnumerable<Certificate>? certificates, IEnumerable<ReadOnlyMemory<byte>>? revocationChoices)
    {
        var certs = new List<byte[]>(_certificateElements.Select(static c => c.ToArray()));
        int certsBefore = certs.Count;
        foreach (Certificate c in certificates ?? [])
        {
            if (!certs.Any(x => x.AsSpan().SequenceEqual(c.Encoded.Span)))
            {
                certs.Add(c.Encoded.ToArray());
            }
        }

        var revs = new List<byte[]>(_crlElements.Select(static c => c.ToArray()));
        int revsBefore = revs.Count;
        foreach (ReadOnlyMemory<byte> r in revocationChoices ?? [])
        {
            if (r.IsEmpty || (r.Span[0] != 0x30 && r.Span[0] != 0xA1))
            {
                throw new ArgumentException("A revocation choice is a CertificateList (SEQUENCE) or an [1] OtherRevocationInfoFormat.", nameof(revocationChoices));
            }

            if (!revs.Any(x => x.AsSpan().SequenceEqual(r.Span)))
            {
                revs.Add(r.ToArray());
            }
        }

        if (certs.Count == certsBefore && revs.Count == revsBefore)
        {
            return this;
        }

        int version = revs.Any(static r => r[0] == 0xA1) ? Math.Max(Version, 5) : Version;
        var parts = new List<byte[]> { DerWriter.SignedInteger(version), _digestAlgorithmsEncoded.ToArray(), _encapsulatedEncoded.ToArray() };
        if (certs.Count > 0)
        {
            parts.Add(DerWriter.Tlv(0xA0, [.. certs]));
        }

        if (revs.Count > 0)
        {
            parts.Add(DerWriter.Tlv(0xA1, [.. revs]));
        }

        parts.Add(DerWriter.Tlv(0x31, [.. Signers.Select(static s => s.Encoded.ToArray())]));
        byte[] ci = DerWriter.Sequence(DerWriter.Oid(CmsOids.SignedData), DerWriter.Context(0, DerWriter.Sequence([.. parts])));
        return Parse(ci, Limits);
    }
}
