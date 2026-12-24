using System.Collections;
using RecursiveAI.OneCrypto.OpenPgp.Packets;

namespace RecursiveAI.OneCrypto.OpenPgp;

// The certificates one call was given, in all its lists. Those with one primary key are judged as one certificate that holds the packets of all of
// them, so that the newest self-signature decides and a revocation counts, whichever of them holds it. The joined certificate has no secret key
// material and is only judged: what a caller gets back, and every secret key that is used, comes from the certificates it passed in.
internal sealed class PgpCertificateSet : IReadOnlyList<PgpCertificate>
{
    private readonly List<PgpCertificate> _all = [];
    private readonly Dictionary<string, List<PgpCertificate>> _byPrimary = new(StringComparer.Ordinal);
    private readonly Dictionary<string, PgpCertificate> _joined = new(StringComparer.Ordinal);
    private readonly Dictionary<string, PgpKey?> _found = new(StringComparer.Ordinal);

    internal PgpCertificateSet(params IEnumerable<PgpCertificate>[] lists)
    {
        var seen = new HashSet<PgpCertificate>(ReferenceEqualityComparer.Instance);
        foreach (PgpCertificate c in lists.SelectMany(static l => l))
        {
            if (!seen.Add(c))
            {
                continue;
            }

            _all.Add(c);
            string id = Convert.ToHexString(c.Fingerprint);
            if (!_byPrimary.TryGetValue(id, out List<PgpCertificate>? copies))
            {
                _byPrimary[id] = copies = [];
            }

            copies.Add(c);
        }
    }

    public int Count => _all.Count;

    public PgpCertificate this[int index] => _all[index];

    public IEnumerator<PgpCertificate> GetEnumerator() => _all.GetEnumerator();

    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();

    // The certificates of the call with the same primary key as this one.
    internal IReadOnlyList<PgpCertificate> CopiesOf(PgpCertificate certificate) =>
        _byPrimary.TryGetValue(Convert.ToHexString(certificate.Fingerprint), out List<PgpCertificate>? copies) ? copies : [];

    // What is judged for this certificate: itself when the call has no other with its primary key, otherwise the joined one, built once.
    internal PgpCertificate Judged(PgpCertificate certificate)
    {
        IReadOnlyList<PgpCertificate> copies = CopiesOf(certificate);
        if (copies.All(c => ReferenceEquals(c, certificate)))
        {
            return certificate;
        }

        string id = Convert.ToHexString(certificate.Fingerprint);
        if (!_joined.TryGetValue(id, out PgpCertificate? joined))
        {
            _joined[id] = joined = PgpCertificate.Join(copies);
        }

        return joined;
    }

    internal PgpKey Judged(PgpKey key)
    {
        PgpCertificate judged = Judged(key.Certificate);
        return ReferenceEquals(judged, key.Certificate) ? key : judged.FindKey(key.Fingerprint) ?? key;
    }

    // The first key of the call with this fingerprint, looked up once.
    internal PgpKey? FindKey(byte[] fingerprint)
    {
        string id = Convert.ToHexString(fingerprint);
        if (!_found.TryGetValue(id, out PgpKey? key))
        {
            _found[id] = key = _all.Select(c => c.FindKey(fingerprint)).FirstOrDefault(static k => k is not null);
        }

        return key;
    }
}
