using System.Linq;
using RecursiveAI.OneCrypto.Asn1;

namespace RecursiveAI.OneCrypto.X509;

/// <summary>One qualified certificate statement (RFC 3739 §3.2.6, ETSI EN 319 412-5 §4).</summary>
/// <param name="Id">The statement identifier.</param>
/// <param name="Info">The statementInfo as encoded, or empty when the statement carries none.</param>
public sealed record QcStatement(string Id, ReadOnlyMemory<byte> Info);

/// <summary>The qcStatements extension (RFC 3739 §3.2.6; ETSI EN 319 412-5): the statements a CA makes about a qualified certificate.</summary>
/// <param name="Statements">The statements in encoded order.</param>
public sealed record QcStatements(IReadOnlyList<QcStatement> Statements) : IExtensionValue<QcStatements>
{
    /// <summary>id-etsi-qcs-QcCompliance: the certificate is a qualified certificate (EN 319 412-5 §4.2.1).</summary>
    public const string QcComplianceOid = "0.4.0.1862.1.1";

    /// <summary>id-etsi-qcs-QcLimitValue (§4.3.2).</summary>
    public const string QcLimitValueOid = "0.4.0.1862.1.2";

    /// <summary>id-etsi-qcs-QcRetentionPeriod (§4.3.3).</summary>
    public const string QcRetentionPeriodOid = "0.4.0.1862.1.3";

    /// <summary>id-etsi-qcs-QcSSCD: the private key is in a qualified signature or seal creation device (§4.2.2).</summary>
    public const string QcSscdOid = "0.4.0.1862.1.4";

    /// <summary>id-etsi-qcs-QcPDS: PKI disclosure statement locations (§4.3.4).</summary>
    public const string QcPdsOid = "0.4.0.1862.1.5";

    /// <summary>id-etsi-qcs-QcType (§4.2.3).</summary>
    public const string QcTypeOid = "0.4.0.1862.1.6";

    /// <summary>id-etsi-qct-esign: a certificate for electronic signatures.</summary>
    public const string QcTypeEsign = "0.4.0.1862.1.6.1";

    /// <summary>id-etsi-qct-eseal: a certificate for electronic seals.</summary>
    public const string QcTypeEseal = "0.4.0.1862.1.6.2";

    /// <summary>id-etsi-qct-web: a certificate for website authentication.</summary>
    public const string QcTypeWeb = "0.4.0.1862.1.6.3";

    /// <summary>id-etsi-qcs-QcCClegislation (§4.2.4).</summary>
    public const string QcLegislationOid = "0.4.0.1862.1.7";

    /// <inheritdoc/>
    public static string ExtensionOid => KnownOids.QcStatements;

    /// <summary>The statement with this identifier, or null.</summary>
    /// <param name="id">The identifier.</param>
    public QcStatement? Find(string id) => Statements.FirstOrDefault(s => s.Id == id);

    /// <summary>True when the QcCompliance statement is present.</summary>
    public bool IsQualified => Find(QcComplianceOid) is not null;

    /// <summary>True when the QcSSCD statement is present: the certificate states that its key is in a QSCD.</summary>
    public bool StatesQscd => Find(QcSscdOid) is not null;

    /// <summary>The QcType identifiers (<see cref="QcTypeEsign"/>, <see cref="QcTypeEseal"/>, <see cref="QcTypeWeb"/>); empty when the statement is absent or its content is malformed. A qualified certificate without QcType is for electronic signatures (EN 319 412-5 §4.2.3).</summary>
    public IReadOnlyList<string> Types
    {
        get
        {
            QcStatement? s = Find(QcTypeOid);
            if (s is null || s.Info.IsEmpty)
            {
                return [];
            }

            try
            {
                var outer = new Asn1Reader(s.Info.Span, Asn1Rules.Ber, X509Limits.Default.Asn1);
                Asn1Reader seq = outer.ReadSequence();
                var list = new List<string>();
                while (seq.HasData && list.Count < X509Limits.Default.MaxListEntries)
                {
                    list.Add(seq.ReadObjectIdentifier());
                }

                return list;
            }
            catch (Asn1ParseException)
            {
                return [];
            }
        }
    }

    /// <inheritdoc/>
    public static QcStatements Parse(ReadOnlyMemory<byte> value) => ExtensionHelpers.Run("qcStatements", value, static (v, lim) =>
    {
        Asn1Reader s = ExtensionHelpers.OpenSequence(v, lim);
        var list = new List<QcStatement>();
        while (s.HasData)
        {
            if (list.Count >= lim.MaxListEntries)
            {
                throw X509Read.Limit("qcStatements", "too many statements");
            }

            Asn1Reader st = s.ReadSequence();
            string id = st.ReadObjectIdentifier();
            ReadOnlyMemory<byte> info = st.HasData ? X509Read.Slice(v, st.ReadEncodedValue()) : ReadOnlyMemory<byte>.Empty;
            st.ThrowIfNotEmpty();
            list.Add(new QcStatement(id, info));
        }

        return new QcStatements(list);
    });

    /// <inheritdoc/>
    public byte[] Encode() => DerWriter.Sequence([.. Statements.Select(s => s.Info.IsEmpty ? DerWriter.Sequence(DerWriter.Oid(s.Id)) : DerWriter.Sequence(DerWriter.Oid(s.Id), s.Info.ToArray()))]);
}
