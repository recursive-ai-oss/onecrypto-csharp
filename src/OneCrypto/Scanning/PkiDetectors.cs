using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using RecursiveAI.OneCrypto.Wire.Cms;
using RecursiveAI.OneCrypto.Pem;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Tsp;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Scanning;

/// <summary>Inventories the DER and BER structures of the PKI family: certificates, CRLs, CSRs, OCSP responses, PKCS #8 keys (encrypted too), PKCS #12 files, CMS messages and RFC 3161 responses.</summary>
public static class DerInventory
{
    /// <summary>
    /// Tries each structure in turn and adds what it finds. Returns true when the data was recognised, whether or not it held assets.
    /// Each reader is strict, so data matches at most one.
    /// </summary>
    public static bool Inspect(ScanContext ctx, ReadOnlyMemory<byte> der, ScanLocation where, string name)
    {
        if (Certificate.TryParse(der, out Certificate? cert) && cert is not null)
        {
            ctx.Add(AssetBuilder.Certificate(ctx, cert, where));
            return true;
        }

        if (CertificateRevocationList.TryParse(der, out CertificateRevocationList? crl) && crl is not null)
        {
            AddIssued(ctx, AssetKind.RevocationList, crl.IsDelta ? "x509-delta-crl" : "x509-crl", SafeName(() => crl.Issuer.ToString()), where, crl.SignatureAlgorithm, crl.NextUpdate);
            return true;
        }

        if (CertificateSigningRequest.TryParse(der, out CertificateSigningRequest? csr) && csr is not null)
        {
            var a = new CryptoAsset(string.Empty, AssetKind.CertificateRequest, "pkcs10-request", SafeName(() => csr.Subject.ToString()), where);
            a.Algorithms.Add(AlgorithmCatalog.PublicKey(ctx, csr.PublicKey));
            foreach (AlgorithmUse u in AlgorithmCatalog.Signature(ctx, csr.SignatureAlgorithm))
            {
                a.Algorithms.Add(u);
            }

            ctx.Add(a);
            return true;
        }

        if (OcspResponse.TryParse(der, out OcspResponse? ocsp) && ocsp is not null)
        {
            Ocsp(ctx, ocsp, where);
            return true;
        }

        if (EncryptedPrivateKeyInfo.TryParse(der.Span, out EncryptedPrivateKeyInfo? epki) && epki is not null)
        {
            EncryptedKey(ctx, epki, where, name);
            return true;
        }

        if (PrivateKeyInfo.TryParse(der.Span, out PrivateKeyInfo? pki) && pki is not null)
        {
            using (pki)
            {
                AddPrivateKey(ctx, pki, where, name, "pkcs8-private-key", null);
            }

            return true;
        }

        if (PublicKeyInfo.TryParse(der, out PublicKeyInfo? spki) && spki is not null)
        {
            ctx.Add(AssetBuilder.PublicKey(ctx, spki, where, "spki-public-key", name));
            return true;
        }

        if (Pkcs12File.TryParse(der.Span, out Pkcs12File? p12) && p12 is not null)
        {
            Pkcs12(ctx, p12, where, name);
            return true;
        }

        if (CmsInventory.Inspect(ctx, der, where))
        {
            return true;
        }

        if (TimeStampResponse.TryParse(der, out TimeStampResponse? tsr) && tsr is not null)
        {
            if (!tsr.TokenEncoded.IsEmpty)
            {
                CmsInventory.Inspect(ctx, tsr.TokenEncoded, where.Child("token"));
            }

            return true;
        }

        // Legacy PKCS #1 and SEC 1 key structures, which the loader sniffs by outline.
        if (Crypto.TryLoad(der.Span, out LoadedItems? items, out _) && items is not null)
        {
            using (items)
            {
                AddLoaded(ctx, items, where, name);
                return items.Count > 0;
            }
        }

        return false;
    }

    /// <summary>Adds what <see cref="Crypto.Load(ReadOnlySpan{byte}, Func{string, string?}?)"/> returned.</summary>
    public static void AddLoaded(ScanContext ctx, LoadedItems items, ScanLocation where, string name, string privateKeyFormat = "pkcs8-private-key")
    {
        foreach (Certificate c in items.Certificates)
        {
            ctx.Add(AssetBuilder.Certificate(ctx, c, where));
        }

        foreach (PublicKeyInfo k in items.PublicKeys)
        {
            ctx.Add(AssetBuilder.PublicKey(ctx, k, where, "spki-public-key", name));
        }

        foreach (LoadedPrivateKey k in items.PrivateKeys)
        {
            AddPrivateKey(ctx, k.Info, where, name, privateKeyFormat, null);
        }

        foreach (CertificateRevocationList crl in items.Crls)
        {
            AddIssued(ctx, AssetKind.RevocationList, "x509-crl", SafeName(() => crl.Issuer.ToString()), where, crl.SignatureAlgorithm, crl.NextUpdate);
        }

        foreach (CertificateSigningRequest csr in items.CertificateRequests)
        {
            var a = new CryptoAsset(string.Empty, AssetKind.CertificateRequest, "pkcs10-request", SafeName(() => csr.Subject.ToString()), where);
            a.Algorithms.Add(AlgorithmCatalog.PublicKey(ctx, csr.PublicKey));
            foreach (AlgorithmUse u in AlgorithmCatalog.Signature(ctx, csr.SignatureAlgorithm))
            {
                a.Algorithms.Add(u);
            }

            ctx.Add(a);
        }

        foreach (OcspResponse r in items.OcspResponses)
        {
            Ocsp(ctx, r, where);
        }

        foreach (SshPublicKey k in items.SshPublicKeys)
        {
            SshInventory.AddPublicKey(ctx, k, where, "ssh-public-key");
        }

        foreach (SshCertificate c in items.SshCertificates)
        {
            SshInventory.AddCertificate(ctx, c, where);
        }
    }

    private static void AddIssued(ScanContext ctx, AssetKind kind, string format, string name, ScanLocation where, AlgorithmIdentifier sig, DateTimeOffset? nextUpdate)
    {
        var a = new CryptoAsset(string.Empty, kind, format, name, where) { NotAfter = nextUpdate };
        foreach (AlgorithmUse u in AlgorithmCatalog.Signature(ctx, sig))
        {
            a.Algorithms.Add(u);
        }

        ctx.Add(a);
    }

    private static void Ocsp(ScanContext ctx, OcspResponse ocsp, ScanLocation where)
    {
        if (ocsp.Status != OcspResponseStatus.Successful || ocsp.Response.IsEmpty)
        {
            var empty = new CryptoAsset(string.Empty, AssetKind.OcspResponse, "ocsp-response", "OCSP response (" + ocsp.Status + ")", where);
            ctx.Add(empty);
            return;
        }

        try
        {
            OcspBasicResponse basic = OcspBasicResponse.Parse(ocsp.Response);
            var a = new CryptoAsset(string.Empty, AssetKind.OcspResponse, "ocsp-response", "OCSP response", where);
            foreach (AlgorithmUse u in AlgorithmCatalog.Signature(ctx, basic.SignatureAlgorithm))
            {
                a.Algorithms.Add(u);
            }

            a.NotAfter = basic.Responses.Select(r => r.NextUpdate).Where(t => t.HasValue).Max();
            string id = ctx.Add(a);
            int i = 0;
            foreach (Certificate c in basic.Certificates)
            {
                CryptoAsset ca = AssetBuilder.Certificate(ctx, c, where.Child("certs[" + i++ + "]"));
                a.DependsOn.Add(ctx.Add(ca));
            }

            _ = id;
        }
        catch (Exception e) when (e is X509ParseException or FormatException)
        {
            ctx.Issue(where, ScanIssueKind.Malformed, "OCSP response that cannot be read: " + e.Message);
        }
    }

    /// <summary>Adds a PKCS #8 private key. Only the algorithm and its protection are recorded.</summary>
    public static void AddPrivateKey(ScanContext ctx, PrivateKeyInfo key, ScanLocation where, string name, string format, string? protection)
    {
        var a = new CryptoAsset(string.Empty, AssetKind.PrivateKey, format, name, where);
        a.Algorithms.Add(AssetBuilder.PrivateKeyAlgorithm(ctx, key));
        a.With("protection", protection ?? "none");
        ctx.Add(a);
    }

    private static void EncryptedKey(ScanContext ctx, EncryptedPrivateKeyInfo epki, ScanLocation where, string name)
    {
        var a = new CryptoAsset(string.Empty, AssetKind.PrivateKey, "pkcs8-encrypted-private-key", name, where);
        string? password = ctx.Options.Password?.Invoke(name);
        ctx.PasswordWork.Refused = false;
        if (password is not null && epki.TryDecryptWith(password, false, out PrivateKeyInfo? plain, ctx.PasswordWork) == PkcsStatus.Ok && plain is not null)
        {
            using (plain)
            {
                a.Algorithms.Add(AssetBuilder.PrivateKeyAlgorithm(ctx, plain));
            }
        }
        else
        {
            a.With("keyAlgorithm", ReportIfNotOpened(ctx, where) ? NotOpened : "not shown: the key is encrypted and no password was given");
        }

        var props = new Dictionary<string, string>();
        foreach (AlgorithmUse u in AssetBuilder.PasswordBased(ctx, epki.EncryptionAlgorithm, props))
        {
            a.Algorithms.Add(u);
        }

        foreach (KeyValuePair<string, string> p in props)
        {
            a.With(p.Key, p.Value);
        }

        a.With("protection", "password");
        ctx.Add(a);
    }

    private static void Pkcs12(ScanContext ctx, Pkcs12File file, ScanLocation where, string name)
    {
        var a = new CryptoAsset(string.Empty, AssetKind.KeyStore, "pkcs12", name, where);
        Pkcs12Outline outline = file.Outline();
        var props = new Dictionary<string, string>();
        foreach (AlgorithmIdentifier alg in outline.SafeEncryption.Concat(outline.ShroudedKeyEncryption))
        {
            foreach (AlgorithmUse u in AssetBuilder.PasswordBased(ctx, alg, props))
            {
                if (!a.Algorithms.Any(x => x.Key == u.Key && x.Role == u.Role))
                {
                    a.Algorithms.Add(u);
                }
            }
        }

        if (outline.MacDigest is not null)
        {
            string mac = outline.MacDigest.Oid == "1.2.840.113549.1.5.14" ? "PBMAC1" : AlgorithmCatalog.HashName(outline.MacDigest.Oid);
            a.Algorithms.Add(ctx.Algorithm(mac, AlgorithmRole.Mac, outline.MacDigest.Oid));
            a.With("macIterations", outline.MacIterations?.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }

        foreach (KeyValuePair<string, string> p in props)
        {
            a.With(p.Key, p.Value);
        }

        string? password = ctx.Options.Password?.Invoke(name);
        ctx.PasswordWork.Refused = false;
        if (password is not null && file.TryOpenCharged(password, out Pkcs12Contents? contents, requireMac: false, ctx.PasswordWork) == PkcsStatus.Ok && contents is not null)
        {
            using (contents)
            {
                a.With("opened", "true");
                string id = ctx.Add(a);
                int i = 0;
                foreach (Pkcs12Bag bag in contents.AllBags())
                {
                    if (bag.Certificate is Certificate c)
                    {
                        CryptoAsset ca = AssetBuilder.Certificate(ctx, c, where.Child("bag[" + i + "]"));
                        a.DependsOn.Add(ctx.Add(ca));
                    }

                    if (bag.PrivateKey is PrivateKeyInfo k)
                    {
                        var ka = new CryptoAsset(string.Empty, AssetKind.PrivateKey, "pkcs8-private-key", bag.Attributes.Count > 0 ? "key in " + name : "key", where.Child("bag[" + i + "]"));
                        ka.Algorithms.Add(AssetBuilder.PrivateKeyAlgorithm(ctx, k));
                        ka.With("protection", "pkcs12");
                        a.DependsOn.Add(ctx.Add(ka));
                    }

                    i++;
                }

                _ = id;
            }

            return;
        }

        ReportIfNotOpened(ctx, where);
        a.With("opened", "false");
        ctx.Add(a);
    }

    private const string NotOpened = "not opened: the scan's work limit is reached";

    private static bool ReportIfNotOpened(ScanContext ctx, ScanLocation where)
    {
        if (!ctx.PasswordWork.Refused)
        {
            return false;
        }

        ctx.Issue(where, ScanIssueKind.LimitExceeded, NotOpened);
        return true;
    }

    internal static string SafeName(Func<string> f)
    {
        try
        {
            string s = f();
            return s.Length > 300 ? s[..300] : s;
        }
        catch (Exception e) when (e is X509ParseException or FormatException or ArgumentException)
        {
            return string.Empty;
        }
    }
}

/// <summary>Reads PEM text: every block of a file, by label.</summary>
public sealed class PemDetector : IAssetDetector
{
    /// <inheritdoc/>
    public string Name => "pem";

    /// <inheritdoc/>
    public DetectResult Detect(ScanItem item, ScanContext context)
    {
        // A DER file with a BEGIN line in one of its fields is read as DER.
        if (item.Head.Span.IndexOf("-----BEGIN "u8) < 0 || Fixing.SignerVouching.IsBinaryAsn1(item.Head.Span) || !item.TryRead(context.Options.MaxReadBytes, out byte[] data))
        {
            return DetectResult.NotMine;
        }

        if (data.AsSpan().IndexOf("-----BEGIN PGP "u8) >= 0 && data.AsSpan().IndexOf("-----BEGIN PGP "u8) < 64)
        {
            return DetectResult.NotMine;
        }

        if (!PemCodec.TryParseAll(data, PemMode.Lax, out IReadOnlyList<PemBlock> blocks, out PemError error))
        {
            context.Issue(item.Location, ScanIssueKind.Malformed, "PEM text that cannot be decoded: " + error);
            return DetectResult.Handled;
        }

        int index = 0;
        foreach (PemBlock b in blocks)
        {
            ScanLocation at = blocks.Count > 1 ? item.Location.Child("block[" + index + "]") : item.Location;
            index++;
            Block(context, b, at, item.Name);
        }

        return DetectResult.Handled;
    }

    private static void Block(ScanContext ctx, PemBlock b, ScanLocation at, string name)
    {
        string label = b.Label;
        switch (label)
        {
            case "CERTIFICATE" or "X509 CERTIFICATE" or "TRUSTED CERTIFICATE" or "X509 CRL" or "CERTIFICATE REQUEST" or "NEW CERTIFICATE REQUEST" or "OCSP RESPONSE" or "PKCS7" or "CMS" or "PRIVATE KEY" or "ENCRYPTED PRIVATE KEY" or "PUBLIC KEY":
                if (!DerInventory.Inspect(ctx, b.Data, at, name))
                {
                    ctx.Issue(at, ScanIssueKind.Malformed, $"A {label} block that does not decode to that structure.");
                }

                return;
            case "RSA PUBLIC KEY":
                LoadBlock(ctx, b, at, name);
                return;
            case "RSA PRIVATE KEY" or "EC PRIVATE KEY" or "DSA PRIVATE KEY":
                if (b.IsLegacyEncrypted)
                {
                    // RFC 1421 encapsulation: the label names the algorithm, DEK-Info the cipher (e.g. AES-128-CBC,<iv>).
                    var a = new CryptoAsset(string.Empty, AssetKind.PrivateKey, "legacy-pem-private-key", name, at);
                    string alg = label.StartsWith("RSA", StringComparison.Ordinal) ? "RSA" : label.StartsWith("DSA", StringComparison.Ordinal) ? "DSA" : "ECDSA";
                    a.Algorithms.Add(ctx.Algorithm(alg, AlgorithmRole.KeyPair));
                    string cipher = (b.DekInfo ?? "unknown").Split(',')[0];
                    a.Algorithms.Add(ctx.Algorithm(cipher, AlgorithmRole.SymmetricEncryption));
                    a.Algorithms.Add(ctx.Algorithm("EVP-BytesToKey", AlgorithmRole.KeyDerivation));
                    a.With("protection", "password (RFC 1421 encapsulation)");
                    ctx.Add(a);
                }
                else
                {
                    LoadBlock(ctx, b, at, name);
                }

                return;
            case "OPENSSH PRIVATE KEY":
                try
                {
                    SshInventory.AddPrivateKey(ctx, SshPrivateKey.Parse(b.Data), at);
                }
                catch (SshParseException e)
                {
                    ctx.Issue(at, ScanIssueKind.Malformed, "OpenSSH private key: " + e.Message);
                }

                return;
            case "SSH SIGNATURE":
                if (!SshInventory.InspectSignatureBlob(ctx, b.Data, at))
                {
                    ctx.Issue(at, ScanIssueKind.Malformed, "An SSH SIGNATURE block that is not an SSHSIG.");
                }

                return;
            case "EC PARAMETERS" or "DH PARAMETERS" or "DSA PARAMETERS" or "X9.42 DH PARAMETERS" or "PARAMETERS":
                return;
            default:
                if (label.StartsWith("PGP ", StringComparison.Ordinal))
                {
                    ctx.Issue(at, ScanIssueKind.Unrecognised, "OpenPGP armor needs the OpenPGP detector.");
                }
                else
                {
                    ctx.Issue(at, ScanIssueKind.Unrecognised, "PEM label '" + label + "' is not inventoried.");
                }

                return;
        }
    }

    private static void LoadBlock(ScanContext ctx, PemBlock b, ScanLocation at, string name)
    {
        string text = PemCodec.Write(b.Label, b.Data, b.Headers);
        if (Crypto.TryLoad(Encoding.ASCII.GetBytes(text), out LoadedItems? items, out CryptoLoadException? err) && items is not null)
        {
            using (items)
            {
                DerInventory.AddLoaded(ctx, items, at, name, b.Label switch { "RSA PRIVATE KEY" => "pkcs1-private-key", "EC PRIVATE KEY" => "sec1-private-key", "DSA PRIVATE KEY" => "dsa-private-key", _ => "pkcs8-private-key" });
            }

            return;
        }

        ctx.Issue(at, ScanIssueKind.Malformed, $"A {b.Label} block that cannot be read: {err?.Message}");
    }
}

/// <summary>Reads binary ASN.1 files: DER or BER certificates, keys, containers and CMS messages.</summary>
public sealed class DerDetector : IAssetDetector
{
    /// <inheritdoc/>
    public string Name => "der";

    /// <inheritdoc/>
    public DetectResult Detect(ScanItem item, ScanContext context)
    {
        // A DER structure starts with SEQUENCE (0x30). Anything else is not read here.
        if (item.Head.Length < 2 || item.Head.Span[0] != 0x30 || !item.TryRead(context.Options.MaxReadBytes, out byte[] data))
        {
            return DetectResult.NotMine;
        }

        return DerInventory.Inspect(context, data, item.Location, item.Name) ? DetectResult.Handled : DetectResult.NotMine;
    }
}

/// <summary>Reads the certificates in the operating system's stores (opt-in). Private keys are never exported: a certificate that has one is only marked as having it.</summary>
public static class OsStoreInventory
{
    /// <summary>
    /// Adds every certificate in the current user's and the local machine's stores that the platform lets the process open. Stores that cannot be opened
    /// are reported as issues, not errors. <c>X509Store</c> is opened read-only.
    /// </summary>
    public static void Scan(ScanContext ctx)
    {
        foreach (StoreLocation location in new[] { StoreLocation.CurrentUser, StoreLocation.LocalMachine })
        {
            foreach (StoreName store in new[] { StoreName.Root, StoreName.CertificateAuthority, StoreName.My, StoreName.TrustedPeople, StoreName.AuthRoot })
            {
                string pseudo = $"os-store:{location}/{store}";
                ScanLocation where = ScanLocation.ForFile(pseudo);
                try
                {
                    using var s = new X509Store(store, location);
                    s.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
                    foreach (X509Certificate2 c in s.Certificates)
                    {
                        using (c)
                        {
                            if (Certificate.TryParse(c.RawData, out Certificate? cert) && cert is not null)
                            {
                                CryptoAsset a = AssetBuilder.Certificate(ctx, cert, where.Child(c.Thumbprint.ToLowerInvariant()), "x509-certificate-os-store");
                                a.With("store", location + "/" + store);
                                if (c.HasPrivateKey)
                                {
                                    a.With("hasPrivateKey", "true");
                                }

                                ctx.Add(a);
                            }
                            else
                            {
                                ctx.Issue(where.Child(c.Thumbprint.ToLowerInvariant()), ScanIssueKind.Malformed, "A store entry the certificate reader does not accept.");
                            }
                        }
                    }
                }
                catch (Exception e) when (e is CryptographicException or PlatformNotSupportedException or UnauthorizedAccessException or IOException)
                {
                    ctx.Issue(where, ScanIssueKind.Unreadable, "The store cannot be opened: " + e.Message);
                }
            }
        }
    }
}

/// <summary>The detectors the core package supplies, in the order they are tried.</summary>
public static class CoreDetectors
{
    /// <summary>PEM text, binary ASN.1 and OpenSSH files. Detectors for OpenPGP, signed PDFs, mail stores and archives come from the packages that own those formats and are put in front of these.</summary>
    public static IReadOnlyList<IAssetDetector> Default { get; } = [new PemDetector(), new DerDetector(), new SshFileDetector()];
}
