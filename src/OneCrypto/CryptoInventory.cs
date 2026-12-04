using RecursiveAI.OneCrypto.Scanning;

namespace RecursiveAI.OneCrypto;

/// <summary>The one-call entry point for "where is my quantum-vulnerable cryptography?": scan files and directories and get the inventory and the fix list.</summary>
public static class CryptoInventory
{
    /// <summary>
    /// Scans files and directory trees with the formats the core package reads (certificates, keys, PKCS #12, CMS, OpenSSH). Packages for OpenPGP,
    /// PDF, mail and archives add their detectors through <see cref="ScanOptions.Detectors"/>; the <c>onecrypto scan</c> command uses all of them.
    /// The scan reads only: nothing is decrypted, verified, fetched or changed.
    /// </summary>
    /// <param name="paths">Files and directories. A missing path is reported as an issue in the result.</param>
    /// <param name="cancellationToken">Cancels the scan.</param>
    /// <returns>The assets, the fix list, what could not be read, and counts. Dates are judged at the time of the call.</returns>
    public static InventoryReport Scan(IEnumerable<string> paths, CancellationToken cancellationToken = default)
    {
        var scanner = new InventoryScanner();
        foreach (string p in paths)
        {
            scanner.ScanPath(p, cancellationToken);
        }

        return scanner.Build();
    }
}
