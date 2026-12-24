namespace RecursiveAI.OneCrypto.Pkcs;

/// <summary>
/// The key-derivation work that many password-protected items share, so that many files are bounded like one. One PBKDF2 or PKCS #12 iteration costs one
/// unit, and so does one unit of scrypt's N * r * p. It comes on top of the limits each item has.
/// </summary>
internal sealed class KdfBudget(long left)
{
    public long Left { get; set; } = left;

    /// <summary>Set when a derivation did not fit in what was left; the caller clears it before the next item.</summary>
    public bool Refused { get; set; }

    /// <summary>Takes <paramref name="units"/> before the work is done, or refuses and takes nothing.</summary>
    public bool TrySpend(long units)
    {
        if (units > Left)
        {
            Refused = true;
            return false;
        }

        Left -= units;
        return true;
    }
}
