using System.Security.Cryptography;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Asn1;

namespace OneCrypto.Tests;

// RSA public keys of any size, as they arrive in data: encoded here, so no platform has to import them first. Nobody holds the private key.
internal static class UnheldRsaKey
{
    public static PublicKeyInfo Create(int modulusBits, long exponent = 65537)
    {
        byte[] n = RandomNumberGenerator.GetBytes(modulusBits / 8);
        n[0] |= 0x80;
        n[^1] |= 1;
        byte[] e = BitConverter.GetBytes(exponent);
        Array.Reverse(e);
        var key = new Asn1Writer();
        key.PushSequence();
        key.WriteUnsignedInteger(n);
        key.WriteUnsignedInteger(e.AsSpan().TrimStart((byte)0));
        key.Pop();
        var spki = new Asn1Writer();
        spki.PushSequence();
        spki.PushSequence();
        spki.WriteObjectIdentifier(KnownOids.RsaEncryption);
        spki.WriteNull();
        spki.Pop();
        spki.WriteBitString(key.Encode());
        spki.Pop();
        return PublicKeyInfo.Parse(spki.Encode());
    }

    // Below the modulus and as long as it, so that the check reaches the key.
    public static byte[] Signature(int modulusBits)
    {
        byte[] s = RandomNumberGenerator.GetBytes(modulusBits / 8);
        s[0] = 0;
        return s;
    }
}
