using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Fuzz;

/// <summary>
/// LMS, HSS, XMSS and XMSS^MT verification of hostile input. The input is a scheme byte, a length-prefixed public key, a length-prefixed
/// message and the signature; verification must return a bool for every input and never throw.
/// </summary>
internal static class HashSigTarget
{
    public static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 3)
        {
            return;
        }

        int pubLength = data[1];
        if (data.Length < 3 + pubLength)
        {
            return;
        }

        ReadOnlySpan<byte> pub = data.Slice(2, pubLength);
        int messageLength = data[2 + pubLength];
        int at = 3 + pubLength;
        if (data.Length < at + messageLength)
        {
            return;
        }

        ReadOnlySpan<byte> message = data.Slice(at, messageLength);
        ReadOnlySpan<byte> signature = data[(at + messageLength)..];
        _ = (data[0] & 3) switch
        {
            0 => Lms.Verify(pub, message, signature),
            1 => Hss.Verify(pub, message, signature),
            2 => Xmss.Verify(pub, message, signature),
            _ => XmssMt.Verify(pub, message, signature),
        };
    }

    private static byte[] Frame(int scheme, ReadOnlySpan<byte> pub, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
    {
        byte[] frame = new byte[3 + pub.Length + message.Length + signature.Length];
        frame[0] = (byte)scheme;
        frame[1] = (byte)pub.Length;
        pub.CopyTo(frame.AsSpan(2));
        frame[2 + pub.Length] = (byte)message.Length;
        message.CopyTo(frame.AsSpan(3 + pub.Length));
        signature.CopyTo(frame.AsSpan(3 + pub.Length + message.Length));
        return frame;
    }

    public static IEnumerable<byte[]> Seeds()
    {
        byte[] message = "fuzz"u8.ToArray();
        using (LmsPrivateKey lms = LmsPrivateKey.Generate(new LmsParameters(LmsType.Sha256M24H5, LmotsType.Sha256N24W1), new InMemorySignatureStateStore()))
        {
            yield return Frame(0, lms.PublicKey, message, lms.Sign(message));
        }

        using (HssPrivateKey hss = HssPrivateKey.Generate([new(LmsType.Sha256M24H5, LmotsType.Sha256N24W1), new(LmsType.Sha256M24H5, LmotsType.Sha256N24W1)], new InMemorySignatureStateStore()))
        {
            yield return Frame(1, hss.PublicKey, message, hss.Sign(message));
        }

        using (XmssMtPrivateKey mt = XmssMtPrivateKey.Generate(XmssMtType.Sha2H20D4N192, new InMemorySignatureStateStore()))
        {
            yield return Frame(3, mt.PublicKey, message, mt.Sign(message));
        }
    }
}
