using System.Text;
using RecursiveAI.OneCrypto.Scanning;
using RecursiveAI.OneMail;

namespace RecursiveAI.OneCrypto.Cli.Scan;

/// <summary>
/// Opens mail files and stores with OneMail (EML, mbox, MSG, PST/OST, Maildir, EMLX, OLM and the other formats it reads) and scans every attachment, embedded message and
/// text body with the same detectors, so S/MIME and OpenPGP messages, attached certificates and keys are found wherever the mail format keeps them.
/// </summary>
internal sealed class OneMailDetector : IAssetDetector
{
    private static readonly string[] s_extensions = [".eml", ".mbox", ".mbx", ".emlx", ".msg", ".pst", ".ost", ".olm", ".dbx", ".mbs"];

    public string Name => "mail";

    public DetectResult Detect(ScanItem item, ScanContext context)
    {
        if (!Claims(item))
        {
            return DetectResult.NotMine;
        }

        try
        {
            using Stream s = item.Open();
            using MailContainer container = Mail.Open(s);
            int count = 0;
            foreach (IMailItem message in container.Enumerate())
            {
                context.CancellationToken.ThrowIfCancellationRequested();
                if (++count > context.Options.MaxMembersPerContainer)
                {
                    context.Issue(item.Location, ScanIssueKind.LimitExceeded, $"More than {context.Options.MaxMembersPerContainer} messages; the rest were not examined.");
                    break;
                }

                string label = container.IsStore ? "message[" + count + "]" : "message";
                Message(context, message, item.Location.Child(label), item.Depth);
            }
        }
        catch (UnsupportedMailFormatException)
        {
            return DetectResult.NotMine;
        }
        catch (Exception e) when (e is InvalidDataException or FormatException or NotSupportedException or IOException)
        {
            context.Issue(item.Location, ScanIssueKind.Malformed, "Mail data that cannot be read: " + e.Message);
        }

        return DetectResult.Handled;
    }

    private static bool Claims(ScanItem item)
    {
        string ext = Path.GetExtension(item.Name).ToLowerInvariant();
        if (Array.IndexOf(s_extensions, ext) >= 0)
        {
            return true;
        }

        ReadOnlySpan<byte> h = item.Head.Span;
        if (h.StartsWith("!BDN"u8))
        {
            return true;
        }

        // Header-only sniffing for .eml-like files without an extension: a message starts with RFC 5322 header lines (the first line decides, then MIME-Version or Content-Type confirms).
        if (h.Length < 16 || h[0] > 0x7F)
        {
            return false;
        }

        string text = Encoding.ASCII.GetString(h[..Math.Min(h.Length, 2048)]);
        bool starts = text.StartsWith("From ", StringComparison.Ordinal) || text.StartsWith("Received:", StringComparison.OrdinalIgnoreCase) || text.StartsWith("Return-Path:", StringComparison.OrdinalIgnoreCase) ||
                      text.StartsWith("MIME-Version:", StringComparison.OrdinalIgnoreCase) || text.StartsWith("From:", StringComparison.OrdinalIgnoreCase) || text.StartsWith("Message-ID:", StringComparison.OrdinalIgnoreCase) ||
                      text.StartsWith("Date:", StringComparison.OrdinalIgnoreCase) || text.StartsWith("Subject:", StringComparison.OrdinalIgnoreCase) || text.StartsWith("To:", StringComparison.OrdinalIgnoreCase);
        return starts && (text.Contains("MIME-Version:", StringComparison.OrdinalIgnoreCase) || text.Contains("Content-Type:", StringComparison.OrdinalIgnoreCase));
    }

    private static void Message(ScanContext ctx, IMailItem message, ScanLocation where, int depth)
    {
        int index = 0;
        foreach (IMailAttachment att in message.Attachments)
        {
            index++;
            string name = att.FileName ?? att.ContentType.Replace('/', '_') + "-" + index;
            ScanLocation at = where.Child(name);
            if (att.Embedded is IMailItem inner)
            {
                Message(ctx, inner, at, depth + 1);
                continue;
            }

            if (att.Size > ctx.Options.MaxMemberBytes || !ctx.CanExpand(at, att.Size, depth))
            {
                if (att.Size > ctx.Options.MaxMemberBytes)
                {
                    ctx.Issue(at, ScanIssueKind.LimitExceeded, $"The attachment is {att.Size} bytes, over the {ctx.Options.MaxMemberBytes}-byte member limit; not examined.");
                }

                continue;
            }

            using Stream a = att.Open();
            using var ms = new MemoryStream();
            a.CopyTo(ms);
            byte[] data = ms.ToArray();
            ctx.ScanChild(at, data, depth);
        }

        // Inline OpenPGP: armor inside the text of the message.
        foreach ((MailBody? body, string label) in new[] { (message.TextBody, "text-body"), (message.HtmlBody, "html-body") })
        {
            if (body is null)
            {
                continue;
            }

            string text = body.ReadText();
            int pgp = text.IndexOf("-----BEGIN PGP ", StringComparison.Ordinal);
            if (pgp >= 0 && text.Length <= ctx.Options.MaxMemberBytes)
            {
                ctx.ScanChild(where.Child(label), Encoding.UTF8.GetBytes(text[pgp..]), depth);
            }
        }
    }
}
