using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace ThreatPulse.Core.Alerts;

/// <summary>A file attached to an outgoing mail.</summary>
public sealed record EmailAttachment(string FileName, string ContentType, byte[] Content)
{
    public static EmailAttachment Text(string fileName, string text) => new(fileName, "text/plain; charset=utf-8", new UTF8Encoding(false).GetBytes(text));
}

/// <summary>
/// Additive transport seam for mail with attachments (<see cref="ISmtpSender"/> has none). <see cref="MailKitSender"/> is untouched;
/// <see cref="MailKitAttachmentSender"/> reuses the same SMTP options.
/// </summary>
public interface IAttachmentSmtpSender
{
    Task SendAsync(SmtpOptions options, EmailMessage message, IReadOnlyList<EmailAttachment> attachments, CancellationToken ct);
}

public sealed class MailKitAttachmentSender : IAttachmentSmtpSender
{
    public async Task SendAsync(SmtpOptions o, EmailMessage m, IReadOnlyList<EmailAttachment> attachments, CancellationToken ct)
    {
        var mime = new MimeKit.MimeMessage();
        mime.From.Add(MimeKit.MailboxAddress.Parse(m.From));
        foreach (var t in m.To) mime.To.Add(MimeKit.MailboxAddress.Parse(t));
        mime.Subject = m.Subject;
        var body = new MimeKit.BodyBuilder { TextBody = m.TextBody, HtmlBody = string.IsNullOrEmpty(m.HtmlBody) ? null : m.HtmlBody };
        foreach (var a in attachments) body.Attachments.Add(a.FileName, a.Content, MimeKit.ContentType.Parse(a.ContentType));
        mime.Body = body.ToMessageBody();

        var secure = o.Security switch
        {
            "SslOnConnect" => MailKit.Security.SecureSocketOptions.SslOnConnect,
            "None" => MailKit.Security.SecureSocketOptions.None,
            _ => MailKit.Security.SecureSocketOptions.StartTls,
        };
        using var client = new MailKit.Net.Smtp.SmtpClient { Timeout = (int)o.Timeout.TotalMilliseconds };
        await client.ConnectAsync(o.Host, o.Port, secure, ct).ConfigureAwait(false);
        if (!string.IsNullOrEmpty(o.Username))
            await client.AuthenticateAsync(o.Username, o.Password ?? "", ct).ConfigureAwait(false);
        await client.SendAsync(MimeKit.FormatOptions.Default, new MailKit.SendRequest(mime), ct).ConfigureAwait(false);
        await client.DisconnectAsync(true, CancellationToken.None).ConfigureAwait(false);
    }
}

/// <summary>
/// Sends one-off mails with attachments (bug reports) using the user's configured SMTP account. Not rate limited, never throws:
/// the result carries the error text. Recipients are the configured "To" addresses (the user forwards the report).
/// </summary>
public sealed class AttachmentMailer(Func<AppSettings> settings, ISecretStore secrets, IAttachmentSmtpSender? sender = null, ILogger<AttachmentMailer>? logger = null)
{
    private readonly IAttachmentSmtpSender _sender = sender ?? new MailKitAttachmentSender();
    private readonly ILogger _log = (ILogger?)logger ?? NullLogger.Instance;

    /// <summary>True when SMTP email is set up well enough to send (host, port, from, recipients).</summary>
    public bool IsConfigured => EmailNotifier.Validate(settings().Email) is null;

    public async Task<EmailResult> SendAsync(string subject, string textBody, IReadOnlyList<EmailAttachment> attachments, CancellationToken ct = default)
    {
        var s = settings();
        var bad = EmailNotifier.Validate(s.Email);
        if (bad is not null) return new EmailResult(false, bad);
        try
        {
            var e = s.Email;
            var opts = new SmtpOptions(e.Host.Trim(), e.Port, e.Security, e.Username.Trim(), secrets.Get(SecretNames.SmtpPassword), EmailNotifier.SmtpTimeout);
            var msg = new EmailMessage(e.From, EmailMessageBuilder.Recipients(e.To), subject, textBody, "");
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(EmailNotifier.SmtpTimeout + TimeSpan.FromSeconds(5));
            await _sender.SendAsync(opts, msg, attachments, cts.Token).ConfigureAwait(false);
            return new EmailResult(true);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Sending the bug report email failed");
            return new EmailResult(false, ex is OperationCanceledException or TimeoutException ? "The mail server did not answer within 30 seconds." : ex.Message);
        }
    }
}
