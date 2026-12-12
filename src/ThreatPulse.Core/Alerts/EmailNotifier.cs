using System.Net;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using ThreatPulse.Core.Models;

namespace ThreatPulse.Core.Alerts;

/// <summary>One outgoing mail (plain text + HTML alternative).</summary>
public sealed record EmailMessage(string From, IReadOnlyList<string> To, string Subject, string TextBody, string HtmlBody);

/// <summary>Connection settings handed to the transport.</summary>
public sealed record SmtpOptions(string Host, int Port, string Security, string Username, string? Password, TimeSpan Timeout);

/// <summary>Transport seam so tests don't need a server. Throws on failure.</summary>
public interface ISmtpSender
{
    Task SendAsync(SmtpOptions options, EmailMessage message, CancellationToken ct);
}

/// <summary>Result of an email attempt. <see cref="Sent"/> false with no <see cref="Error"/> means it was skipped/held (see <see cref="Note"/>).</summary>
public sealed record EmailResult(bool Sent, string? Error = null, string? Note = null, int Alerts = 0);

/// <summary>Builds subjects and bodies; pure, unit-tested.</summary>
public static class EmailMessageBuilder
{
    public static string CveUrl(string id) => $"https://nvd.nist.gov/vuln/detail/{id}";

    public static string Subject(IReadOnlyList<Alert> alerts) =>
        alerts.Count == 1 ? $"[ThreatPulse] {alerts[0].Title}" : $"[ThreatPulse] {alerts.Count} alerts: {alerts[0].Title}";

    /// <param name="action">Optional lookup of the recommended action text for a CVE id.</param>
    public static EmailMessage Build(AppSettings s, IReadOnlyList<Alert> alerts, Func<string, string?>? action = null)
    {
        var text = new StringBuilder();
        var html = new StringBuilder("<html><body style=\"font-family:Segoe UI,Arial,sans-serif;color:#1b1f24\">");
        foreach (var a in alerts)
        {
            var act = a.CveId is null ? null : action?.Invoke(a.CveId);
            text.AppendLine(a.Title).AppendLine(a.Body);
            html.Append("<h3 style=\"margin:16px 0 4px\">").Append(WebUtility.HtmlEncode(a.Title)).Append("</h3><p style=\"margin:0 0 6px\">")
                .Append(WebUtility.HtmlEncode(a.Body)).Append("</p>");
            if (a.CveId is not null)
            {
                text.AppendLine(CveUrl(a.CveId));
                html.Append("<p style=\"margin:0 0 6px\"><a href=\"").Append(CveUrl(a.CveId)).Append("\">").Append(WebUtility.HtmlEncode(a.CveId)).Append(" on NVD</a></p>");
            }
            if (!string.IsNullOrWhiteSpace(act))
            {
                text.AppendLine("Recommended action: " + act);
                html.Append("<p style=\"margin:0 0 6px\"><b>Recommended action:</b> ").Append(WebUtility.HtmlEncode(act)).Append("</p>");
            }
            text.AppendLine();
        }
        text.AppendLine("-- ").AppendLine("Sent by ThreatPulse");
        html.Append("<hr style=\"border:none;border-top:1px solid #ddd;margin-top:20px\"><p style=\"color:#6b7280;font-size:12px\">Sent by ThreatPulse</p></body></html>");
        return new EmailMessage(s.Email.From, Recipients(s.Email.To), Subject(alerts), text.ToString(), html.ToString());
    }

    public static EmailMessage BuildBriefing(AppSettings s, DateOnly date, string markdown)
    {
        var text = markdown.TrimEnd() + "\n\n-- \nSent by ThreatPulse\n";
        var html = "<html><body style=\"font-family:Segoe UI,Arial,sans-serif;color:#1b1f24\"><div style=\"white-space:pre-wrap\">"
                   + WebUtility.HtmlEncode(markdown.TrimEnd()) + "</div><hr style=\"border:none;border-top:1px solid #ddd;margin-top:20px\"><p style=\"color:#6b7280;font-size:12px\">Sent by ThreatPulse</p></body></html>";
        return new EmailMessage(s.Email.From, Recipients(s.Email.To), $"[ThreatPulse] Daily briefing {date:yyyy-MM-dd}", text, html);
    }

    public static IReadOnlyList<string> Recipients(string to) =>
        to.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
}

/// <summary>
/// Sends alert emails over SMTP. Alerts from one sync are batched into one mail; at most one mail per
/// <see cref="MinInterval"/> except when the batch holds an ExploitedWatchlist alert (held alerts go out with the next mail or <see cref="FlushPendingAsync"/>).
/// Never throws: failures are logged, returned, and raised once per failure streak via <see cref="Failed"/>.
/// </summary>
public sealed class EmailNotifier
{
    public static readonly TimeSpan MinInterval = TimeSpan.FromMinutes(5);
    public static readonly TimeSpan SmtpTimeout = TimeSpan.FromSeconds(30);

    private readonly Func<AppSettings> _settings;
    private readonly ISecretStore _secrets;
    private readonly ISmtpSender _sender;
    private readonly TimeProvider _time;
    private readonly ILogger _log;
    private readonly Func<string, string?>? _action;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly List<Alert> _pending = [];
    private DateTimeOffset? _lastSent;
    private bool _failureReported;

    /// <summary>Raised with a readable message the first time sending fails (again only after a success).</summary>
    public event Action<string>? Failed;

    public EmailNotifier(Func<AppSettings> settings, ISecretStore secrets, ISmtpSender? sender = null, TimeProvider? time = null,
        ILogger<EmailNotifier>? logger = null, Func<string, string?>? recommendedAction = null)
    {
        _settings = settings; _secrets = secrets;
        _sender = sender ?? new MailKitSender();
        _time = time ?? TimeProvider.System;
        _log = (ILogger?)logger ?? NullLogger.Instance;
        _action = recommendedAction;
    }

    public int PendingCount { get { lock (_pending) return _pending.Count; } }

    public Task<EmailResult> SendAsync(Alert alert, CancellationToken ct = default) => SendBatchAsync([alert], ct);

    public async Task<EmailResult> SendBatchAsync(IReadOnlyList<Alert> alerts, CancellationToken ct = default)
    {
        var s = _settings();
        if (!s.Email.Enabled) return new EmailResult(false, Note: "Email notifications are off.");
        var wanted = alerts.Where(a => s.Email.Kinds.Contains(ToName(a.Kind))).ToList();
        if (wanted.Count == 0) return new EmailResult(false, Note: "No alerts of the selected kinds.");
        var bad = Validate(s.Email);
        if (bad is not null) return Report(new EmailResult(false, bad));
        if (s.Email.RespectQuietHours && wanted.All(a => a.Kind != AlertKind.ExploitedWatchlist)
            && AlertEngine.IsQuietHours(_time.GetLocalNow().TimeOfDay, s.QuietStart, s.QuietEnd))
            return new EmailResult(false, Note: "Quiet hours.");

        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            lock (_pending) _pending.AddRange(wanted);
            return await SendPendingLockedAsync(s, forced: wanted.Any(a => a.Kind == AlertKind.ExploitedWatchlist), ct).ConfigureAwait(false);
        }
        finally { _gate.Release(); }
    }

    /// <summary>Sends held alerts if the interval has elapsed (call after each sync).</summary>
    public async Task<EmailResult> FlushPendingAsync(CancellationToken ct = default)
    {
        if (PendingCount == 0) return new EmailResult(false, Note: "Nothing pending.");
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var s = _settings();
            if (!s.Email.Enabled) { lock (_pending) _pending.Clear(); return new EmailResult(false, Note: "Email notifications are off."); }
            return await SendPendingLockedAsync(s, false, ct).ConfigureAwait(false);
        }
        finally { _gate.Release(); }
    }

    private async Task<EmailResult> SendPendingLockedAsync(AppSettings s, bool forced, CancellationToken ct)
    {
        var now = _time.GetUtcNow();
        if (!forced && _lastSent is { } last && now - last < MinInterval)
            return new EmailResult(false, Note: $"Held: at most one email per {MinInterval.TotalMinutes:0} minutes.");
        List<Alert> batch;
        lock (_pending) { batch = [.. _pending]; }
        if (batch.Count == 0) return new EmailResult(false, Note: "Nothing pending.");
        var msg = EmailMessageBuilder.Build(s, batch, _action);
        var r = await TrySendAsync(s, msg, ct).ConfigureAwait(false);
        if (r.Sent) { lock (_pending) _pending.Clear(); _lastSent = now; return r with { Alerts = batch.Count }; }
        lock (_pending) { if (_pending.Count > 50) _pending.RemoveRange(0, _pending.Count - 50); }
        return r;
    }

    /// <summary>Sends the daily briefing Markdown as the mail body (if Email is enabled and DailyBriefing is selected). Not rate limited.</summary>
    public async Task<EmailResult> SendBriefingAsync(DateOnly date, string markdown, CancellationToken ct = default)
    {
        var s = _settings();
        if (!s.Email.Enabled || !s.Email.Kinds.Contains(AlertKindName.DailyBriefing)) return new EmailResult(false, Note: "Briefing email is off.");
        var bad = Validate(s.Email);
        if (bad is not null) return Report(new EmailResult(false, bad));
        if (s.Email.RespectQuietHours && AlertEngine.IsQuietHours(_time.GetLocalNow().TimeOfDay, s.QuietStart, s.QuietEnd))
            return new EmailResult(false, Note: "Quiet hours.");
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try { return await TrySendAsync(s, EmailMessageBuilder.BuildBriefing(s, date, markdown), ct).ConfigureAwait(false); }
        finally { _gate.Release(); }
    }

    /// <summary>Sends a test mail with the current settings (ignores the Enabled switch and rate limit). Never throws.</summary>
    public async Task<EmailResult> SendTestAsync(CancellationToken ct = default)
    {
        var s = _settings();
        var bad = Validate(s.Email);
        if (bad is not null) return new EmailResult(false, bad);
        var alert = new Alert(AlertKind.BigNews, "Test email from ThreatPulse", "If you can read this, your email notifications are set up correctly.");
        var msg = EmailMessageBuilder.Build(s, [alert]) with { Subject = "[ThreatPulse] Test email" };
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var r = await TrySendAsync(s, msg, ct, reportFailure: false).ConfigureAwait(false);
            return r;
        }
        finally { _gate.Release(); }
    }

    private async Task<EmailResult> TrySendAsync(AppSettings s, EmailMessage msg, CancellationToken ct, bool reportFailure = true)
    {
        try
        {
            var e = s.Email;
            var opts = new SmtpOptions(e.Host.Trim(), e.Port, e.Security, e.Username.Trim(), _secrets.Get(SecretNames.SmtpPassword), SmtpTimeout);
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(SmtpTimeout + TimeSpan.FromSeconds(5));
            await _sender.SendAsync(opts, msg, cts.Token).ConfigureAwait(false);
            _failureReported = false;
            return new EmailResult(true);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex)
        {
            var text = Friendly(ex);
            _log.LogWarning(ex, "Sending email failed");
            var r = new EmailResult(false, text);
            return reportFailure ? Report(r) : r;
        }
    }

    private EmailResult Report(EmailResult r)
    {
        if (r.Error is not null && !_failureReported)
        {
            _failureReported = true;
            try { Failed?.Invoke("Email notification failed: " + r.Error); } catch { /* UI handler problems must not matter */ }
        }
        return r;
    }

    public static string? Validate(EmailSettings e)
    {
        if (string.IsNullOrWhiteSpace(e.Host)) return "Enter the SMTP server.";
        if (e.Port is < 1 or > 65535) return "The port must be between 1 and 65535.";
        if (string.IsNullOrWhiteSpace(e.From)) return "Enter the sender address (From).";
        if (EmailMessageBuilder.Recipients(e.To).Count == 0) return "Enter at least one recipient (To).";
        return null;
    }

    private static string Friendly(Exception ex) => ex switch
    {
        OperationCanceledException or TimeoutException => "The mail server did not answer within 30 seconds.",
        _ => ex.Message,
    };

    public static AlertKindName ToName(AlertKind k) => k switch
    {
        AlertKind.ExploitedWatchlist => AlertKindName.ExploitedWatchlist,
        AlertKind.CriticalWatchlist => AlertKindName.CriticalWatchlist,
        AlertKind.HighEpss => AlertKindName.HighEpss,
        AlertKind.BigNews => AlertKindName.BigNews,
        _ => AlertKindName.DailyBriefing,
    };
}

/// <summary>MailKit SMTP transport.</summary>
public sealed class MailKitSender : ISmtpSender
{
    public async Task SendAsync(SmtpOptions o, EmailMessage m, CancellationToken ct)
    {
        var mime = new MimeKit.MimeMessage();
        mime.From.Add(MimeKit.MailboxAddress.Parse(m.From));
        foreach (var t in m.To) mime.To.Add(MimeKit.MailboxAddress.Parse(t));
        mime.Subject = m.Subject;
        mime.Body = new MimeKit.BodyBuilder { TextBody = m.TextBody, HtmlBody = m.HtmlBody }.ToMessageBody();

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
