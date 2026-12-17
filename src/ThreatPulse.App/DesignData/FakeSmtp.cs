using ThreatPulse.Core.Alerts;

namespace ThreatPulse.App.DesignData;

/// <summary>Design-data SMTP transport: records messages, optionally fails (no network).</summary>
public sealed class FakeSmtpSender : ISmtpSender
{
    public List<EmailMessage> Sent { get; } = [];
    public string? FailWith { get; set; }
    public Task SendAsync(SmtpOptions options, EmailMessage message, CancellationToken ct)
    {
        if (FailWith is not null) throw new InvalidOperationException(FailWith);
        Sent.Add(message);
        return Task.CompletedTask;
    }
}

/// <summary>Offline feed validator for design data: addresses containing "bad" are rejected, everything else is a feed named after its host.</summary>
public sealed class FakeFeedValidator : ThreatPulse.Core.Feeds.IFeedValidator
{
    public async Task<ThreatPulse.Core.Feeds.FeedValidation> ValidateAsync(string url, CancellationToken ct = default)
    {
        await Task.Delay(30, ct);
        if (url.Contains("bad", StringComparison.OrdinalIgnoreCase)) return ThreatPulse.Core.Feeds.FeedValidation.Fail("That address is not an RSS/Atom feed.");
        var u = url.Contains("://") ? url : "https://" + url;
        var host = new Uri(u).Host;
        return new(true, host.StartsWith("www.") ? host[4..] : host, 12, u, null);
    }
}

/// <summary>Design-data transport for mails with attachments (bug reports): records them, optionally fails.</summary>
public sealed class FakeAttachmentSmtpSender : IAttachmentSmtpSender
{
    public List<(EmailMessage Message, IReadOnlyList<EmailAttachment> Attachments)> Sent { get; } = [];
    public string? FailWith { get; set; }
    public Task SendAsync(SmtpOptions options, EmailMessage message, IReadOnlyList<EmailAttachment> attachments, CancellationToken ct)
    {
        if (FailWith is not null) throw new InvalidOperationException(FailWith);
        Sent.Add((message, attachments));
        return Task.CompletedTask;
    }
}
