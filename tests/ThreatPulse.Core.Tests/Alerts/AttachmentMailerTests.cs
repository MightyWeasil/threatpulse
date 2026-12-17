using ThreatPulse.Core.Alerts;
using ThreatPulse.Core.Secrets;
using Xunit;

namespace ThreatPulse.Core.Tests;

public class AttachmentMailerTests
{
    private sealed class Recorder : IAttachmentSmtpSender
    {
        public SmtpOptions? Options; public EmailMessage? Message; public IReadOnlyList<EmailAttachment>? Attachments; public string? Fail;
        public Task SendAsync(SmtpOptions o, EmailMessage m, IReadOnlyList<EmailAttachment> a, CancellationToken ct)
        {
            if (Fail is not null) throw new InvalidOperationException(Fail);
            Options = o; Message = m; Attachments = a; return Task.CompletedTask;
        }
    }

    private static AppSettings Configured() => new() { Email = { Host = "smtp.example.com", From = "me@example.com", To = "me@example.com", Username = "me" } };

    [Fact]
    public async Task Sends_text_body_and_attachment_with_the_saved_password()
    {
        var secrets = new MemorySecretStore(); secrets.Set(SecretNames.SmtpPassword, "pw");
        var rec = new Recorder();
        var mailer = new AttachmentMailer(Configured, secrets, rec);
        Assert.True(mailer.IsConfigured);
        var r = await mailer.SendAsync("[ThreatPulse bug] x", "body", [EmailAttachment.Text("report.txt", "hello")]);
        Assert.True(r.Sent);
        Assert.Equal("pw", rec.Options!.Password);
        Assert.Equal("[ThreatPulse bug] x", rec.Message!.Subject);
        var a = Assert.Single(rec.Attachments!);
        Assert.Equal("report.txt", a.FileName);
        Assert.Equal("hello", System.Text.Encoding.UTF8.GetString(a.Content));
    }

    [Fact]
    public async Task Not_configured_or_failing_transport_returns_an_error_instead_of_throwing()
    {
        var m1 = new AttachmentMailer(() => new AppSettings(), new MemorySecretStore(), new Recorder());
        Assert.False(m1.IsConfigured);
        Assert.False((await m1.SendAsync("s", "b", [])).Sent);
        var m2 = new AttachmentMailer(Configured, new MemorySecretStore(), new Recorder { Fail = "boom" });
        var r = await m2.SendAsync("s", "b", []);
        Assert.False(r.Sent); Assert.Equal("boom", r.Error);
    }
}
