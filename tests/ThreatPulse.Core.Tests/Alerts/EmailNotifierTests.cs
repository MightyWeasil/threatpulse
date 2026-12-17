using System.Net;
using System.Net.Sockets;
using System.Text;
using ThreatPulse.Core.Alerts;
using ThreatPulse.Core.Models;
using ThreatPulse.Core.Secrets;
using Xunit;

namespace ThreatPulse.Core.Tests;

internal sealed class FakeSmtp : ISmtpSender
{
    public List<(SmtpOptions Opt, EmailMessage Msg)> Sent { get; } = [];
    public Exception? Throw { get; set; }
    public Task SendAsync(SmtpOptions o, EmailMessage m, CancellationToken ct)
    {
        if (Throw is not null) throw Throw;
        Sent.Add((o, m));
        return Task.CompletedTask;
    }
}

public class EmailNotifierTests
{
    private readonly AppSettings _s = new()
    {
        Email = { Enabled = true, Host = "smtp.example", Port = 587, Username = "me", From = "tp@example.com", To = "a@x.com, b@x.com" },
    };
    private readonly FakeSmtp _smtp = new();
    private readonly ManualTime _time = new(new DateTimeOffset(2026, 12, 1, 12, 0, 0, TimeSpan.Zero));
    private readonly MemorySecretStore _sec = new();

    private EmailNotifier N() { _sec.Set(SecretNames.SmtpPassword, "pw"); return new(() => _s, _sec, _smtp, _time, null, id => id == "CVE-1" ? "Update to 2.0" : null); }
    private static Alert Exploited(string id = "CVE-1") => new(AlertKind.ExploitedWatchlist, $"Actively exploited: {id}", "Body <b>x</b>", id);
    private static Alert Crit(string id) => new(AlertKind.CriticalWatchlist, $"Critical CVE: {id}", "Matches.", id);

    [Fact]
    public async Task Builds_text_and_html_with_link_action_and_footer()
    {
        var r = await N().SendAsync(Exploited());
        Assert.True(r.Sent);
        var (opt, m) = Assert.Single(_smtp.Sent);
        Assert.Equal("smtp.example", opt.Host);
        Assert.Equal("pw", opt.Password);
        Assert.Equal(TimeSpan.FromSeconds(30), opt.Timeout);
        Assert.Equal(["a@x.com", "b@x.com"], m.To);
        Assert.Equal("[ThreatPulse] Actively exploited: CVE-1", m.Subject);
        Assert.Contains("https://nvd.nist.gov/vuln/detail/CVE-1", m.TextBody);
        Assert.Contains("Recommended action: Update to 2.0", m.TextBody);
        Assert.Contains("Sent by ThreatPulse", m.TextBody);
        Assert.Contains("href=\"https://nvd.nist.gov/vuln/detail/CVE-1\"", m.HtmlBody);
        Assert.Contains("Body &lt;b&gt;x&lt;/b&gt;", m.HtmlBody);   // escaped
        Assert.Contains("Sent by ThreatPulse", m.HtmlBody);
    }

    [Fact]
    public async Task Alerts_from_one_batch_become_one_email()
    {
        var r = await N().SendBatchAsync([Crit("CVE-2"), Crit("CVE-3")]);
        Assert.Equal(2, r.Alerts);
        var (_, m) = Assert.Single(_smtp.Sent);
        Assert.Contains("2 alerts", m.Subject);
        Assert.Contains("CVE-2", m.TextBody); Assert.Contains("CVE-3", m.TextBody);
    }

    [Fact]
    public async Task Second_non_exploited_mail_within_five_minutes_is_held_then_flushed()
    {
        var n = N();
        await n.SendBatchAsync([Crit("CVE-2")]);
        var held = await n.SendBatchAsync([Crit("CVE-3")]);
        Assert.False(held.Sent);
        Assert.Equal(1, n.PendingCount);
        Assert.Single(_smtp.Sent);

        _time.Now += TimeSpan.FromMinutes(5.1);
        var flushed = await n.FlushPendingAsync();
        Assert.True(flushed.Sent);
        Assert.Equal(2, _smtp.Sent.Count);
        Assert.Contains("CVE-3", _smtp.Sent[1].Msg.TextBody);
        Assert.Equal(0, n.PendingCount);
    }

    [Fact]
    public async Task Exploited_bypasses_rate_limit_and_carries_held_alerts()
    {
        var n = N();
        await n.SendBatchAsync([Crit("CVE-2")]);
        await n.SendBatchAsync([Crit("CVE-3")]);          // held
        var r = await n.SendBatchAsync([Exploited("CVE-9")]);
        Assert.True(r.Sent);
        Assert.Equal(2, _smtp.Sent.Count);
        Assert.Contains("CVE-3", _smtp.Sent[1].Msg.TextBody);
        Assert.Contains("CVE-9", _smtp.Sent[1].Msg.TextBody);
    }

    [Fact]
    public async Task Alert_kinds_not_selected_are_not_sent()
    {
        _s.Email.Kinds = [AlertKindName.ExploitedWatchlist];
        var r = await N().SendBatchAsync([Crit("CVE-2")]);
        Assert.False(r.Sent);
        Assert.Empty(_smtp.Sent);
    }

    [Fact]
    public async Task Disabled_sends_nothing_but_test_still_works()
    {
        _s.Email.Enabled = false;
        var n = N();
        Assert.False((await n.SendAsync(Exploited())).Sent);
        var t = await n.SendTestAsync();
        Assert.True(t.Sent);
        Assert.Equal("[ThreatPulse] Test email", _smtp.Sent[0].Msg.Subject);
    }

    [Fact]
    public async Task Quiet_hours_respected_only_when_configured_and_never_for_exploited()
    {
        var local = _time.GetLocalNow();
        _s.QuietStart = TimeOnly.FromTimeSpan(local.TimeOfDay - TimeSpan.FromHours(1));
        _s.QuietEnd = TimeOnly.FromTimeSpan(local.TimeOfDay + TimeSpan.FromHours(1));
        var n = N();
        Assert.True((await n.SendBatchAsync([Crit("CVE-2")])).Sent);   // RespectQuietHours default false
        _time.Now += TimeSpan.FromMinutes(10);
        _s.Email.RespectQuietHours = true;
        Assert.False((await n.SendBatchAsync([Crit("CVE-3")])).Sent);
        Assert.True((await n.SendBatchAsync([Exploited("CVE-4")])).Sent);
    }

    [Fact]
    public async Task Failure_is_returned_never_thrown_and_raised_once()
    {
        var n = N();
        var raised = new List<string>();
        n.Failed += raised.Add;
        _smtp.Throw = new InvalidOperationException("535 auth failed");
        var r1 = await n.SendBatchAsync([Exploited()]);
        var r2 = await n.SendBatchAsync([Exploited("CVE-5")]);
        Assert.False(r1.Sent); Assert.Contains("535", r1.Error);
        Assert.False(r2.Sent);
        Assert.Single(raised);
        _smtp.Throw = null;
        Assert.True((await n.SendBatchAsync([Exploited("CVE-6")])).Sent);   // failed alerts kept and resent
        Assert.Contains("CVE-5", _smtp.Sent[0].Msg.TextBody);
        _smtp.Throw = new IOException("down");
        await n.SendBatchAsync([Exploited("CVE-7")]);
        Assert.Equal(2, raised.Count);                                    // new streak after a success
    }

    [Fact]
    public async Task Test_reports_validation_and_transport_errors()
    {
        _s.Email.To = "";
        var n = N();
        Assert.Contains("recipient", (await n.SendTestAsync()).Error);
        _s.Email.To = "a@x.com";
        _smtp.Throw = new TimeoutException();
        Assert.Contains("30 seconds", (await n.SendTestAsync()).Error);
    }

    [Fact]
    public async Task Briefing_is_sent_as_body_only_when_selected()
    {
        var n = N();
        var r = await n.SendBriefingAsync(new DateOnly(2026, 12, 1), "# Briefing\n## Top items\n- one");
        Assert.True(r.Sent);
        var m = _smtp.Sent[0].Msg;
        Assert.Equal("[ThreatPulse] Daily briefing 2026-12-01", m.Subject);
        Assert.StartsWith("ThreatPulse daily briefing", m.TextBody);
        Assert.DoesNotContain("# Briefing", m.TextBody);
        Assert.Contains("<h2 ", m.HtmlBody);
        _s.Email.Kinds = [AlertKindName.ExploitedWatchlist];
        Assert.False((await n.SendBriefingAsync(new DateOnly(2026, 12, 2), "x")).Sent);
    }

    [Fact]
    public async Task MailKit_sender_speaks_smtp_to_a_local_server()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var data = new StringBuilder();
        var server = Task.Run(async () =>
        {
            using var c = await listener.AcceptTcpClientAsync();
            using var st = c.GetStream();
            using var rd = new StreamReader(st, Encoding.ASCII);
            using var wr = new StreamWriter(st, Encoding.ASCII) { NewLine = "\r\n", AutoFlush = true };
            await wr.WriteLineAsync("220 test ESMTP");
            var inData = false;
            while (await rd.ReadLineAsync() is { } line)
            {
                if (inData) { if (line == ".") { inData = false; await wr.WriteLineAsync("250 OK queued"); } else data.AppendLine(line); continue; }
                if (line.StartsWith("EHLO", StringComparison.OrdinalIgnoreCase)) { await wr.WriteLineAsync("250-test"); await wr.WriteLineAsync("250 8BITMIME"); }
                else if (line.StartsWith("MAIL") || line.StartsWith("RCPT")) { data.AppendLine("ENV " + line); await wr.WriteLineAsync("250 OK"); }
                else if (line == "DATA") { inData = true; await wr.WriteLineAsync("354 go"); }
                else if (line == "QUIT") { await wr.WriteLineAsync("221 bye"); break; }
                else await wr.WriteLineAsync("250 OK");
            }
        });
        _s.Email.Host = "127.0.0.1"; _s.Email.Port = port; _s.Email.Security = "None"; _s.Email.Username = "";
        var r = await new EmailNotifier(() => _s, _sec, new MailKitSender()).SendAsync(Exploited());
        await server.WaitAsync(TimeSpan.FromSeconds(10));
        listener.Stop();
        Assert.True(r.Sent, r.Error);
        var txt = data.ToString();
        Assert.Contains("ENV MAIL FROM:<tp@example.com>", txt);
        Assert.Contains("ENV RCPT TO:<a@x.com>", txt);
        Assert.Contains("ENV RCPT TO:<b@x.com>", txt);
        Assert.Contains("Subject: [ThreatPulse] Actively exploited: CVE-1", txt);
    }
}
