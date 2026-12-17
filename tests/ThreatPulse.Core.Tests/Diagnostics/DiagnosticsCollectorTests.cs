using ThreatPulse.Core.Ai;
using ThreatPulse.Core.Diagnostics;
using ThreatPulse.Core.LocalAi;
using Xunit;

namespace ThreatPulse.Core.Tests;

public class DiagnosticsCollectorTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "tp-diag-" + Guid.NewGuid().ToString("N"));
    private sealed class FixedTime(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now.ToUniversalTime();
        public override TimeZoneInfo LocalTimeZone => TimeZoneInfo.Utc;
    }
    private static readonly DateTimeOffset Now = new(2026, 12, 17, 10, 0, 0, TimeSpan.Zero);

    public DiagnosticsCollectorTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, true); } catch (IOException) { } }

    private DiagnosticsInput Input(AppSettings? s = null, IReadOnlyList<string>? errors = null) =>
        new("0.4.0", "Windows 11 10.0.26100", s ?? new AppSettings(),
            new HardwareInfo(16L << 30, [new GpuInfo("NVIDIA RTX 3060", 12L << 30)], 100L << 30), null, errors, Now, _dir);

    [Fact]
    public void Summary_has_version_windows_hardware_mode_routing_and_failed_feeds()
    {
        var s = new AppSettings(); s.AiRouting[AiJob.Briefing] = AiProviderKind.ClaudeApi;
        var r = new DiagnosticsCollector(new Redactor(), new FixedTime(Now)).Collect(Input(s, ["BleepingComputer: HTTP 503"]));
        Assert.Contains("ThreatPulse: 0.4.0", r.Summary);
        Assert.Contains("Windows: Windows 11 10.0.26100", r.Summary);
        Assert.Contains("RAM: 16 GB", r.Summary);
        Assert.Contains("NVIDIA RTX 3060 (12 GB)", r.Summary);
        Assert.Contains("Local AI mode: Bundled", r.Summary);
        Assert.Contains("Briefing=ClaudeApi", r.Summary);
        Assert.Contains("BleepingComputer: HTTP 503", r.Summary);
    }

    [Fact]
    public void Logs_are_tailed_to_200_lines_and_redacted()
    {
        File.WriteAllLines(Path.Combine(_dir, "threatpulse-20261217.log"),
            Enumerable.Range(1, 500).Select(i => $"line {i} key sk-ant-api03-FAKEFAKEFAKEFAKE1234 user C:\\Users\\jsmith\\x mail a@b.example"));
        File.WriteAllText(Path.Combine(_dir, "llama-server.log"), "engine started with --api-key FAKEengineKEY99\nready\n");
        File.WriteAllText(Path.Combine(_dir, "threatpulse-20261216.log"), "yesterday line");
        var r = new DiagnosticsCollector(new Redactor(), new FixedTime(Now)).Collect(Input());
        Assert.Contains("line 500 ", r.LogExcerpt);
        Assert.Contains("line 301 ", r.LogExcerpt);
        Assert.DoesNotContain("line 300 ", r.LogExcerpt);
        Assert.DoesNotContain("yesterday", r.LogExcerpt);
        Assert.Contains("ready", r.LogExcerpt);
        Assert.DoesNotContain("FAKEFAKE", r.Full);
        Assert.DoesNotContain("FAKEengineKEY99", r.Full);
        Assert.DoesNotContain("jsmith", r.Full);
        Assert.DoesNotContain("a@b.example", r.Full);
        Assert.Contains(@"C:\Users\<user>\x", r.LogExcerpt);
    }

    [Fact]
    public void Secrets_in_settings_never_reach_the_report()
    {
        var s = new AppSettings { OwnModelPath = @"C:\Users\jsmith\models\m.gguf" };
        var r = new DiagnosticsCollector(new Redactor(["my-smtp-password-1"]), new FixedTime(Now)).Collect(Input(s, ["Feed: login failed for jane@example.com using my-smtp-password-1"]));
        Assert.DoesNotContain("my-smtp-password-1", r.Full);
        Assert.DoesNotContain("jane@example.com", r.Full);
    }

    [Fact]
    public void Missing_logs_are_fine_and_a_log_being_written_can_be_read()
    {
        var path = Path.Combine(_dir, "threatpulse-20261217.log");
        using (var w = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.Read))
        using (var sw = new StreamWriter(w) { AutoFlush = true })
        {
            sw.WriteLine("locked but readable");
            var r = new DiagnosticsCollector(new Redactor(), new FixedTime(Now)).Collect(Input());
            Assert.Contains("locked but readable", r.LogExcerpt);
        }
        File.Delete(path);
        Assert.Equal("", new DiagnosticsCollector(new Redactor(), new FixedTime(Now)).Collect(Input()).LogExcerpt);
    }
}
