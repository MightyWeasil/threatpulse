using ThreatPulse.Core.Ai;
using ThreatPulse.Core.Models;
using Xunit;

namespace ThreatPulse.Core.Tests.Ai;

public class SummarizerRouterTests
{
    private static (SummarizerRouter Router, FakeSummarizer Local, FakeSummarizer Api, AppSettings Settings) Make()
    {
        var local = new FakeSummarizer(AiProviderKind.Local, "local");
        var api = new FakeSummarizer(AiProviderKind.ClaudeApi, "api");
        var settings = new AppSettings();
        settings.AiRouting[AiJob.CveSummary] = AiProviderKind.ClaudeApi;
        return (new SummarizerRouter(settings, [local, api]), local, api, settings);
    }

    private static readonly CveRecord C = new() { CveId = "CVE-2025-1" };

    [Fact]
    public async Task Uses_preferred_when_available()
    {
        var (r, local, api, _) = Make();
        Assert.Same(api, r.For(AiJob.CveSummary));
        Assert.Same(local, r.For(AiJob.NewsSummary));
        var res = await r.RunAsync(AiJob.CveSummary, s => s.SummarizeCveAsync(C));
        Assert.Equal("api", res.Model);
        Assert.Equal(0, local.Calls);
    }

    [Fact]
    public async Task Falls_back_when_unavailable_or_throwing()
    {
        var (r, local, api, _) = Make();
        api.Available = false;
        Assert.Equal("local", (await r.RunAsync(AiJob.CveSummary, s => s.SummarizeCveAsync(C))).Model);
        api.Available = true; api.Throw = new HttpRequestException("429");
        Assert.Equal("local", (await r.RunAsync(AiJob.CveSummary, s => s.SummarizeCveAsync(C))).Model);
        Assert.Equal(1, api.Calls);
    }

    [Fact]
    public async Task Local_failure_and_cancellation_propagate()
    {
        var (r, local, api, _) = Make();
        api.Throw = new Exception("x"); local.Throw = new InvalidOperationException("local down");
        await Assert.ThrowsAsync<InvalidOperationException>(() => r.RunAsync(AiJob.CveSummary, s => s.SummarizeCveAsync(C)));
        using var cts = new CancellationTokenSource(); cts.Cancel();
        api.Throw = new OperationCanceledException(cts.Token);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => r.RunAsync(AiJob.CveSummary, s => s.SummarizeCveAsync(C, cts.Token), cts.Token));
    }
}

public class SummaryWorkerTests
{
    private static SummarizerRouter Router(FakeSummarizer local) => new(new AppSettings(), [local]);

    [Fact]
    public async Task Processes_one_batch_of_each_per_call_and_saves()
    {
        var cves = new FakeCves { Pending = [new() { CveId = "CVE-2025-1" }, new() { CveId = "CVE-2025-2" }] };
        var news = new FakeNews { Pending = [new() { Id = 7, Url = "u", Source = "s", Title = "t" }] };
        var w = new SummaryWorker(cves, news, Router(new FakeSummarizer(AiProviderKind.Local, "m")), new AppSettings(), () => false) { BatchSize = 1 };
        Assert.Equal(2, await w.ProcessPendingAsync()); // 1 CVE + 1 news (batch size 1)
        Assert.Equal(1, await w.ProcessPendingAsync()); // the remaining CVE
        Assert.Equal(0, await w.ProcessPendingAsync());
        Assert.Equal("sum CVE-2025-2", cves.Saved["CVE-2025-2"].Summary);
        Assert.Equal("malware", news.Saved[7].Tags);
        Assert.Equal(["CVE-2024-0001"], news.Saved[7].Cves);
        Assert.Equal("m", news.Saved[7].Model);
    }

    [Fact]
    public async Task Pauses_on_battery_and_honours_setting()
    {
        var cves = new FakeCves { Pending = [new() { CveId = "CVE-2025-1" }] };
        var local = new FakeSummarizer(AiProviderKind.Local);
        var settings = new AppSettings { PauseAiOnBattery = true };
        var w = new SummaryWorker(cves, new FakeNews(), Router(local), settings, () => true);
        Assert.Equal(0, await w.ProcessPendingAsync());
        settings.PauseAiOnBattery = false;
        Assert.Equal(1, await w.ProcessPendingAsync());
    }

    [Fact]
    public async Task Stops_after_repeated_failures_and_respects_cancellation()
    {
        var cves = new FakeCves { Pending = Enumerable.Range(1, 10).Select(i => new CveRecord { CveId = $"CVE-2025-{i}" }).ToList() };
        var local = new FakeSummarizer(AiProviderKind.Local) { Throw = new InvalidOperationException("down") };
        var w = new SummaryWorker(cves, new FakeNews(), Router(local), new AppSettings(), () => false);
        Assert.Equal(0, await w.ProcessPendingAsync());
        Assert.Equal(3, local.Calls);

        using var cts = new CancellationTokenSource(); cts.Cancel();
        Assert.Equal(0, await w.ProcessPendingAsync(cts.Token));
    }
}

public class BriefingServiceTests
{
    [Fact]
    public async Task Gathers_last_24h_and_saves()
    {
        var now = new DateTimeOffset(2026, 3, 10, 7, 0, 0, TimeSpan.Zero);
        var cves = new FakeCves
        {
            Kev = [new() { CveId = "CVE-2026-0001", InKev = true, KevDateAdded = new DateOnly(2026, 3, 9), Severity = Severity.High },
                   new() { CveId = "CVE-2020-0001", InKev = true, KevDateAdded = new DateOnly(2026, 1, 1) }],
            Recent = [new() { CveId = "CVE-2026-0002", Severity = Severity.Critical, Epss = 0.9, Published = now.AddHours(-3) },
                      new() { CveId = "CVE-2026-0003", Severity = Severity.High, Published = now.AddHours(-30) },
                      new() { CveId = "CVE-2026-0001", InKev = true, Severity = Severity.High, Published = now.AddHours(-5) }],
        };
        var news = new FakeNews { Recent = [new() { Id = 1, Url = "a", Source = "s", Title = "fresh", Published = now.AddHours(-2) },
                                            new() { Id = 2, Url = "b", Source = "s", Title = "old", Published = now.AddHours(-40) }] };
        var local = new FakeSummarizer(AiProviderKind.Local, "Qwen3.5 2B");
        var repo = new FakeBriefings();
        var svc = new BriefingService(cves, news, repo, new SummarizerRouter(new AppSettings(), [local]), new FixedTime(now));

        var b = await svc.GenerateAsync(new DateOnly(2026, 3, 10));
        Assert.Equal(["CVE-2026-0001", "CVE-2026-0002"], local.BriefingCves!.Select(c => c.CveId));
        Assert.Equal(["fresh"], local.BriefingNews!.Select(n => n.Title));
        Assert.Equal("Qwen3.5 2B", b.Model);
        Assert.Contains("Top 5", b.Content);
        Assert.Same(b, Assert.Single(repo.Saved));
    }

    [Fact]
    public async Task Quiet_day_skips_model()
    {
        var local = new FakeSummarizer(AiProviderKind.Local);
        var repo = new FakeBriefings();
        var svc = new BriefingService(new FakeCves(), new FakeNews(), repo, new SummarizerRouter(new AppSettings(), [local]));
        var b = await svc.GenerateAsync(new DateOnly(2026, 3, 10));
        Assert.Equal(0, local.Calls);
        Assert.Single(repo.Saved);
        Assert.Contains("Nothing notable", b.Content);
    }

    private sealed class FixedTime(DateTimeOffset now) : TimeProvider { public override DateTimeOffset GetUtcNow() => now; }
}
