using Xunit;
using ThreatPulse.Core.Data;
using ThreatPulse.Core.Feeds;
using ThreatPulse.Core.Models;
using ThreatPulse.Core.Sync;

namespace ThreatPulse.Core.Tests;

internal sealed class FakeCveList : ICveListClient
{
    public List<string> Ids { get; set; } = [];
    public Dictionary<string, CveRecord> Records { get; } = new();
    public HashSet<string> Failing { get; } = [];
    public bool ThrowOnDelta { get; set; }
    public DateTimeOffset? LastSince { get; private set; }
    public int InFlight, MaxInFlight;

    public Task<IReadOnlyList<string>> GetChangedSinceAsync(DateTimeOffset since, CancellationToken ct = default)
    {
        LastSince = since;
        if (ThrowOnDelta) throw new HttpRequestException("github down");
        return Task.FromResult<IReadOnlyList<string>>(Ids);
    }

    public async Task<CveRecord?> GetRecordAsync(string id, CancellationToken ct = default)
    {
        var n = Interlocked.Increment(ref InFlight);
        int m;
        while (n > (m = MaxInFlight)) Interlocked.CompareExchange(ref MaxInFlight, n, m);
        await Task.Delay(5, ct);
        Interlocked.Decrement(ref InFlight);
        if (Failing.Contains(id)) throw new HttpRequestException("boom");
        return Records.GetValueOrDefault(id);
    }
}

internal sealed class FakeNvd : INvdClient
{
    public List<CveRecord> Records { get; set; } = [];
    public bool Throw { get; set; }
    public (DateTimeOffset Start, DateTimeOffset End)? Last { get; private set; }
    public Task<IReadOnlyList<CveRecord>> GetModifiedAsync(DateTimeOffset start, DateTimeOffset end, CancellationToken ct = default)
    {
        Last = (start, end);
        if (Throw) throw new HttpRequestException("nvd down");
        return Task.FromResult<IReadOnlyList<CveRecord>>(Records);
    }
}

internal sealed class FakeKev : IKevClient
{
    public string Version { get; set; } = "v1";
    public List<KevEntry> Entries { get; set; } = [];
    public int Calls;
    public Task<(string CatalogVersion, IReadOnlyList<KevEntry> Entries)> GetCatalogAsync(CancellationToken ct = default)
    {
        Calls++;
        return Task.FromResult((Version, (IReadOnlyList<KevEntry>)Entries));
    }
}

internal sealed class FakeEpss : IEpssClient
{
    public Dictionary<string, double> Scores { get; } = new();
    public int Calls;
    public List<string> LastIds { get; private set; } = [];
    public Task<IReadOnlyList<EpssScore>> GetScoresAsync(IEnumerable<string> cveIds, CancellationToken ct = default)
    {
        Calls++;
        LastIds = cveIds.ToList();
        return Task.FromResult<IReadOnlyList<EpssScore>>(LastIds.Where(Scores.ContainsKey)
            .Select(i => new EpssScore(i, Scores[i], 0.9, new DateOnly(2024, 1, 1))).ToList());
    }
}

internal sealed class FakeRss : IRssClient
{
    public Dictionary<string, List<NewsItem>> Items { get; } = new();
    public HashSet<string> Failing { get; } = [];
    public List<string> Fetched { get; } = [];
    public Task<IReadOnlyList<NewsItem>> FetchAsync(FeedSource source, CancellationToken ct = default)
    {
        lock (Fetched) Fetched.Add(source.Name);
        if (Failing.Contains(source.Name)) throw new HttpRequestException("feed down");
        return Task.FromResult<IReadOnlyList<NewsItem>>(Items.GetValueOrDefault(source.Name) ?? []);
    }
}

internal sealed class ManualTime(DateTimeOffset start) : TimeProvider
{
    public DateTimeOffset Now { get; set; } = start;
    public override DateTimeOffset GetUtcNow() => Now;
}

public class SyncEngineTests : IDisposable
{
    private readonly TestDb _db = TestDb.CreateAsync().GetAwaiter().GetResult();
    private readonly FakeCveList _list = new();
    private readonly FakeNvd _nvd = new();
    private readonly FakeKev _kev = new();
    private readonly FakeEpss _epss = new();
    private readonly FakeRss _rss = new();
    private readonly ManualTime _time = new(new DateTimeOffset(DateTime.UtcNow.Date.AddHours(12), TimeSpan.Zero) is var t && t > DateTimeOffset.UtcNow ? t.AddDays(-1) : t);
    private readonly AppSettings _settings = new() { BackfillDays = 7 };
    private static readonly IReadOnlyList<FeedSource> Feeds = [new("A", "https://a/feed"), new("B", "https://b/feed"), new("C", "https://c/feed")];

    public void Dispose() => _db.Dispose();

    private SyncEngine Engine() => new(_list, _nvd, _kev, _epss, _rss, _db.Cves, _db.News, _db.Kv, () => _settings, _time, null, Feeds);

    private CveRecord C(string id, double? score = null, string desc = "d") =>
        TestDb.Cve(id, desc, score, "acme", "w", _time.Now.AddHours(-3));

    private static NewsItem N(string url, string title) => new() { Url = url, Source = "S", Title = title, Published = DateTimeOffset.UtcNow };

    [Fact]
    public async Task First_run_backfills_only_BackfillDays_and_stores_cursors()
    {
        _list.Ids = ["CVE-2024-1", "CVE-2024-2"];
        _list.Records["CVE-2024-1"] = C("CVE-2024-1", 9.8);
        _list.Records["CVE-2024-2"] = C("CVE-2024-2");
        _nvd.Records = [C("CVE-2024-2", 5.5), C("CVE-2024-3", 7.0)];
        _kev.Entries = [new KevEntry("CVE-2024-1", DateOnly.FromDateTime(_time.Now.UtcDateTime.AddDays(-1)), new DateOnly(2030, 7, 5), false, "Patch", "Acme", "W", "Acme RCE")];
        _epss.Scores["CVE-2024-1"] = 0.7;
        _rss.Items["A"] = [N("https://a/1", "One"), N("https://a/2", "Two")];

        var progress = new List<SyncProgress>();
        SyncResult? completed = null;
        var engine = Engine();
        engine.Progress += (_, p) => progress.Add(p);
        engine.Completed += (_, r) => completed = r;
        var res = await engine.RunOnceAsync();

        Assert.Same(res, completed);
        var expectedSince = _time.Now.AddDays(-7);
        Assert.Equal(expectedSince, _list.LastSince);
        Assert.Equal(expectedSince, _nvd.Last!.Value.Start);
        Assert.Equal(_time.Now, _nvd.Last!.Value.End);
        Assert.Empty(res.Errors);
        Assert.Equal(3, res.NewCves);
        Assert.Equal(0, res.UpdatedCves);
        Assert.Equal(1, res.NewKevEntries);
        Assert.Equal(2, res.NewNewsCount);
        Assert.Equal(2, res.NewNews.Count);
        Assert.Equal(["CVE-2024-1", "CVE-2024-2", "CVE-2024-3"], res.ChangedCves.Select(c => c.CveId).OrderBy(x => x));

        var c1 = res.ChangedCves.Single(c => c.CveId == "CVE-2024-1");
        Assert.True(c1.InKev);       // reloaded after KEV + EPSS merges
        Assert.Equal(0.7, c1.Epss);
        Assert.Equal(5.5, (await _db.Cves.GetAsync("CVE-2024-2"))!.CvssScore); // NVD added score to CVE List record

        Assert.NotNull(await _db.Kv.GetAsync(SyncKeys.CveListLast));
        Assert.NotNull(await _db.Kv.GetAsync(SyncKeys.NvdLast));
        Assert.Equal("v1", await _db.Kv.GetAsync(SyncKeys.KevVersion));
        Assert.Equal(DateOnly.FromDateTime(_time.Now.UtcDateTime).ToString("yyyy-MM-dd"), await _db.Kv.GetAsync(SyncKeys.EpssDate));
        Assert.Equal(100, progress[^1].Percent);
        Assert.Contains(progress, p => p.Percent is > 0 and < 100);
        Assert.True(res.FinishedAt >= res.StartedAt);
    }

    [Fact]
    public async Task Second_run_uses_cursors_skips_unchanged_kev_and_same_day_epss()
    {
        _list.Ids = ["CVE-2024-1"];
        _list.Records["CVE-2024-1"] = C("CVE-2024-1", 8.0);
        _kev.Entries = [];
        var engine = Engine();
        await engine.RunOnceAsync();
        var firstRun = _time.Now;

        _time.Now = firstRun.AddMinutes(15);
        _list.Ids = ["CVE-2024-1", "CVE-2024-9"];
        _list.Records["CVE-2024-9"] = C("CVE-2024-9", 4.0);
        var res = await engine.RunOnceAsync();

        Assert.Equal(firstRun, _list.LastSince);
        Assert.Equal(firstRun, _nvd.Last!.Value.Start);
        Assert.Equal(1, res.NewCves);               // only CVE-2024-9 is new
        Assert.Equal(0, res.UpdatedCves);           // CVE-2024-1 unchanged materially
        Assert.Equal(["CVE-2024-9"], res.ChangedCves.Select(c => c.CveId));
        Assert.Equal(2, _kev.Calls);                // fetched, but version unchanged -> no SetKev
        Assert.Equal(1, _epss.Calls);               // once per day
        _time.Now = firstRun.AddDays(1);
        await engine.RunOnceAsync();
        Assert.Equal(2, _epss.Calls);
    }

    [Fact]
    public async Task Material_change_counts_as_update()
    {
        _list.Ids = ["CVE-2024-1"];
        _list.Records["CVE-2024-1"] = C("CVE-2024-1", 6.0, "old text");
        var engine = Engine();
        await engine.RunOnceAsync();
        _time.Now = _time.Now.AddMinutes(15);
        _list.Records["CVE-2024-1"] = C("CVE-2024-1", 9.9, "new text");
        var res = await engine.RunOnceAsync();
        Assert.Equal(0, res.NewCves);
        Assert.Equal(1, res.UpdatedCves);
        Assert.Equal(9.9, res.ChangedCves.Single().CvssScore);
    }

    [Fact]
    public async Task One_failing_source_does_not_stop_the_others()
    {
        _list.ThrowOnDelta = true;
        _nvd.Records = [C("CVE-2024-5", 7.0)];
        _rss.Failing.Add("B");
        _rss.Items["A"] = [N("https://a/1", "One")];
        _rss.Items["C"] = [N("https://c/1", "Three")];
        var res = await Engine().RunOnceAsync();

        Assert.Equal(2, res.Errors.Count);
        Assert.Contains(res.Errors, e => e.StartsWith("CVE List:") && e.Contains("github down"));
        Assert.Contains(res.Errors, e => e.StartsWith("B:"));
        Assert.Equal(1, res.NewCves);               // NVD still ran
        Assert.Equal(2, res.NewNewsCount);          // A and C still stored
        Assert.Null(await _db.Kv.GetAsync(SyncKeys.CveListLast)); // failed source keeps its cursor
        Assert.NotNull(await _db.Kv.GetAsync(SyncKeys.NvdLast));
    }

    [Fact]
    public async Task Failed_record_downloads_are_reported_and_cursor_not_advanced()
    {
        _list.Ids = ["CVE-2024-1", "CVE-2024-2"];
        _list.Records["CVE-2024-1"] = C("CVE-2024-1");
        _list.Failing.Add("CVE-2024-2");
        var res = await Engine().RunOnceAsync();
        Assert.Equal(1, res.NewCves);
        Assert.Contains(res.Errors, e => e.Contains("1 of 2"));
        Assert.Null(await _db.Kv.GetAsync(SyncKeys.CveListLast));
    }

    [Fact]
    public async Task Record_fetching_is_bounded_to_eight_parallel()
    {
        _list.Ids = Enumerable.Range(1, 30).Select(i => $"CVE-2024-{i}").ToList();
        foreach (var id in _list.Ids) _list.Records[id] = C(id);
        var res = await Engine().RunOnceAsync();
        Assert.Equal(30, res.NewCves);
        Assert.InRange(_list.MaxInFlight, 2, 8);
    }

    [Fact]
    public async Task Disabled_feeds_are_skipped_and_rejected_records_ignored()
    {
        _settings.DisabledFeeds = ["B"];
        _list.Ids = ["CVE-2024-1"]; // FakeCveList returns null -> like a rejected / 404 record
        var res = await Engine().RunOnceAsync();
        Assert.Equal(["A", "C"], _rss.Fetched.OrderBy(x => x));
        Assert.Equal(0, res.NewCves);
        Assert.Empty(res.Errors);
    }

    [Fact]
    public async Task Epss_crossing_threshold_surfaces_record_as_changed_and_kev_new_only_recent()
    {
        await _db.Cves.UpsertAsync([TestDb.Cve("CVE-2024-7", "old", 5.0, "acme", "w", _time.Now.AddDays(-2))]);
        await _db.Kv.SetAsync(SyncKeys.CveListLast, _time.Now.AddMinutes(-15).ToString("o"));
        await _db.Kv.SetAsync(SyncKeys.NvdLast, _time.Now.AddMinutes(-15).ToString("o"));
        await _db.Kv.SetAsync(SyncKeys.KevVersion, "old");
        _epss.Scores["CVE-2024-7"] = 0.8;
        _kev.Version = "new";
        _kev.Entries =
        [
            new KevEntry("CVE-2020-1", new DateOnly(2021, 11, 3), null, false, null, "x", "y", "ancient"),
            new KevEntry("CVE-2024-8", DateOnly.FromDateTime(_time.Now.UtcDateTime), null, true, null, "x", "y", "fresh"),
        ];
        var res = await Engine().RunOnceAsync();
        Assert.Equal(1, res.NewKevEntries);
        Assert.Contains(res.ChangedCves, c => c.CveId == "CVE-2024-7" && c.Epss == 0.8);
        Assert.Contains(res.ChangedCves, c => c.CveId == "CVE-2024-8" && c.InKev);
        Assert.DoesNotContain(res.ChangedCves, c => c.CveId == "CVE-2020-1");
        Assert.Equal(3, (await _db.Cves.GetKevAsync()).Count + 1);
    }

    [Fact]
    public async Task Concurrent_run_is_skipped()
    {
        _list.Ids = Enumerable.Range(1, 20).Select(i => $"CVE-2024-{i}").ToList();
        foreach (var id in _list.Ids) _list.Records[id] = C(id);
        var engine = Engine();
        var first = engine.RunOnceAsync();
        await Task.Delay(1);
        var second = await engine.RunOnceAsync();
        Assert.True(second.Skipped);
        Assert.False((await first).Skipped);
    }
}

public class SyncSchedulerTests
{
    private sealed class CountingRunner : ISyncRunner
    {
        public int Runs;
        public SemaphoreSlim Signal { get; } = new(0);
        public Task<SyncResult> RunOnceAsync(CancellationToken ct = default)
        {
            Interlocked.Increment(ref Runs);
            Signal.Release();
            return Task.FromResult(new SyncResult());
        }
    }

    [Fact]
    public async Task Runs_once_on_start_then_on_trigger_and_stops()
    {
        var runner = new CountingRunner();
        using var s = new SyncScheduler(runner, () => new AppSettings { RefreshMinutes = 15 });
        s.Start();
        s.Start(); // idempotent
        Assert.True(await runner.Signal.WaitAsync(TimeSpan.FromSeconds(5)));
        await s.TriggerNow();
        Assert.True(await runner.Signal.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.Equal(2, runner.Runs);
        s.Stop();
        Assert.False(s.IsStarted);
        await Task.Delay(50);
        Assert.Equal(2, runner.Runs);
    }

    [Fact]
    public async Task Runner_exceptions_do_not_kill_scheduler()
    {
        var runner = new ThrowingRunner();
        using var s = new SyncScheduler(runner, () => new AppSettings());
        s.Start();
        Assert.True(await runner.Signal.WaitAsync(TimeSpan.FromSeconds(5)));
        await s.TriggerNow();
        Assert.True(await runner.Signal.WaitAsync(TimeSpan.FromSeconds(5)));
    }

    private sealed class ThrowingRunner : ISyncRunner
    {
        public SemaphoreSlim Signal { get; } = new(0);
        public Task<SyncResult> RunOnceAsync(CancellationToken ct = default)
        {
            Signal.Release();
            throw new InvalidOperationException("x");
        }
    }
}
