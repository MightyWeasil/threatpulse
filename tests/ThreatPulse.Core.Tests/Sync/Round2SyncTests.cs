using Xunit;
using ThreatPulse.Core.Data;
using ThreatPulse.Core.Feeds;
using ThreatPulse.Core.Models;
using ThreatPulse.Core.Sync;

namespace ThreatPulse.Core.Tests;

internal sealed class FakeMsrc : IMsrcClient
{
    public List<MsrcCveFixes> Fixes { get; set; } = [];
    public int Calls;
    public bool Throw;
    public Task<IReadOnlyList<MsrcCveFixes>> GetFixesAsync(CancellationToken ct = default)
    {
        Calls++;
        if (Throw) throw new HttpRequestException("msrc down");
        return Task.FromResult<IReadOnlyList<MsrcCveFixes>>(Fixes);
    }
}

public class Round2SyncTests : IDisposable
{
    private readonly TestDb _db = TestDb.CreateAsync().GetAwaiter().GetResult();
    private readonly FakeCveList _list = new();
    private readonly FakeMsrc _msrc = new();
    private readonly ManualTime _time = new(new DateTimeOffset(2026, 12, 12, 12, 0, 0, TimeSpan.Zero));
    private readonly AppSettings _settings = new() { BackfillDays = 7 };

    public void Dispose() => _db.Dispose();

    private SyncEngine Engine() => new(_list, new FakeNvd(), new FakeKev(), new FakeEpss(), new FakeRss(), _db.Cves, _db.News, _db.Kv,
        () => _settings, _time, null, [], _msrc);

    private static CveRecord WithCna(string id, double score, DateTimeOffset published)
    {
        var r = TestDb.Cve(id, "d", score, "acme", "widget", published);
        r.FixedVersions = [new FixedVersion("Acme", "Widget", "2.0")];
        RecommendedActions.Apply(r, ActionSources.Cna);
        return r;
    }

    [Fact]
    public async Task Msrc_merges_into_existing_cves_only_and_runs_once_per_day()
    {
        await _db.Cves.UpsertAsync([TestDb.Cve("CVE-2026-1", "win bug", 8.8, "microsoft", "windows", _time.Now.AddDays(-2))]);
        _msrc.Fixes = [
            new("CVE-2026-1", new DateTimeOffset(2026, 12, 8, 0, 0, 0, TimeSpan.Zero), [new("Microsoft", "Windows 11", "10.0.1", "KB5071234")]),
            new("CVE-2026-999", _time.Now, [new("Microsoft", "Windows 11", null, "KB5000000")]),   // not in DB: must not be created
        ];
        var engine = Engine();
        var res = await engine.RunOnceAsync();
        Assert.Empty(res.Errors);
        var r = (await _db.Cves.GetAsync("CVE-2026-1"))!;
        Assert.Equal(("Install update KB5071234", "msrc"), (r.RecommendedAction, r.RecommendedActionSource));
        Assert.Equal("KB5071234", r.FixedVersions.Single().Kb);
        Assert.Equal("win bug", r.Description);   // stub fields did not wipe stored data
        Assert.Equal(8.8, r.CvssScore);
        Assert.Null(await _db.Cves.GetAsync("CVE-2026-999"));
        Assert.Equal("2026-12-12", await _db.Kv.GetAsync(SyncKeys.MsrcDate));

        await engine.RunOnceAsync();
        Assert.Equal(1, _msrc.Calls);
        _time.Now = _time.Now.AddDays(1);
        await engine.RunOnceAsync();
        Assert.Equal(2, _msrc.Calls);
    }

    [Fact]
    public async Task Msrc_failure_is_isolated_and_retried()
    {
        _msrc.Throw = true;
        var engine = Engine();
        var res = await engine.RunOnceAsync();
        Assert.Contains(res.Errors, e => e.StartsWith("MSRC"));
        Assert.Null(await _db.Kv.GetAsync(SyncKeys.MsrcDate));
        _msrc.Throw = false;
        await engine.RunOnceAsync();
        Assert.Equal(2, _msrc.Calls);
    }

    [Fact]
    public async Task Msrc_does_not_override_nothing_when_cna_is_better_but_msrc_wins_over_cna()
    {
        await _db.Cves.UpsertAsync([WithCna("CVE-2026-2", 9.0, _time.Now.AddDays(-1))]);
        _msrc.Fixes = [new("CVE-2026-2", _time.Now, [new("Microsoft", "Edge", "130.0.1")])];
        await Engine().RunOnceAsync();
        var r = (await _db.Cves.GetAsync("CVE-2026-2"))!;
        Assert.Equal("msrc", r.RecommendedActionSource);
        Assert.Equal("Install Edge 130.0.1 or later", r.RecommendedAction);
    }

    [Fact]
    public async Task Backfill_rederives_recent_high_critical_once_with_bounded_parallelism()
    {
        var recent = _time.Now.AddDays(-3);
        var ids = Enumerable.Range(1, 40).Select(i => $"CVE-2026-{3000 + i}").ToList();
        await _db.Cves.UpsertAsync(ids.Select(i => TestDb.Cve(i, "d", 9.0, "acme", "widget", recent)));
        await _db.Cves.UpsertAsync([
            TestDb.Cve("CVE-2026-LOW", "d", 2.0, "acme", "widget", recent),                          // not High/Critical
            TestDb.Cve("CVE-2026-OLD", "d", 9.0, "acme", "widget", _time.Now.AddDays(-45)),            // older than 30 days
            WithCna("CVE-2026-HAS", 9.0, recent)]);                                                   // already has fix data
        foreach (var i in ids) _list.Records[i] = WithCna(i, 9.0, recent);
        _list.Records["CVE-2026-LOW"] = WithCna("CVE-2026-LOW", 2.0, recent);
        _list.Records["CVE-2026-OLD"] = WithCna("CVE-2026-OLD", 9.0, recent);
        var fetched = new List<string>();

        var engine = Engine();
        var res = await engine.RunOnceAsync();
        Assert.Empty(res.Errors);
        Assert.Equal("Install Widget 2.0 or later", (await _db.Cves.GetAsync(ids[0]))!.RecommendedAction);
        Assert.Equal("cna", (await _db.Cves.GetAsync(ids[39]))!.RecommendedActionSource);
        Assert.Null((await _db.Cves.GetAsync("CVE-2026-LOW"))!.RecommendedAction);
        Assert.Null((await _db.Cves.GetAsync("CVE-2026-OLD"))!.RecommendedAction);
        Assert.InRange(_list.MaxInFlight, 2, 8);
        Assert.NotNull(await _db.Kv.GetAsync(SyncKeys.FixBackfillDone));
        Assert.Equal(0, res.NewCves + res.UpdatedCves);   // backfill does not raise alerts

        // second run: cursor set, nothing refetched
        _list.Records["CVE-2026-LOW"] = null!;
        await _db.Cves.UpsertAsync([TestDb.Cve("CVE-2026-9999", "d", 9.5, "acme", "widget", recent)]);
        _list.Records["CVE-2026-9999"] = WithCna("CVE-2026-9999", 9.5, recent);
        _time.Now = _time.Now.AddMinutes(15);
        await engine.RunOnceAsync();
        Assert.Null((await _db.Cves.GetAsync("CVE-2026-9999"))!.RecommendedAction);
    }
}
