using Xunit;
using ThreatPulse.Core.Alerts;
using ThreatPulse.Core.Data;
using ThreatPulse.Core.Feeds;
using ThreatPulse.Core.Models;
using ThreatPulse.Core.Sync;

namespace ThreatPulse.Core.Tests;

public class ChangeSyncTests : IDisposable
{
    private readonly TestDb _db = TestDb.CreateAsync().GetAwaiter().GetResult();
    private readonly FakeCveList _list = new();
    private readonly FakeNvd _nvd = new();
    private readonly FakeKev _kev = new();
    private readonly FakeEpss _epss = new();
    private readonly FakeRss _rss = new();
    private readonly ManualTime _time = new(DateTimeOffset.UtcNow.AddHours(-6));
    private readonly AppSettings _settings = new() { BackfillDays = 7 };
    public void Dispose() => _db.Dispose();

    private SyncEngine Engine() => new(_list, _nvd, _kev, _epss, _rss, _db.Cves, _db.News, _db.Kv, () => _settings, _time, null, []);
    private CveRecord C(string id, double? score, string desc = "Widget flaw.") => TestDb.Cve(id, desc, score, "microsoft", "windows 11", _time.Now.AddHours(-3));

    [Fact]
    public async Task Second_cycle_reports_what_changed_and_alert_wording_names_it()
    {
        _list.Ids = ["CVE-2026-5001"];
        _list.Records["CVE-2026-5001"] = C("CVE-2026-5001", 7.5);
        var first = await Engine().RunOnceAsync();
        Assert.Equal(1, first.NewCves);
        Assert.Empty(first.Changes);   // brand new CVE: nothing "changed"

        _time.Now += TimeSpan.FromHours(1);
        _list.Records["CVE-2026-5001"] = C("CVE-2026-5001", 9.8);
        _kev.Version = "v2";
        _kev.Entries = [new KevEntry("CVE-2026-5001", DateOnly.FromDateTime(_time.Now.UtcDateTime), DateOnly.FromDateTime(_time.Now.UtcDateTime).AddDays(21), true, "Patch", "Microsoft", "Windows 11", "n")];
        var second = await Engine().RunOnceAsync();

        var changes = second.Changes["CVE-2026-5001"];
        Assert.Equal([CveChangeKind.AddedToKev, CveChangeKind.SeverityRaised], changes.Select(c => c.Kind));
        Assert.All(changes, c => Assert.True(c.Id > 0));
        Assert.Single(second.ChangedCves);

        var watch = new[] { new WatchItem { Kind = WatchKind.Vendor, Value = "microsoft" } };
        var alert = Assert.Single(new AlertEngine(_settings).Evaluate(second.ChangedCves, [], watch, _time.Now, second.Changes));
        Assert.Equal("CVE-2026-5001 is now actively exploited and 1 more change", alert.Title);
        Assert.Equal(2, alert.Changes.Count);
    }

    [Fact]
    public async Task Cosmetic_modified_bump_between_cycles_records_nothing()
    {
        _list.Ids = ["CVE-2026-5002"];
        _list.Records["CVE-2026-5002"] = C("CVE-2026-5002", 7.5);
        await Engine().RunOnceAsync();
        _time.Now += TimeSpan.FromHours(1);
        var bumped = C("CVE-2026-5002", 7.5); bumped.LastModified = _time.Now;
        _list.Records["CVE-2026-5002"] = bumped;
        var second = await Engine().RunOnceAsync();
        Assert.Empty(second.Changes);
        Assert.Empty(await _db.Cves.GetChangesAsync("CVE-2026-5002"));
    }

    [Fact]
    public async Task Cve_first_seen_by_cve_list_and_enriched_by_nvd_in_one_cycle_records_nothing()
    {
        _list.Ids = ["CVE-2026-5003"];
        _list.Records["CVE-2026-5003"] = C("CVE-2026-5003", null, "CNA text");
        _nvd.Records = [C("CVE-2026-5003", 9.1, "NVD text, different")];
        var r = await Engine().RunOnceAsync();
        Assert.Equal(1, r.NewCves);
        Assert.Empty(r.Changes);
    }
}
