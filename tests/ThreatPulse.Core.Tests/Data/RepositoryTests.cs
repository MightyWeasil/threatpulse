using Xunit;
using ThreatPulse.Core.Data;
using ThreatPulse.Core.Models;

namespace ThreatPulse.Core.Tests;

public class CveRepositoryTests
{
    [Fact]
    public async Task Initialize_is_idempotent_and_uses_wal()
    {
        using var t = await TestDb.CreateAsync();
        await t.Db.InitializeAsync();
        await using var c = t.Db.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "PRAGMA journal_mode";
        Assert.Equal("wal", cmd.ExecuteScalar()!.ToString());
        cmd.CommandText = "SELECT MAX(version) FROM schema_version";
        Assert.Equal((long)SqliteDatabase.LatestSchemaVersion, cmd.ExecuteScalar());
    }

    [Fact]
    public async Task Roundtrip_preserves_fields_and_utc_dates()
    {
        using var t = await TestDb.CreateAsync();
        var pub = new DateTimeOffset(2024, 5, 1, 12, 30, 0, TimeSpan.FromHours(2));
        var rec = TestDb.Cve("CVE-2024-1", "Hello", 9.8, "acme", "widget", pub);
        rec.Cwe = "CWE-79"; rec.References = "https://a\nhttps://b"; rec.Title = "Title";
        await t.Cves.UpsertAsync([rec]);
        var got = (await t.Cves.GetAsync("cve-2024-1"))!;
        Assert.Equal(pub.ToUniversalTime(), got.Published);
        Assert.Equal(TimeSpan.Zero, got.Published.Offset);
        Assert.Equal(9.8, got.CvssScore);
        Assert.Equal(Severity.Critical, got.Severity);
        Assert.Equal("CWE-79", got.Cwe);
        Assert.Equal("https://a\nhttps://b", got.References);
        Assert.False(got.InKev);
        Assert.Null(got.KevDateAdded);
    }

    [Fact]
    public async Task Nvd_style_upsert_keeps_kev_epss_summary_read_pinned()
    {
        using var t = await TestDb.CreateAsync();
        await t.Cves.UpsertAsync([TestDb.Cve("CVE-2024-1", "first", 7.0, "acme", "w")]);
        await t.Cves.SetKevAsync([new KevEntry("CVE-2024-1", new DateOnly(2024, 5, 1), new DateOnly(2024, 5, 22), true, "Patch", "Acme", "W", "Acme W RCE")]);
        await t.Cves.SetEpssAsync([new EpssScore("CVE-2024-1", 0.9, 0.99, new DateOnly(2024, 5, 2))]);
        await t.Cves.SetSummaryAsync("CVE-2024-1", "my summary", "model-x");
        await t.Cves.MarkReadAsync("CVE-2024-1", true);
        await t.Cves.SetPinnedAsync("CVE-2024-1", true);

        await t.Cves.UpsertAsync([TestDb.Cve("CVE-2024-1", "updated description", 9.1, "acme", "w")]);
        var got = (await t.Cves.GetAsync("CVE-2024-1"))!;
        Assert.Equal("updated description", got.Description);
        Assert.Equal(9.1, got.CvssScore);
        Assert.True(got.InKev);
        Assert.Equal(new DateOnly(2024, 5, 1), got.KevDateAdded);
        Assert.Equal(new DateOnly(2024, 5, 22), got.KevDueDate);
        Assert.True(got.KevRansomwareUse);
        Assert.Equal("Patch", got.KevRequiredAction);
        Assert.Equal(0.9, got.Epss);
        Assert.Equal(0.99, got.EpssPercentile);
        Assert.Equal("my summary", got.Summary);
        Assert.Equal("model-x", got.SummaryModel);
        Assert.True(got.IsRead);
        Assert.True(got.IsPinned);
    }

    [Fact]
    public async Task Cve_list_upsert_without_cvss_keeps_existing_cvss_and_nonempty_fields()
    {
        using var t = await TestDb.CreateAsync();
        var nvd = TestDb.Cve("CVE-2024-2", "nvd text", 8.8, "acme", "w");
        nvd.Cwe = "CWE-89";
        await t.Cves.UpsertAsync([nvd]);

        var list = TestDb.Cve("CVE-2024-2", "", null);
        list.Title = "A title";
        await t.Cves.UpsertAsync([list]);
        var got = (await t.Cves.GetAsync("CVE-2024-2"))!;
        Assert.Equal(8.8, got.CvssScore);
        Assert.Equal("CVSS:3.1/AV:N", got.CvssVector);
        Assert.Equal(Severity.High, got.Severity);
        Assert.Equal("nvd text", got.Description);
        Assert.Equal("CWE-89", got.Cwe);
        Assert.Equal("acme", got.Vendors);
        Assert.Equal("A title", got.Title);
    }

    [Fact]
    public async Task Kev_creates_stub_for_unknown_cve_and_later_upsert_fills_it()
    {
        using var t = await TestDb.CreateAsync();
        await t.Cves.SetKevAsync([new KevEntry("CVE-2024-3", new DateOnly(2024, 6, 1), null, false, "Do it", "Big Corp", "Thing", "Thing RCE")]);
        var stub = (await t.Cves.GetAsync("CVE-2024-3"))!;
        Assert.True(stub.InKev);
        Assert.Equal("big corp", stub.Vendors);
        Assert.Equal("Thing RCE", stub.Description);
        await t.Cves.UpsertAsync([TestDb.Cve("CVE-2024-3", "Real description", 9.0)]);
        var merged = (await t.Cves.GetAsync("CVE-2024-3"))!;
        Assert.Equal("Real description", merged.Description);
        Assert.True(merged.InKev);
        Assert.Equal("big corp", merged.Vendors); // incoming had none
        Assert.Single(await t.Cves.GetKevAsync());
    }

    [Fact]
    public async Task Query_filters_severity_kev_vendor_since_and_paging()
    {
        using var t = await TestDb.CreateAsync();
        var now = DateTimeOffset.UtcNow;
        await t.Cves.UpsertAsync([
            TestDb.Cve("CVE-2024-10", "a", 9.5, "acme,globex", "w", now.AddHours(-1)),
            TestDb.Cve("CVE-2024-11", "b", 5.0, "acme", "w", now.AddHours(-2)),
            TestDb.Cve("CVE-2024-12", "c", 2.0, "other", "w", now.AddDays(-5)),
        ]);
        await t.Cves.SetKevAsync([new KevEntry("CVE-2024-11", new DateOnly(2024, 1, 1), null, false, null, null, null, null)]);

        Assert.Equal(["CVE-2024-10", "CVE-2024-11", "CVE-2024-12"], (await t.Cves.QueryAsync(new FeedQuery())).Select(c => c.CveId));
        Assert.Equal(["CVE-2024-10"], (await t.Cves.QueryAsync(new FeedQuery(MinSeverity: Severity.High))).Select(c => c.CveId));
        Assert.Equal(["CVE-2024-11"], (await t.Cves.QueryAsync(new FeedQuery(ExploitedOnly: true))).Select(c => c.CveId));
        Assert.Equal(["CVE-2024-10", "CVE-2024-11"], (await t.Cves.QueryAsync(new FeedQuery(Vendor: "ACME"))).Select(c => c.CveId));
        Assert.Equal(2, (await t.Cves.QueryAsync(new FeedQuery(Since: now.AddDays(-1)))).Count);
        Assert.Equal(["CVE-2024-11"], (await t.Cves.QueryAsync(new FeedQuery(Limit: 1, Offset: 1))).Select(c => c.CveId));
        Assert.Empty(await t.Cves.QueryAsync(new FeedQuery(IncludeCves: false)));
        Assert.Equal(2, (await t.Cves.GetRecentIdsAsync(TimeSpan.FromDays(1))).Count);
        Assert.Equal(1, await t.Cves.CountUnreadCriticalAsync());
        await t.Cves.MarkReadAsync("CVE-2024-10", true);
        Assert.Equal(0, await t.Cves.CountUnreadCriticalAsync());
    }

    [Fact]
    public async Task Fts_search_matches_description_vendor_id_and_summary_and_survives_updates()
    {
        using var t = await TestDb.CreateAsync();
        await t.Cves.UpsertAsync([
            TestDb.Cve("CVE-2024-20", "Remote code execution in the Fortinet gateway", 9.0, "fortinet", "fortigate"),
            TestDb.Cve("CVE-2024-21", "Cross-site scripting in a wiki", 5.0, "acme", "wiki"),
        ]);
        async Task<string[]> Search(string s) => (await t.Cves.QueryAsync(new FeedQuery(Search: s))).Select(c => c.CveId).ToArray();

        Assert.Equal(["CVE-2024-20"], await Search("fortinet"));
        Assert.Equal(["CVE-2024-20"], await Search("remote code"));
        Assert.Equal(["CVE-2024-21"], await Search("CVE-2024-21"));
        Assert.Equal(["CVE-2024-21"], await Search("scripti"));        // prefix
        Assert.Empty(await Search("nonexistentword"));
        Assert.Equal(["CVE-2024-20"], await Search("fortinet \"; DROP TABLE cves; --"[..8])); // odd chars are sanitised, no exception
        _ = await Search("\" OR ( * ^");

        await t.Cves.SetSummaryAsync("CVE-2024-21", "A banana based flaw", "m");
        Assert.Equal(["CVE-2024-21"], await Search("banana"));
        await t.Cves.UpsertAsync([TestDb.Cve("CVE-2024-21", "Now about kiwi", 5.0, "acme", "wiki")]);
        Assert.Equal(["CVE-2024-21"], await Search("kiwi"));
        Assert.Empty(await Search("scripting"));
        Assert.Equal(1, (await Search("acme")).Length);
    }

    [Fact]
    public async Task Needing_summary_is_recent_kev_or_high_only_kev_first()
    {
        using var t = await TestDb.CreateAsync();
        var recent = DateOnly.FromDateTime(DateTime.UtcNow.AddDays(-5));
        await t.Cves.UpsertAsync([
            TestDb.Cve("CVE-2024-30", "x", 9.0),                                          // critical, new -> yes
            TestDb.Cve("CVE-2024-31", "y", 3.0),                                          // low but recent KEV -> yes, first
            TestDb.Cve("CVE-2024-32", "z", 5.0),                                          // medium, not KEV -> no
            TestDb.Cve("CVE-2024-33", "old kev", 9.8, published: DateTimeOffset.UtcNow.AddYears(-2)), // old KEV + old -> no
            TestDb.Cve("CVE-2024-34", "w", 7.5),                                          // high, new -> yes
        ]);
        await t.Cves.SetKevAsync([
            new KevEntry("CVE-2024-31", recent, null, false, null, null, null, null),
            new KevEntry("CVE-2024-33", new DateOnly(2022, 1, 1), null, false, null, null, null, null),
        ]);
        var need = await t.Cves.GetNeedingSummaryAsync(10);
        Assert.Equal(["CVE-2024-31", "CVE-2024-30", "CVE-2024-34"], need.Select(c => c.CveId));
        await t.Cves.SetSummaryAsync("CVE-2024-31", "s", "m");
        Assert.Equal(2, (await t.Cves.GetNeedingSummaryAsync(10)).Count);
        Assert.Equal(1, (await t.Cves.GetNeedingSummaryAsync(1)).Count);
        Assert.Equal(2, (await t.Cves.GetManyAsync(["cve-2024-30", "CVE-2024-32", "CVE-9999-1"])).Count);
    }
}

public class NewsAndSmallRepoTests
{
    private static NewsItem N(string url, string title, string snippet = "", DateTimeOffset? pub = null) =>
        new() { Url = url, Source = "Src", Title = title, Snippet = snippet, Published = pub ?? DateTimeOffset.UtcNow };

    [Fact]
    public async Task InsertNew_dedupes_by_url_and_returns_ids()
    {
        using var t = await TestDb.CreateAsync();
        var first = await t.News.InsertNewAsync([N("https://a/1", "One"), N("https://a/2", "Two"), N("https://a/1", "dup")]);
        Assert.Equal(2, first.Count);
        Assert.All(first, n => Assert.True(n.Id > 0));
        var second = await t.News.InsertNewAsync([N("https://a/1", "One again"), N("https://a/3", "Three")]);
        Assert.Equal(["https://a/3"], second.Select(n => n.Url));
        Assert.Equal(3, (await t.News.QueryAsync(new FeedQuery())).Count);
        Assert.Equal("One", (await t.News.GetAsync(first[0].Id))!.Title);
    }

    [Fact]
    public async Task Summary_tags_links_and_search()
    {
        using var t = await TestDb.CreateAsync();
        var items = await t.News.InsertNewAsync([N("https://a/1", "Ransomware hits hospital", "Details about Qilin"), N("https://a/2", "Patch Tuesday")]);
        Assert.Equal(2, (await t.News.GetNeedingSummaryAsync(10)).Count);
        await t.News.SetSummaryAsync(items[0].Id, "Hospital hit by gang", "ransomware,major", "m", ["cve-2024-1", "CVE-2024-1", "CVE-2024-2"]);
        var got = (await t.News.GetAsync(items[0].Id))!;
        Assert.Equal("ransomware,major", got.Tags);
        Assert.Equal("Hospital hit by gang", got.Summary);
        Assert.Equal(["CVE-2024-1", "CVE-2024-2"], got.LinkedCves);
        Assert.Single(await t.News.GetNeedingSummaryAsync(10));
        Assert.Single(await t.News.GetForCveAsync("CVE-2024-2"));
        Assert.Empty(await t.News.GetForCveAsync("CVE-2024-9"));

        Assert.Equal([items[0].Id], (await t.News.QueryAsync(new FeedQuery(Search: "qilin"))).Select(n => n.Id));
        Assert.Equal([items[0].Id], (await t.News.QueryAsync(new FeedQuery(Search: "gang"))).Select(n => n.Id)); // summary indexed
        Assert.Equal([items[1].Id], (await t.News.QueryAsync(new FeedQuery(Search: "patch tue"))).Select(n => n.Id));
        Assert.Empty(await t.News.QueryAsync(new FeedQuery(IncludeNews: false)));
        Assert.Empty(await t.News.QueryAsync(new FeedQuery(ExploitedOnly: true)));

        await t.News.MarkReadAsync(items[0].Id, true);
        Assert.True((await t.News.GetAsync(items[0].Id))!.IsRead);
    }

    [Fact]
    public async Task Watchlist_add_remove_dedupe()
    {
        using var t = await TestDb.CreateAsync();
        var a = await t.Watchlist.AddAsync(WatchKind.Vendor, "Microsoft");
        var b = await t.Watchlist.AddAsync(WatchKind.Vendor, "microsoft");
        await t.Watchlist.AddAsync(WatchKind.Keyword, "exchange");
        Assert.Equal(a.Id, b.Id);
        var all = await t.Watchlist.GetAllAsync();
        Assert.Equal(2, all.Count);
        Assert.Contains(all, w => w.Kind == WatchKind.Keyword && w.Value == "exchange");
        await t.Watchlist.RemoveAsync(a.Id);
        Assert.Single(await t.Watchlist.GetAllAsync());
    }

    [Fact]
    public async Task Briefings_and_kv()
    {
        using var t = await TestDb.CreateAsync();
        var d = new DateOnly(2024, 5, 1);
        Assert.Null(await t.Briefings.GetAsync(d));
        await t.Briefings.SaveAsync(new Briefing { Date = d, Content = "v1", Model = "m", CreatedAt = DateTimeOffset.UtcNow });
        await t.Briefings.SaveAsync(new Briefing { Date = d, Content = "v2", Model = "m2", CreatedAt = DateTimeOffset.UtcNow });
        await t.Briefings.SaveAsync(new Briefing { Date = d.AddDays(1), Content = "next", CreatedAt = DateTimeOffset.UtcNow });
        Assert.Equal("v2", (await t.Briefings.GetAsync(d))!.Content);
        Assert.Equal(["next", "v2"], (await t.Briefings.GetRecentAsync(5)).Select(b => b.Content));
        Assert.Single(await t.Briefings.GetRecentAsync(1));

        Assert.Null(await t.Kv.GetAsync("k"));
        await t.Kv.SetAsync("k", "1");
        await t.Kv.SetAsync("k", "2");
        Assert.Equal("2", await t.Kv.GetAsync("k"));
        await t.Kv.SetAsync("k", null);
        Assert.Null(await t.Kv.GetAsync("k"));
    }
}
