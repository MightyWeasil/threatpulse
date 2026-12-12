using Xunit;
using ThreatPulse.Core.Models;

namespace ThreatPulse.Core.Tests;

public class Round3SortTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);

    private static CveRecord C(string id, int ageDays, double? score = null, double? epss = null, bool kev = false, int modifiedAgeDays = -1)
    {
        var r = TestDb.Cve(id, "d", score, published: T0.AddDays(-ageDays));
        r.Epss = epss;
        r.InKev = kev;
        if (modifiedAgeDays >= 0) r.LastModified = T0.AddDays(-modifiedAgeDays);
        return r;
    }

    private static async Task<TestDb> SeedAsync()
    {
        var t = await TestDb.CreateAsync();
        await t.Cves.UpsertAsync([
            C("CVE-2-1", 5, score: 9.8, epss: 0.1, modifiedAgeDays: 0),
            C("CVE-2-2", 4, score: 5.0, epss: 0.9, kev: true, modifiedAgeDays: 4),
            C("CVE-2-3", 3, score: null, epss: null, modifiedAgeDays: 3),
            C("CVE-2-4", 2, score: 7.5, epss: 0.5, modifiedAgeDays: 2),
            C("CVE-2-5", 1, score: 7.5, epss: null, modifiedAgeDays: 1)]);
        return t;
    }

    private static async Task<string[]> Ids(TestDb t, FeedSort s, int limit = 200, int offset = 0) =>
        (await t.Cves.QueryAsync(new FeedQuery(Sort: s, Limit: limit, Offset: offset))).Select(c => c.CveId).ToArray();

    [Fact]
    public async Task Newest_and_oldest_order_by_published()
    {
        using var t = await SeedAsync();
        Assert.Equal(["CVE-2-5", "CVE-2-4", "CVE-2-3", "CVE-2-2", "CVE-2-1"], await Ids(t, FeedSort.Newest));
        Assert.Equal(["CVE-2-1", "CVE-2-2", "CVE-2-3", "CVE-2-4", "CVE-2-5"], await Ids(t, FeedSort.Oldest));
    }

    [Fact]
    public async Task Severity_sort_puts_kev_first_then_cvss_nulls_last_then_newest()
    {
        using var t = await SeedAsync();
        Assert.Equal(["CVE-2-2", "CVE-2-1", "CVE-2-5", "CVE-2-4", "CVE-2-3"], await Ids(t, FeedSort.Severity));
    }

    [Fact]
    public async Task Epss_sort_has_nulls_last_newest_within_ties()
    {
        using var t = await SeedAsync();
        Assert.Equal(["CVE-2-2", "CVE-2-4", "CVE-2-1", "CVE-2-5", "CVE-2-3"], await Ids(t, FeedSort.Epss));
    }

    [Fact]
    public async Task Recently_updated_orders_by_last_modified()
    {
        using var t = await SeedAsync();
        Assert.Equal(["CVE-2-1", "CVE-2-5", "CVE-2-4", "CVE-2-3", "CVE-2-2"], await Ids(t, FeedSort.RecentlyUpdated));
    }

    [Theory]
    [InlineData(FeedSort.Newest)] [InlineData(FeedSort.Oldest)] [InlineData(FeedSort.Severity)] [InlineData(FeedSort.Epss)] [InlineData(FeedSort.RecentlyUpdated)]
    public async Task Paging_is_consistent_with_every_sort(FeedSort s)
    {
        using var t = await SeedAsync();
        var all = await Ids(t, s);
        var paged = (await Ids(t, s, 2, 0)).Concat(await Ids(t, s, 2, 2)).Concat(await Ids(t, s, 2, 4));
        Assert.Equal(all, paged);
    }

    [Fact]
    public async Task News_sorts_oldest_and_everything_else_is_newest()
    {
        using var t = await TestDb.CreateAsync();
        await t.News.InsertNewAsync([
            new NewsItem { Url = "https://x/1", Source = "s", Title = "a", Published = T0.AddDays(-3) },
            new NewsItem { Url = "https://x/2", Source = "s", Title = "b", Published = T0.AddDays(-1) },
            new NewsItem { Url = "https://x/3", Source = "s", Title = "c", Published = T0.AddDays(-2) }]);
        string[] Titles(IReadOnlyList<NewsItem> l) => l.Select(n => n.Title).ToArray();
        Assert.Equal(["b", "c", "a"], Titles(await t.News.QueryAsync(new FeedQuery(Sort: FeedSort.Newest))));
        Assert.Equal(["a", "c", "b"], Titles(await t.News.QueryAsync(new FeedQuery(Sort: FeedSort.Oldest))));
        Assert.Equal(["b", "c", "a"], Titles(await t.News.QueryAsync(new FeedQuery(Sort: FeedSort.Epss))));
    }
}
