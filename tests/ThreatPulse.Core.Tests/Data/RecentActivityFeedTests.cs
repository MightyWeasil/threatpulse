using Xunit;
using ThreatPulse.Core.Data;
using ThreatPulse.Core.Models;
using ThreatPulse.Core.Sync;

namespace ThreatPulse.Core.Tests;

/// <summary>Reported 17 Dec 2026: CVE-2026-58072 (Veeam, published Aug, added to KEV 16 Dec) was in the
/// briefing but nowhere in the 7-day Live feed, because the window only looked at the publication date.</summary>
public class RecentActivityFeedTests
{
    private static readonly DateOnly Today = DateOnly.FromDateTime(DateTime.UtcNow);

    [Fact]
    public async Task Old_cve_newly_added_to_kev_is_in_the_recent_window_and_sorts_by_kev_date()
    {
        using var t = await TestDb.CreateAsync();
        await t.Cves.UpsertAsync([
            TestDb.Cve("CVE-2026-58072", "Veeam SPC file write", 9.0, "veeam", "service provider console", DateTimeOffset.UtcNow.AddDays(-135)),
            TestDb.Cve("CVE-2026-1", "old, not exploited", 9.0, "acme", "w", DateTimeOffset.UtcNow.AddDays(-135)),
            TestDb.Cve("CVE-2026-2", "new two days ago", 7.0, "acme", "w", DateTimeOffset.UtcNow.AddDays(-2)),
        ]);
        await t.Cves.SetKevAsync([new KevEntry("CVE-2026-58072", Today.AddDays(-1), Today.AddDays(2), false, "Patch", "Veeam", "SPC", "n")]);

        var week = await t.Cves.QueryAsync(new FeedQuery(Since: DateTimeOffset.UtcNow.AddDays(-7)));
        Assert.Equal(["CVE-2026-58072", "CVE-2026-2"], week.Select(c => c.CveId).ToArray());
        var exploited = await t.Cves.QueryAsync(new FeedQuery(Since: DateTimeOffset.UtcNow.AddDays(-7), ExploitedOnly: true));
        Assert.Equal("CVE-2026-58072", Assert.Single(exploited).CveId);
    }

    [Fact]
    public async Task Search_without_a_window_finds_any_date()
    {
        using var t = await TestDb.CreateAsync();
        await t.Cves.UpsertAsync([TestDb.Cve("CVE-2026-58072", "Veeam SPC file write", 9.0, "veeam", "spc", DateTimeOffset.UtcNow.AddDays(-135))]);
        Assert.Empty(await t.Cves.QueryAsync(new FeedQuery(Search: "CVE-2026-58072", Since: DateTimeOffset.UtcNow.AddDays(-7))));
        Assert.Single(await t.Cves.QueryAsync(new FeedQuery(Search: "CVE-2026-58072")));
    }

    [Fact]
    public void Differently_spelled_product_names_are_not_a_new_product()
    {
        var at = DateTimeOffset.UtcNow;
        var old = TestDb.Cve("CVE-2026-58072", "d", 9.0, "Veeam", "Veeam Service Provider Console");
        var merged = TestDb.Cve("CVE-2026-58072", "d", 9.0, "veeam", "service provider console");
        Assert.DoesNotContain(ChangeDetector.Detect(old, merged, "cve-list", at), c => c.Kind == CveChangeKind.NewWatchlistProduct);
        var added = TestDb.Cve("CVE-2026-58072", "d", 9.0, "veeam", "service provider console,backup and replication");
        Assert.Contains(ChangeDetector.Detect(old, added, "cve-list", at), c => c.Kind == CveChangeKind.NewWatchlistProduct && c.NewValue == "backup and replication");
    }
}
