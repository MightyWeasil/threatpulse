using Dapper;
using Xunit;
using ThreatPulse.Core.Data;
using ThreatPulse.Core.Models;
using ThreatPulse.Core.Sync;

namespace ThreatPulse.Core.Tests;

public class ChangeDetectorTests
{
    private static readonly DateTimeOffset At = new(2026, 12, 14, 9, 0, 0, TimeSpan.Zero);

    private static CveRecord Base() => new()
    {
        CveId = "CVE-2026-1234", Description = "Remote code execution in Widget.", Title = "Widget RCE",
        CvssScore = 7.5, Severity = Severity.High, Vendors = "acme", Products = "widget", References = "https://acme.test/advisory",
        Published = At.AddDays(-2), LastModified = At.AddDays(-2),
    };

    private static CveRecord With(Action<CveRecord> edit) { var r = Base(); edit(r); return r; }
    private static IReadOnlyList<CveChange> Detect(CveRecord merged, CveRecord? old = null) => ChangeDetector.Detect(old ?? Base(), merged, "test", At);

    [Fact]
    public void Cosmetic_lastModified_bump_and_whitespace_only_description_edit_record_nothing()
    {
        var m = With(r => { r.LastModified = At; r.Description = "Remote  code execution\nin Widget. "; });
        Assert.Empty(Detect(m));
    }

    [Fact]
    public void Added_to_kev_carries_date_ransomware_and_due_date()
    {
        var m = With(r => { r.InKev = true; r.KevDateAdded = new DateOnly(2026, 12, 14); r.KevDueDate = new DateOnly(2027, 1, 4); r.KevRansomwareUse = true; });
        var c = Assert.Single(Detect(m));
        Assert.Equal(CveChangeKind.AddedToKev, c.Kind);
        Assert.Equal("Not listed", c.OldValue);
        Assert.Equal("2026-12-14, ransomware use: known, due 2027-01-04", c.NewValue);
        Assert.Equal("test", c.Source);
    }

    [Fact]
    public void Ransomware_flag_flipping_on_an_existing_kev_entry_is_its_own_change()
    {
        var old = With(r => { r.InKev = true; r.KevDateAdded = new DateOnly(2026, 11, 1); });
        var m = With(r => { r.InKev = true; r.KevDateAdded = new DateOnly(2026, 11, 1); r.KevRansomwareUse = true; });
        Assert.Equal(CveChangeKind.RansomwareUse, Assert.Single(Detect(m, old)).Kind);
    }

    [Fact]
    public void Cvss_up_and_down_use_different_kinds()
    {
        var up = Assert.Single(Detect(With(r => { r.CvssScore = 9.8; r.Severity = Severity.Critical; })));
        Assert.Equal((CveChangeKind.SeverityRaised, "7.5", "9.8"), (up.Kind, up.OldValue, up.NewValue));
        var down = Assert.Single(Detect(With(r => r.CvssScore = 5.0)));
        Assert.Equal(CveChangeKind.SeverityLowered, down.Kind);
        Assert.Empty(Detect(With(r => r.CvssScore = null))); // losing a score is not a change
    }

    [Theory]
    [InlineData(0.05, 0.12, true)]   // crosses 0.1
    [InlineData(0.30, 0.55, true)]   // crosses 0.5
    [InlineData(0.80, 0.95, true)]   // crosses 0.9
    [InlineData(0.20, 0.45, true)]   // rises >= 0.2 without crossing
    [InlineData(0.30, 0.40, false)]  // small rise
    [InlineData(0.60, 0.20, false)]  // falls
    public void Epss_thresholds(double before, double after, bool expected)
    {
        var old = With(r => r.Epss = before);
        var changes = Detect(With(r => r.Epss = after), old);
        Assert.Equal(expected, changes.Any(c => c.Kind == CveChangeKind.EpssRose));
        if (expected) Assert.Equal($"{after * 100:0}%", changes.Single().NewValue);
    }

    [Fact]
    public void First_epss_score_is_not_a_change()
    {
        Assert.Empty(Detect(With(r => r.Epss = 0.95)));
    }

    [Fact]
    public void Fix_available_first_time_and_new_kb_later()
    {
        var withFix = With(r => { r.FixedVersions = [new("acme", "widget", "2.0")]; r.RecommendedAction = "Install version 2.0 or higher"; r.RecommendedActionSource = "cna"; });
        var first = Assert.Single(Detect(withFix));
        Assert.Equal(CveChangeKind.FixAvailable, first.Kind);
        Assert.Equal("Install version 2.0 or higher", first.NewValue);

        var withKb = With(r => { r.FixedVersions = [new("acme", "widget", "2.0"), new("microsoft", "windows 11", null, "KB5071234")]; r.RecommendedAction = "Install update KB5071234"; r.RecommendedActionSource = "msrc"; });
        var kb = Assert.Single(Detect(withKb, withFix));
        Assert.Equal((CveChangeKind.FixAvailable, "KB5071234"), (kb.Kind, kb.NewValue));
    }

    [Fact]
    public void Recommended_action_text_change_and_weak_sources()
    {
        var a = With(r => { r.RecommendedAction = "Install version 2.0 or higher"; r.RecommendedActionSource = "cna"; });
        var b = With(r => { r.RecommendedAction = "Install version 2.1 or higher"; r.RecommendedActionSource = "cna"; });
        var c = Assert.Single(Detect(b, a));
        Assert.Equal((CveChangeKind.RecommendedActionChanged, "Install version 2.0 or higher", "Install version 2.1 or higher"), (c.Kind, c.OldValue, c.NewValue));
        // CISA's generic text and AI guesses are not "a fix became available".
        Assert.Empty(Detect(With(r => { r.RecommendedAction = "Apply mitigations per vendor instructions"; r.RecommendedActionSource = "kev"; })));
    }

    [Fact]
    public void New_vendor_or_product_only_after_a_baseline()
    {
        var c = Assert.Single(Detect(With(r => { r.Vendors = "acme,globex"; r.Products = "widget,gadget"; })));
        Assert.Equal(CveChangeKind.NewWatchlistProduct, c.Kind);
        Assert.Equal("globex, gadget", c.NewValue);
        var empty = With(r => { r.Vendors = ""; r.Products = ""; });
        Assert.Empty(Detect(Base(), empty)); // first population of vendors/products
    }

    [Fact]
    public void Description_change_ignores_kev_stub_text()
    {
        Assert.Equal(CveChangeKind.DescriptionChanged, Assert.Single(Detect(With(r => r.Description = "Now also allows privilege escalation."))).Kind);
        var stub = With(r => r.Description = r.Title!);
        Assert.Empty(Detect(With(r => r.Description = "The real description."), stub));
    }

    [Fact]
    public void New_references_flag_exploit_like_urls()
    {
        var m = With(r => r.References += "\nhttps://www.exploit-db.com/exploits/1\nhttps://github.com/x/CVE-2026-1234-poc\nhttps://vendor.test/blog");
        var changes = Detect(m);
        var ex = changes.Single(c => c.Kind == CveChangeKind.ExploitReference);
        Assert.Contains("exploit-db.com", ex.NewValue); Assert.Contains("poc", ex.NewValue);
        Assert.DoesNotContain("vendor.test", ex.NewValue);
        Assert.Equal("https://vendor.test/blog", changes.Single(c => c.Kind == CveChangeKind.NewReferences).NewValue);
        Assert.Empty(Detect(Base(), With(r => r.References = ""))); // baseline-less
    }

    [Fact]
    public void Rejected_replaces_description_change()
    {
        var c = Assert.Single(Detect(With(r => r.Description = "** REJECT ** DO NOT USE THIS CVE NUMBER.")));
        Assert.Equal(CveChangeKind.Rejected, c.Kind);
    }

    [Fact]
    public void Changes_are_ordered_most_important_first()
    {
        var m = With(r => { r.InKev = true; r.KevDateAdded = new DateOnly(2026, 12, 14); r.CvssScore = 9.8; r.Description = "Totally different."; });
        Assert.Equal([CveChangeKind.AddedToKev, CveChangeKind.SeverityRaised, CveChangeKind.DescriptionChanged], Detect(m).Select(c => c.Kind));
    }
}

public class ChangeTrackingRepositoryTests
{
    private static string Today => DateOnly.FromDateTime(DateTime.UtcNow).ToString("yyyy-MM-dd");

    [Fact]
    public async Task Tracked_upsert_stores_changes_in_the_db_and_new_cves_produce_none()
    {
        using var t = await TestDb.CreateAsync();
        Assert.Empty(await t.Cves.UpsertTrackedAsync([TestDb.Cve("CVE-9-1", "d", 7.5, "acme", "w")], "nvd"));
        var changes = await t.Cves.UpsertTrackedAsync([TestDb.Cve("CVE-9-1", "d", 9.8, "acme", "w")], "nvd");
        var c = Assert.Single(changes);
        Assert.True(c.Id > 0);
        Assert.Equal(CveChangeKind.SeverityRaised, c.Kind);
        var stored = Assert.Single(await t.Cves.GetChangesAsync("cve-9-1"));
        Assert.Equal(("7.5", "9.8", "nvd", false), (stored.OldValue, stored.NewValue, stored.Source, stored.Seen));
        Assert.Equal(9.8, (await t.Cves.GetAsync("CVE-9-1"))!.CvssScore);
    }

    [Fact]
    public async Task Unchanged_reupsert_and_new_this_cycle_record_nothing()
    {
        using var t = await TestDb.CreateAsync();
        await t.Cves.UpsertAsync([TestDb.Cve("CVE-9-2", "d", 7.5, "acme", "w")]);
        var bumped = TestDb.Cve("CVE-9-2", "d", 7.5, "acme", "w"); bumped.LastModified = DateTimeOffset.UtcNow;
        Assert.Empty(await t.Cves.UpsertTrackedAsync([bumped], "nvd"));
        var suppressed = await t.Cves.UpsertTrackedAsync([TestDb.Cve("CVE-9-2", "d", 9.9, "acme", "w")], "nvd", new HashSet<string> { "CVE-9-2" });
        Assert.Empty(suppressed);
        Assert.Empty(await t.Cves.GetChangesAsync("CVE-9-2"));
    }

    [Fact]
    public async Task Kev_addition_is_recorded_unhides_and_clears_the_summary()
    {
        using var t = await TestDb.CreateAsync();
        await t.Cves.UpsertAsync([TestDb.Cve("CVE-9-3", "d", 7.5, "acme", "w")]);
        await t.Cves.SetSummaryAsync("CVE-9-3", "old summary", "m");
        await t.Cves.SetHiddenAsync("CVE-9-3", true);
        await t.Cves.SetKevAsync([new KevEntry("CVE-9-3", DateOnly.FromDateTime(DateTime.UtcNow), DateOnly.FromDateTime(DateTime.UtcNow).AddDays(21), true, "Patch", "Acme", "W", "n")]);

        var c = Assert.Single(await t.Cves.GetChangesAsync("CVE-9-3"), x => x.Kind == CveChangeKind.AddedToKev);
        Assert.StartsWith(Today, c.NewValue);
        var rec = (await t.Cves.GetAsync("CVE-9-3"))!;
        Assert.False(rec.IsHidden);
        Assert.Null(rec.Summary);
        Assert.Equal("updated", rec.SummaryModel);
        Assert.Contains((await t.Cves.GetNeedingSummaryAsync(10)), x => x.CveId == "CVE-9-3");
        await t.Cves.SetSummaryAsync("CVE-9-3", "new summary", "m2");
        Assert.Equal("m2", (await t.Cves.GetAsync("CVE-9-3"))!.SummaryModel);
    }

    [Fact]
    public async Task Old_kev_additions_and_brand_new_kev_rows_are_not_changes()
    {
        using var t = await TestDb.CreateAsync();
        await t.Cves.UpsertAsync([TestDb.Cve("CVE-9-4", "d", 7.5, "acme", "w")]);
        await t.Cves.SetKevAsync([
            new KevEntry("CVE-9-4", new DateOnly(2022, 1, 1), null, false, null, "Acme", "W", "n"),     // catalog back-fill
            new KevEntry("CVE-9-5", DateOnly.FromDateTime(DateTime.UtcNow), null, false, null, "Acme", "W", "n"), // no stored row yet
        ]);
        Assert.Empty(await t.Cves.GetChangesAsync("CVE-9-4"));
        Assert.Empty(await t.Cves.GetChangesAsync("CVE-9-5"));
        Assert.True((await t.Cves.GetAsync("CVE-9-4"))!.InKev);
    }

    [Fact]
    public async Task Description_change_clears_summary_for_resummarising()
    {
        using var t = await TestDb.CreateAsync();
        await t.Cves.UpsertAsync([TestDb.Cve("CVE-9-6", "first text", 5.0, "acme", "w")]);
        await t.Cves.SetSummaryAsync("CVE-9-6", "s", "m");
        await t.Cves.UpsertTrackedAsync([TestDb.Cve("CVE-9-6", "second text", 5.0, "acme", "w")], "nvd");
        var rec = (await t.Cves.GetAsync("CVE-9-6"))!;
        Assert.Null(rec.Summary);
        Assert.Equal("updated", rec.SummaryModel);
        // Medium and old, but flagged "updated": still queued.
        Assert.Contains(await t.Cves.GetNeedingSummaryAsync(10), x => x.CveId == "CVE-9-6");
    }

    [Fact]
    public async Task Epss_crossing_is_recorded_once_a_baseline_exists()
    {
        using var t = await TestDb.CreateAsync();
        await t.Cves.UpsertAsync([TestDb.Cve("CVE-9-7", "d", 7.5, "acme", "w")]);
        await t.Cves.SetEpssAsync([new EpssScore("CVE-9-7", 0.05, 0.5, new DateOnly(2026, 12, 1))]);
        Assert.Empty(await t.Cves.GetChangesAsync("CVE-9-7"));
        await t.Cves.SetEpssAsync([new EpssScore("CVE-9-7", 0.62, 0.97, new DateOnly(2026, 12, 2))]);
        var c = Assert.Single(await t.Cves.GetChangesAsync("CVE-9-7"));
        Assert.Equal((CveChangeKind.EpssRose, "5%", "62%"), (c.Kind, c.OldValue, c.NewValue));
    }

    [Fact]
    public async Task Related_news_link_to_a_tracked_cve_is_a_change()
    {
        using var t = await TestDb.CreateAsync();
        await t.Cves.UpsertAsync([TestDb.Cve("CVE-9-8", "d", 7.5, "acme", "w")]);
        var item = (await t.News.InsertNewAsync([new NewsItem { Url = "https://n/1", Source = "S", Title = "Big exploit story", Published = DateTimeOffset.UtcNow }]))[0];
        await t.News.SetSummaryAsync(item.Id, "s", "", "m", ["CVE-9-8", "CVE-0-0"]);
        await t.News.SetSummaryAsync(item.Id, "s2", "", "m", ["CVE-9-8"]); // same link again: nothing new
        var c = Assert.Single(await t.Cves.GetChangesAsync("CVE-9-8"));
        Assert.Equal((CveChangeKind.RelatedNews, "Big exploit story"), (c.Kind, c.NewValue));
        Assert.Empty(await t.Cves.GetChangesAsync("CVE-0-0")); // not a CVE we have
    }

    [Fact]
    public async Task Unseen_changes_most_important_first_mark_seen_and_alert_link()
    {
        using var t = await TestDb.CreateAsync();
        await t.Cves.UpsertAsync([TestDb.Cve("CVE-9-9", "one", 7.5, "acme", "w"), TestDb.Cve("CVE-9-10", "one", 7.5, "acme", "w")]);
        var before = await t.Cves.GetLastChangeIdAsync();
        await t.Cves.UpsertTrackedAsync([TestDb.Cve("CVE-9-9", "two", 9.8, "acme", "w")], "nvd"); // severity + description
        await t.Cves.UpsertTrackedAsync([TestDb.Cve("CVE-9-10", "two", 7.5, "acme", "w")], "nvd");
        var after = await t.Cves.GetChangesAfterAsync(before);
        Assert.Equal(3, after.Count);

        var unseen = await t.Cves.GetUnseenChangesAsync(["CVE-9-9", "cve-9-10", "CVE-1-1"]);
        Assert.Equal(CveChangeKind.SeverityRaised, unseen["CVE-9-9"].Kind);
        Assert.Equal(CveChangeKind.DescriptionChanged, unseen["CVE-9-10"].Kind);
        Assert.False(unseen.ContainsKey("CVE-1-1"));

        await t.Cves.SetChangeAlertIdAsync(after.Where(c => c.CveId == "CVE-9-9").Select(c => c.Id), "alert-1");
        Assert.All(await t.Cves.GetChangesAsync("CVE-9-9"), c => Assert.Equal("alert-1", c.AlertId));

        await t.Cves.MarkChangesSeenAsync("CVE-9-9");
        Assert.All(await t.Cves.GetChangesAsync("CVE-9-9"), c => Assert.True(c.Seen));
        Assert.Single(await t.Cves.GetUnseenChangesAsync(["CVE-9-9", "CVE-9-10"]));
    }

    [Fact]
    public async Task Migration_v2_to_v3_keeps_data_and_adds_tables_and_columns()
    {
        var dir = Directory.CreateTempSubdirectory("tp-mig").FullName;
        var path = Path.Combine(dir, "old.db");
        try
        {
            var v2 = new SqliteDatabase(path, maxSchemaVersion: 2);
            await v2.InitializeAsync();
            var oldRepo = new CveRepository(v2);
            await using (var c = v2.Open())
            {
                Assert.Equal(0, await c.ExecuteScalarAsync<int>("SELECT COUNT(*) FROM pragma_table_info('cves') WHERE name='IsHidden'"));
                Assert.Equal(0, await c.ExecuteScalarAsync<int>("SELECT COUNT(*) FROM sqlite_master WHERE name='cve_changes'"));
            }
            await oldRepo.UpsertAsync([TestDb.Cve("CVE-7-1", "kept", 8.0, "acme", "w")]);
            await new NewsRepository(v2).InsertNewAsync([new NewsItem { Url = "https://n/old", Source = "S", Title = "Old news", Published = DateTimeOffset.UtcNow }]);
            SqliteDatabase.ReleasePools();

            var v3 = new SqliteDatabase(path);
            await v3.InitializeAsync();
            await using (var c = v3.Open())
            {
                Assert.Equal(3, await c.ExecuteScalarAsync<int>("SELECT MAX(version) FROM schema_version"));
                Assert.Equal(1, await c.ExecuteScalarAsync<int>("SELECT COUNT(*) FROM pragma_table_info('cves') WHERE name='IsHidden'"));
                Assert.Equal(1, await c.ExecuteScalarAsync<int>("SELECT COUNT(*) FROM pragma_table_info('news') WHERE name='IsHidden'"));
                Assert.Equal(1, await c.ExecuteScalarAsync<int>("SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='ix_changes_cve'"));
            }
            var repo = new CveRepository(v3);
            var rec = (await repo.GetAsync("CVE-7-1"))!;
            Assert.Equal("kept", rec.Description);
            Assert.False(rec.IsHidden);
            Assert.Single(await new NewsRepository(v3).QueryAsync(new FeedQuery()));
            await repo.SetHiddenAsync("CVE-7-1", true);
            Assert.Empty(await repo.QueryAsync(new FeedQuery()));
        }
        finally { SqliteDatabase.ReleasePools(); try { Directory.Delete(dir, true); } catch { } }
    }
}

public class HideAndReadTests
{
    [Fact]
    public async Task Hidden_cves_are_left_out_of_query_kev_and_unread_count_unless_included()
    {
        using var t = await TestDb.CreateAsync();
        await t.Cves.UpsertAsync([TestDb.Cve("CVE-8-1", "a", 9.8, "acme", "w"), TestDb.Cve("CVE-8-2", "b", 9.9, "acme", "w"), TestDb.Cve("CVE-8-3", "c", 3.0, "acme", "w")]);
        await t.Cves.SetKevAsync([new KevEntry("CVE-8-1", new DateOnly(2026, 12, 1), null, false, null, "A", "W", "n"), new KevEntry("CVE-8-2", new DateOnly(2026, 12, 1), null, false, null, "A", "W", "n")]);
        Assert.Equal(2, await t.Cves.CountUnreadCriticalAsync());

        await t.Cves.SetHiddenAsync("cve-8-2", true);
        Assert.Equal(["CVE-8-1", "CVE-8-3"], (await t.Cves.QueryAsync(new FeedQuery())).Select(c => c.CveId).OrderBy(x => x));
        var all = await t.Cves.QueryAsync(new FeedQuery(IncludeHidden: true));
        Assert.Equal(3, all.Count);
        Assert.True(all.Single(c => c.CveId == "CVE-8-2").IsHidden);
        Assert.Equal(["CVE-8-1"], (await t.Cves.GetKevAsync()).Select(c => c.CveId));
        Assert.Equal(2, (await t.Cves.GetKevAsync(50, includeHidden: true)).Count);
        Assert.Equal(["CVE-8-1"], (await t.Cves.QueryAsync(new FeedQuery(ExploitedOnly: true))).Select(c => c.CveId));
        Assert.Equal(1, await t.Cves.CountUnreadCriticalAsync());

        await t.Cves.SetHiddenAsync("CVE-8-2", false);
        Assert.Equal(3, (await t.Cves.QueryAsync(new FeedQuery())).Count);
        Assert.Equal(2, await t.Cves.CountUnreadCriticalAsync());
    }

    [Fact]
    public async Task Hidden_cve_is_not_queued_for_summary_and_upsert_keeps_the_hidden_flag()
    {
        using var t = await TestDb.CreateAsync();
        await t.Cves.UpsertAsync([TestDb.Cve("CVE-8-4", "a", 9.8, "acme", "w")]);
        await t.Cves.SetHiddenAsync("CVE-8-4", true);
        await t.Cves.UpsertAsync([TestDb.Cve("CVE-8-4", "changed", 9.8, "acme", "w")]);
        Assert.True((await t.Cves.GetAsync("CVE-8-4"))!.IsHidden);
        Assert.Empty(await t.Cves.GetNeedingSummaryAsync(10));
    }

    [Fact]
    public async Task Mark_all_read_follows_the_filter_and_skips_hidden()
    {
        using var t = await TestDb.CreateAsync();
        await t.Cves.UpsertAsync([TestDb.Cve("CVE-8-5", "a", 9.8, "acme", "w"), TestDb.Cve("CVE-8-6", "b", 5.0, "acme", "w"), TestDb.Cve("CVE-8-7", "c", 9.0, "acme", "w")]);
        await t.Cves.SetHiddenAsync("CVE-8-7", true);
        Assert.Equal(1, await t.Cves.MarkAllReadAsync(new FeedQuery(MinSeverity: Severity.High)));   // CVE-8-5 only; hidden one untouched
        Assert.True((await t.Cves.GetAsync("CVE-8-5"))!.IsRead);
        Assert.False((await t.Cves.GetAsync("CVE-8-6"))!.IsRead);
        Assert.False((await t.Cves.GetAsync("CVE-8-7"))!.IsRead);
        Assert.Equal(2, await t.Cves.MarkAllReadAsync(new FeedQuery(IncludeHidden: true)));          // 8-6 and 8-7
        Assert.Equal(0, await t.Cves.MarkAllReadAsync(new FeedQuery(IncludeHidden: true)));
        Assert.Equal(0, await t.Cves.MarkAllReadAsync(new FeedQuery(IncludeCves: false)));
    }

    [Fact]
    public async Task News_hide_and_mark_all_read()
    {
        using var t = await TestDb.CreateAsync();
        var items = await t.News.InsertNewAsync(
            [new NewsItem { Url = "https://n/a", Source = "S", Title = "A", Published = DateTimeOffset.UtcNow },
             new NewsItem { Url = "https://n/b", Source = "S", Title = "B", Published = DateTimeOffset.UtcNow.AddMinutes(-1) }]);
        await t.News.SetHiddenAsync(items[1].Id, true);
        Assert.Equal(["A"], (await t.News.QueryAsync(new FeedQuery())).Select(n => n.Title));
        var shown = await t.News.QueryAsync(new FeedQuery(IncludeHidden: true));
        Assert.Equal(2, shown.Count);
        Assert.True(shown.Single(n => n.Title == "B").IsHidden);

        Assert.Equal(1, await t.News.MarkAllReadAsync(new FeedQuery()));
        Assert.True((await t.News.GetAsync(items[0].Id))!.IsRead);
        Assert.False((await t.News.GetAsync(items[1].Id))!.IsRead);
        Assert.Equal(0, await t.News.MarkAllReadAsync(new FeedQuery(ExploitedOnly: true)));
        await t.News.SetHiddenAsync(items[1].Id, false);
        Assert.Equal(2, (await t.News.QueryAsync(new FeedQuery())).Count);
    }
}
