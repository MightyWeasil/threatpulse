using Dapper;
using Xunit;
using ThreatPulse.Core.Data;
using ThreatPulse.Core.Feeds;
using ThreatPulse.Core.Models;

namespace ThreatPulse.Core.Tests;

public class Round2DataTests
{
    private static CveRecord WithFix(string id, string source, string action, params FixedVersion[] fixes)
    {
        var r = TestDb.Cve(id, "d", 8.0, "acme", "w");
        r.FixedVersions = [.. fixes];
        r.RecommendedAction = action;
        r.RecommendedActionSource = source;
        return r;
    }

    // ---- severity filter ----

    [Fact]
    public async Task Severities_filter_returns_exactly_the_ticked_values_including_None()
    {
        using var t = await TestDb.CreateAsync();
        await t.Cves.UpsertAsync([
            TestDb.Cve("CVE-1-1", score: null), TestDb.Cve("CVE-1-2", score: 2.0), TestDb.Cve("CVE-1-3", score: 5.0),
            TestDb.Cve("CVE-1-4", score: 8.0), TestDb.Cve("CVE-1-5", score: 9.5)]);

        var q = await t.Cves.QueryAsync(new FeedQuery(Severities: new HashSet<Severity> { Severity.Critical, Severity.Low }));
        Assert.Equal(["CVE-1-2", "CVE-1-5"], q.Select(c => c.CveId).OrderBy(x => x));

        var none = await t.Cves.QueryAsync(new FeedQuery(Severities: new HashSet<Severity> { Severity.None }));
        Assert.Equal(["CVE-1-1"], none.Select(c => c.CveId));

        // Severities overrides MinSeverity; empty set / null fall back to MinSeverity.
        var over = await t.Cves.QueryAsync(new FeedQuery(MinSeverity: Severity.Critical, Severities: new HashSet<Severity> { Severity.Medium }));
        Assert.Equal(["CVE-1-3"], over.Select(c => c.CveId));
        var empty = await t.Cves.QueryAsync(new FeedQuery(MinSeverity: Severity.High, Severities: new HashSet<Severity>()));
        Assert.Equal(2, empty.Count);
        var nul = await t.Cves.QueryAsync(new FeedQuery(MinSeverity: Severity.High));
        Assert.Equal(2, nul.Count);
    }

    // ---- top vendors ----

    [Fact]
    public async Task Top_vendors_counts_split_values_ignores_placeholders_and_old_rows()
    {
        using var t = await TestDb.CreateAsync();
        await t.Cves.UpsertAsync([
            TestDb.Cve("CVE-2-1", vendors: "microsoft,adobe"),
            TestDb.Cve("CVE-2-2", vendors: "microsoft,n/a,unknown"),
            TestDb.Cve("CVE-2-3", vendors: "microsoft,microsoft"),     // counted once per CVE
            TestDb.Cve("CVE-2-4", vendors: "adobe, cisco"),
            TestDb.Cve("CVE-2-5", vendors: ""),
            TestDb.Cve("CVE-2-6", vendors: "ancient", published: DateTimeOffset.UtcNow.AddDays(-400)),
        ]);
        var top = await t.Cves.GetTopVendorsAsync(10);
        Assert.Equal([new VendorCount("microsoft", 3), new VendorCount("adobe", 2), new VendorCount("cisco", 1)], top);
        Assert.Single(await t.Cves.GetTopVendorsAsync(1));
    }

    [Fact]
    public async Task Top_vendors_is_fast_on_50k_rows()
    {
        using var t = await TestDb.CreateAsync();
        await using (var c = t.Db.Open())
        {
            await using var tx = await c.BeginTransactionAsync();
            var now = DbDate(DateTimeOffset.UtcNow.AddDays(-1));
            for (var i = 0; i < 50_000; i++)
                await c.ExecuteAsync("INSERT INTO cves (CveId, Published, LastModified, Vendors) VALUES (@id, @d, @d, @v)",
                    new { id = $"CVE-9-{i}", d = now, v = $"vendor{i % 500},vendor{(i * 7) % 500},n/a" }, tx);
            await tx.CommitAsync();
        }
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var top = await t.Cves.GetTopVendorsAsync(20);
        sw.Stop();
        Assert.Equal(20, top.Count);
        Assert.True(sw.ElapsedMilliseconds < 2000, $"took {sw.ElapsedMilliseconds} ms");
    }

    private static string DbDate(DateTimeOffset d) => d.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'");

    // ---- migration ----

    [Fact]
    public async Task Migration_v2_upgrades_existing_v1_database_in_place()
    {
        var dir = Path.Combine(Path.GetTempPath(), "tp-mig-" + Guid.NewGuid().ToString("N"));
        var path = Path.Combine(dir, "old.db");
        try
        {
            var v1 = new SqliteDatabase(path, maxSchemaVersion: 1);
            await v1.InitializeAsync();
            await using (var c = v1.Open())
            {
                Assert.DoesNotContain("RecommendedAction", (await c.QueryAsync<string>("SELECT name FROM pragma_table_info('cves')")).ToList());
                await c.ExecuteAsync("INSERT INTO cves (CveId, Published, LastModified, Description, Severity, Vendors, Summary) VALUES ('CVE-3-1','2024-01-01T00:00:00.000Z','2024-01-01T00:00:00.000Z','old row',3,'acme','kept summary')");
                await c.ExecuteAsync("INSERT INTO kv(Key, Value) VALUES ('sync.nvd.last','x')");
            }
            SqliteDatabase.ReleasePools();

            var db = new SqliteDatabase(path);   // what the app does after an update
            await db.InitializeAsync();
            await db.InitializeAsync();           // idempotent
            await using (var c = db.Open())
            {
                var cols = (await c.QueryAsync<string>("SELECT name FROM pragma_table_info('cves')")).ToList();
                Assert.Contains("RecommendedAction", cols);
                Assert.Contains("RecommendedActionSource", cols);
                Assert.Contains("FixedVersionsJson", cols);
                Assert.Equal(SqliteDatabase.LatestSchemaVersion, await c.ExecuteScalarAsync<int>("SELECT MAX(version) FROM schema_version"));
            }
            var repo = new CveRepository(db);
            var old = await repo.GetAsync("CVE-3-1");
            Assert.Equal("old row", old!.Description);
            Assert.Equal("kept summary", old.Summary);
            Assert.Null(old.RecommendedAction);
            Assert.Empty(old.FixedVersions);
            Assert.Equal("x", await new KeyValueStore(db).GetAsync("sync.nvd.last"));
            await repo.UpsertAsync([WithFix("CVE-3-1", "cna", "Install Acme 2.0 or later", new FixedVersion("Acme", "Widget", "2.0"))]);
            Assert.Equal("Install Acme 2.0 or later", (await repo.GetAsync("CVE-3-1"))!.RecommendedAction);
        }
        finally
        {
            SqliteDatabase.ReleasePools();
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    // ---- fixed versions + merge priority ----

    [Fact]
    public async Task Fixed_versions_round_trip_through_json_column()
    {
        using var t = await TestDb.CreateAsync();
        var fx = new[] { new FixedVersion("Acme", "Widget Pro", "2.0.1"), new FixedVersion("Microsoft", "Windows 11", "10.0.1", "KB5071234", "n") };
        await t.Cves.UpsertAsync([WithFix("CVE-4-1", "cna", "x", fx)]);
        foreach (var rec in new[] { await t.Cves.GetAsync("CVE-4-1"), (await t.Cves.GetManyAsync(["CVE-4-1"]))[0], (await t.Cves.QueryAsync(new FeedQuery()))[0], (await t.Cves.GetKevAsync()).FirstOrDefault() ?? (await t.Cves.QueryAsync(new FeedQuery()))[0] })
            Assert.Equal(fx, rec!.FixedVersions);
    }

    [Fact]
    public async Task Upsert_never_replaces_better_source_with_worse_but_upgrades()
    {
        using var t = await TestDb.CreateAsync();
        var f = (string p) => new FixedVersion("v", p, "1");
        await t.Cves.UpsertAsync([WithFix("CVE-5-1", "nvd", "nvd action", f("nvd"))]);
        await t.Cves.UpsertAsync([WithFix("CVE-5-1", "ai", "ai action", f("ai"))]);
        var r = (await t.Cves.GetAsync("CVE-5-1"))!;
        Assert.Equal(("nvd action", "nvd"), (r.RecommendedAction, r.RecommendedActionSource));
        Assert.Equal("nvd", r.FixedVersions.Single().Product);

        await t.Cves.UpsertAsync([WithFix("CVE-5-1", "cna", "cna action", f("cna"))]);
        r = (await t.Cves.GetAsync("CVE-5-1"))!;
        Assert.Equal(("cna action", "cna"), (r.RecommendedAction, r.RecommendedActionSource));

        await t.Cves.UpsertAsync([WithFix("CVE-5-1", "nvd", "nvd action 2", f("nvd2"))]);   // worse: ignored
        await t.Cves.UpsertAsync([TestDb.Cve("CVE-5-1", "later description")]);             // no fix data: keeps stored
        r = (await t.Cves.GetAsync("CVE-5-1"))!;
        Assert.Equal("cna action", r.RecommendedAction);
        Assert.Equal("cna", r.FixedVersions.Single().Product);
        Assert.Equal("later description", r.Description);

        await t.Cves.UpsertAsync([WithFix("CVE-5-1", "msrc", "msrc action", f("msrc"))]);
        await t.Cves.UpsertAsync([WithFix("CVE-5-1", "cna", "cna again", f("cna"))]);
        r = (await t.Cves.GetAsync("CVE-5-1"))!;
        Assert.Equal(("msrc action", "msrc"), (r.RecommendedAction, r.RecommendedActionSource));
    }

    [Fact]
    public async Task SetRecommendedAction_ai_only_fills_empty_or_ai()
    {
        using var t = await TestDb.CreateAsync();
        await t.Cves.UpsertAsync([TestDb.Cve("CVE-6-1"), WithFix("CVE-6-2", "nvd", "nvd action", new FixedVersion("a", "b", "1")), TestDb.Cve("CVE-6-3")]);
        await t.Cves.SetRecommendedActionAsync("CVE-6-1", "ai first", "ai");
        Assert.Equal(("ai first", "ai"), Pair(await t.Cves.GetAsync("CVE-6-1")));
        await t.Cves.SetRecommendedActionAsync("CVE-6-1", "ai second", "ai");
        Assert.Equal("ai second", (await t.Cves.GetAsync("CVE-6-1"))!.RecommendedAction);
        await t.Cves.SetRecommendedActionAsync("CVE-6-2", "ai nope", "ai");
        Assert.Equal(("nvd action", "nvd"), Pair(await t.Cves.GetAsync("CVE-6-2")));
        await t.Cves.SetRecommendedActionAsync("CVE-6-1", "cna wins", "cna");
        Assert.Equal(("cna wins", "cna"), Pair(await t.Cves.GetAsync("CVE-6-1")));
        await t.Cves.SetRecommendedActionAsync("CVE-6-1", "ai again", "ai");
        Assert.Equal("cna wins", (await t.Cves.GetAsync("CVE-6-1"))!.RecommendedAction);
        await t.Cves.SetRecommendedActionAsync("CVE-6-3", "kev text", "kev");
        await t.Cves.SetRecommendedActionAsync("CVE-6-3", "ai nope", "ai");
        Assert.Equal(("kev text", "kev"), Pair(await t.Cves.GetAsync("CVE-6-3")));
    }

    private static (string?, string?) Pair(CveRecord? r) => (r?.RecommendedAction, r?.RecommendedActionSource);

    [Fact]
    public async Task Kev_required_action_is_used_only_when_nothing_better_exists()
    {
        using var t = await TestDb.CreateAsync();
        await t.Cves.UpsertAsync([WithFix("CVE-7-1", "cna", "Install Acme 2.0 or later", new FixedVersion("a", "Acme", "2.0")), TestDb.Cve("CVE-7-2"), WithFix("CVE-7-3", "ai", "ai guess")]);
        string act = "Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.";
        KevEntry K(string id) => new(id, new DateOnly(2026, 12, 1), null, false, act, "Acme", "W", "n");
        await t.Cves.SetKevAsync([K("CVE-7-1"), K("CVE-7-2"), K("CVE-7-3"), K("CVE-7-4")]);
        Assert.Equal(("Install Acme 2.0 or later", "cna"), Pair(await t.Cves.GetAsync("CVE-7-1")));
        Assert.Equal((act, "kev"), Pair(await t.Cves.GetAsync("CVE-7-2")));
        Assert.Equal((act, "kev"), Pair(await t.Cves.GetAsync("CVE-7-3")));
        Assert.Equal((act, "kev"), Pair(await t.Cves.GetAsync("CVE-7-4")));
        // a better source arriving later replaces the KEV text
        await t.Cves.UpsertAsync([WithFix("CVE-7-2", "nvd", "Install Acme 3 or later", new FixedVersion("a", "Acme", "3"))]);
        Assert.Equal(("Install Acme 3 or later", "nvd"), Pair(await t.Cves.GetAsync("CVE-7-2")));
    }
}
