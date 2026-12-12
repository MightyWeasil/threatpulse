using ThreatPulse.Core.Data;
using ThreatPulse.Core.Models;

namespace ThreatPulse.Core.Tests;

/// <summary>Temp-file SQLite database, deleted on dispose.</summary>
public sealed class TestDb : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "tp-test-" + Guid.NewGuid().ToString("N"));
    public SqliteDatabase Db { get; }
    public CveRepository Cves { get; }
    public NewsRepository News { get; }
    public WatchlistRepository Watchlist { get; }
    public BriefingRepository Briefings { get; }
    public KeyValueStore Kv { get; }

    private TestDb()
    {
        Directory.CreateDirectory(_dir);
        Db = new SqliteDatabase(Path.Combine(_dir, "t.db"));
        Cves = new(Db); News = new(Db); Watchlist = new(Db); Briefings = new(Db); Kv = new(Db);
    }

    public static async Task<TestDb> CreateAsync()
    {
        var t = new TestDb();
        await t.Db.InitializeAsync();
        return t;
    }

    public void Dispose()
    {
        SqliteDatabase.ReleasePools();
        try { Directory.Delete(_dir, true); } catch { /* best effort */ }
    }

    public static CveRecord Cve(string id, string desc = "desc", double? score = null, string vendors = "", string products = "",
        DateTimeOffset? published = null) => new()
    {
        CveId = id,
        Published = published ?? DateTimeOffset.UtcNow.AddHours(-1),
        LastModified = published ?? DateTimeOffset.UtcNow.AddHours(-1),
        Description = desc,
        CvssScore = score,
        CvssVector = score is null ? null : "CVSS:3.1/AV:N",
        Severity = SeverityExtensions.FromCvss(score),
        Vendors = vendors,
        Products = products,
    };
}
