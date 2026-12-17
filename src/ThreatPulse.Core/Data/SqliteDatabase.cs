using Dapper;
using Microsoft.Data.Sqlite;

namespace ThreatPulse.Core.Data;

/// <summary>Owns the SQLite file (WAL mode) and its versioned schema.</summary>
public sealed class SqliteDatabase : IDatabase
{
    private readonly string _connectionString;

    private readonly int _maxVersion;

    /// <param name="maxSchemaVersion">Test hook: stop migrating at this version (to build an old database). Null = latest.</param>
    public SqliteDatabase(string path, int? maxSchemaVersion = null)
    {
        _maxVersion = Math.Min(maxSchemaVersion ?? int.MaxValue, Migrations.Length);
        DbConvert.RegisterHandlers();
        Path = path;
        var dir = System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(path));
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Default,
            Pooling = true,
        }.ToString();
    }

    public string Path { get; }

    public SqliteConnection Open()
    {
        var c = new SqliteConnection(_connectionString);
        c.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "PRAGMA busy_timeout=10000; PRAGMA foreign_keys=ON; PRAGMA synchronous=NORMAL;";
        cmd.ExecuteNonQuery();
        return c;
    }

    // Each entry is one schema version. Append only; never edit a shipped entry.
    private static readonly string[] Migrations =
    [
        """
        CREATE TABLE cves (
            Id INTEGER PRIMARY KEY AUTOINCREMENT,
            CveId TEXT NOT NULL UNIQUE,
            Published TEXT NOT NULL,
            LastModified TEXT NOT NULL,
            Description TEXT NOT NULL DEFAULT '',
            Title TEXT,
            CvssScore REAL,
            CvssVector TEXT,
            Severity INTEGER NOT NULL DEFAULT 0,
            Cwe TEXT,
            Vendors TEXT NOT NULL DEFAULT '',
            Products TEXT NOT NULL DEFAULT '',
            "References" TEXT NOT NULL DEFAULT '',
            InKev INTEGER NOT NULL DEFAULT 0,
            KevDateAdded TEXT,
            KevDueDate TEXT,
            KevRansomwareUse INTEGER NOT NULL DEFAULT 0,
            KevRequiredAction TEXT,
            Epss REAL,
            EpssPercentile REAL,
            Summary TEXT,
            SummaryModel TEXT,
            IsRead INTEGER NOT NULL DEFAULT 0,
            IsPinned INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX ix_cves_published ON cves(Published DESC);
        CREATE INDEX ix_cves_kev ON cves(InKev, KevDateAdded DESC);
        CREATE INDEX ix_cves_severity ON cves(Severity);

        CREATE TABLE news (
            Id INTEGER PRIMARY KEY AUTOINCREMENT,
            Url TEXT NOT NULL UNIQUE,
            Source TEXT NOT NULL,
            Title TEXT NOT NULL,
            Published TEXT NOT NULL,
            Snippet TEXT NOT NULL DEFAULT '',
            Summary TEXT,
            Tags TEXT NOT NULL DEFAULT '',
            SummaryModel TEXT,
            IsRead INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX ix_news_published ON news(Published DESC);

        CREATE TABLE news_cve_links (
            NewsId INTEGER NOT NULL REFERENCES news(Id) ON DELETE CASCADE,
            CveId TEXT NOT NULL,
            PRIMARY KEY (NewsId, CveId)
        );
        CREATE INDEX ix_links_cve ON news_cve_links(CveId);

        CREATE TABLE watchlist (
            Id INTEGER PRIMARY KEY AUTOINCREMENT,
            Kind TEXT NOT NULL,
            Value TEXT NOT NULL COLLATE NOCASE,
            UNIQUE (Kind, Value)
        );

        CREATE TABLE briefings (
            Date TEXT PRIMARY KEY,
            Content TEXT NOT NULL,
            Model TEXT NOT NULL DEFAULT '',
            CreatedAt TEXT NOT NULL
        );

        CREATE TABLE kv (
            Key TEXT PRIMARY KEY,
            Value TEXT
        );

        CREATE VIRTUAL TABLE cve_fts USING fts5(content);
        CREATE VIRTUAL TABLE news_fts USING fts5(content);
        """,
        // v2: recommended action + fixed versions (existing rows keep NULLs; backfilled by SyncEngine).
        """
        ALTER TABLE cves ADD COLUMN RecommendedAction TEXT;
        ALTER TABLE cves ADD COLUMN RecommendedActionSource TEXT;
        ALTER TABLE cves ADD COLUMN FixedVersionsJson TEXT;
        """,
        // v3: change tracking (what changed on a CVE and why an alert fired) + hide flag on CVEs and news.
        """
        CREATE TABLE cve_changes (
            Id INTEGER PRIMARY KEY AUTOINCREMENT,
            CveId TEXT NOT NULL,
            Kind TEXT NOT NULL,
            Field TEXT NOT NULL DEFAULT '',
            OldValue TEXT,
            NewValue TEXT,
            Source TEXT NOT NULL DEFAULT '',
            ChangedAt TEXT NOT NULL,
            AlertId TEXT,
            Seen INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX ix_changes_cve ON cve_changes(CveId);
        ALTER TABLE cves ADD COLUMN IsHidden INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE news ADD COLUMN IsHidden INTEGER NOT NULL DEFAULT 0;
        """,
    ];

    public const int LatestSchemaVersion = 3;

    public async Task InitializeAsync(CancellationToken ct = default)
    {
        await using var c = Open();
        await c.ExecuteAsync("PRAGMA journal_mode=WAL;");
        await c.ExecuteAsync("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL);");
        var current = await c.ExecuteScalarAsync<long?>("SELECT MAX(version) FROM schema_version") ?? 0;
        for (var v = (int)current; v < _maxVersion; v++)
        {
            ct.ThrowIfCancellationRequested();
            await using var tx = await c.BeginTransactionAsync(ct);
            foreach (var stmt in SplitStatements(Migrations[v]))
                await c.ExecuteAsync(stmt, transaction: tx);
            await c.ExecuteAsync("INSERT INTO schema_version(version) VALUES (@v)", new { v = v + 1 }, tx);
            await tx.CommitAsync(ct);
        }
    }

    private static IEnumerable<string> SplitStatements(string script) =>
        script.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
              .Where(s => s.Length > 0);

    /// <summary>Releases pooled connections (lets tests delete the file).</summary>
    public static void ReleasePools() => SqliteConnection.ClearAllPools();
}
