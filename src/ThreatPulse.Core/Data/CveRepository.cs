using Dapper;
using Microsoft.Data.Sqlite;
using System.Text.Json;
using ThreatPulse.Core.Feeds;
using ThreatPulse.Core.Models;
using ThreatPulse.Core.Sync;

namespace ThreatPulse.Core.Data;

public sealed class CveRepository : ICveRepository
{
    private readonly IDatabase _db;
    private readonly TimeProvider _time;

    /// <summary>KEV additions older than this are catalog back-fill, not news: no change is recorded for them.</summary>
    public static readonly TimeSpan KevChangeWindow = TimeSpan.FromDays(30);

    public CveRepository(IDatabase db, TimeProvider? time = null)
    {
        DbConvert.RegisterHandlers();
        _ = _handlers.Value;
        _db = db;
        _time = time ?? TimeProvider.System;
    }

    /// <summary>Column list for reads: all columns, plus the fixed-versions JSON mapped onto CveRecord.FixedVersions.</summary>
    private const string Cols = "*, FixedVersionsJson AS FixedVersions";

    private static readonly string IncRank = ActionSources.RankSql("excluded.RecommendedActionSource");
    private static readonly string KevRank = ActionSources.Rank(ActionSources.Kev).ToString();
    private static readonly string OldRank = ActionSources.RankSql("RecommendedActionSource");

    // Merge rules (see UpsertSql): descriptive fields come from the incoming record when it has them;
    // KEV / EPSS / summary / read / pinned columns are never touched by an upsert.
    private static readonly string UpsertSql = $$"""
        INSERT INTO cves (CveId, Published, LastModified, Description, Title, CvssScore, CvssVector, Severity, Cwe,
                          Vendors, Products, "References", InKev, KevDateAdded, KevDueDate, KevRansomwareUse, KevRequiredAction,
                          Epss, EpssPercentile, Summary, SummaryModel, IsRead, IsPinned,
                          RecommendedAction, RecommendedActionSource, FixedVersionsJson)
        VALUES (@CveId, @Published, @LastModified, @Description, @Title, @CvssScore, @CvssVector, @Severity, @Cwe,
                @Vendors, @Products, @References, @InKev, @KevDateAdded, @KevDueDate, @KevRansomwareUse, @KevRequiredAction,
                @Epss, @EpssPercentile, @Summary, @SummaryModel, @IsRead, @IsPinned,
                @RecommendedAction, @RecommendedActionSource, @FixedVersionsJson)
        ON CONFLICT(CveId) DO UPDATE SET
            Published    = CASE WHEN excluded.Published > '0001-01-02' THEN excluded.Published ELSE Published END,
            LastModified = CASE WHEN excluded.LastModified > LastModified THEN excluded.LastModified ELSE LastModified END,
            Description  = CASE WHEN excluded.Description <> '' THEN excluded.Description ELSE Description END,
            Title        = COALESCE(excluded.Title, Title),
            CvssVector   = CASE WHEN excluded.CvssScore IS NOT NULL THEN excluded.CvssVector ELSE CvssVector END,
            Severity     = CASE WHEN excluded.CvssScore IS NOT NULL THEN excluded.Severity ELSE Severity END,
            CvssScore    = COALESCE(excluded.CvssScore, CvssScore),
            Cwe          = COALESCE(excluded.Cwe, Cwe),
            Vendors      = CASE WHEN excluded.Vendors <> '' THEN excluded.Vendors ELSE Vendors END,
            Products     = CASE WHEN excluded.Products <> '' THEN excluded.Products ELSE Products END,
            "References" = CASE WHEN excluded."References" <> '' THEN excluded."References" ELSE "References" END,
            -- Source priority msrc > cna > nvd > kev > ai: an incoming value only replaces one of equal or lower rank.
            FixedVersionsJson = CASE WHEN excluded.FixedVersionsJson IS NOT NULL AND {{IncRank}} >= {{OldRank}}
                                     THEN excluded.FixedVersionsJson ELSE FixedVersionsJson END,
            RecommendedActionSource = CASE WHEN excluded.RecommendedAction IS NOT NULL AND {{IncRank}} >= {{OldRank}}
                                           THEN excluded.RecommendedActionSource ELSE RecommendedActionSource END,
            RecommendedAction = CASE WHEN excluded.RecommendedAction IS NOT NULL AND {{IncRank}} >= {{OldRank}}
                                     THEN excluded.RecommendedAction ELSE RecommendedAction END
        """;

    private const string IndexSql = """
        INSERT INTO cve_fts(rowid, content)
        SELECT Id, CveId || ' ' || COALESCE(Title,'') || ' ' || Description || ' ' || Vendors || ' ' || Products || ' ' || COALESCE(Summary,'')
        FROM cves WHERE CveId = @CveId
        """;

    private static async Task ReindexAsync(SqliteConnection c, SqliteTransaction tx, string cveId)
    {
        await c.ExecuteAsync("DELETE FROM cve_fts WHERE rowid = (SELECT Id FROM cves WHERE CveId = @CveId)", new { CveId = cveId }, tx);
        await c.ExecuteAsync(IndexSql, new { CveId = cveId }, tx);
    }

    private static object Params(CveRecord r) => new
    {
        r.CveId,
        Published = DbConvert.ToDb(r.Published),
        LastModified = DbConvert.ToDb(r.LastModified),
        r.Description,
        r.Title,
        r.CvssScore,
        r.CvssVector,
        Severity = (int)r.Severity,
        r.Cwe,
        r.Vendors,
        r.Products,
        r.References,
        r.InKev,
        KevDateAdded = DbConvert.ToDb(r.KevDateAdded),
        KevDueDate = DbConvert.ToDb(r.KevDueDate),
        r.KevRansomwareUse,
        r.KevRequiredAction,
        r.Epss,
        r.EpssPercentile,
        r.Summary,
        r.SummaryModel,
        r.IsRead,
        r.IsPinned,
        r.RecommendedAction,
        RecommendedActionSource = r.RecommendedAction is null ? null : r.RecommendedActionSource,
        FixedVersionsJson = r.FixedVersions is { Count: > 0 } ? JsonSerializer.Serialize(r.FixedVersions) : null,
    };

    private static readonly Lazy<bool> _handlers = new(() =>
    {
        Dapper.SqlMapper.AddTypeHandler(new FixedVersionsHandler());
        return true;
    });

    private sealed class FixedVersionsHandler : Dapper.SqlMapper.TypeHandler<List<FixedVersion>>
    {
        public override List<FixedVersion>? Parse(object value)
        {
            try { return value is string s && s.Length > 0 ? JsonSerializer.Deserialize<List<FixedVersion>>(s) ?? [] : []; }
            catch (JsonException) { return []; }
        }
        public override void SetValue(System.Data.IDbDataParameter parameter, List<FixedVersion>? value) =>
            parameter.Value = value is { Count: > 0 } ? JsonSerializer.Serialize(value) : DBNull.Value;
    }

    public async Task UpsertAsync(IEnumerable<CveRecord> cves, CancellationToken ct = default)
    {
        var list = cves.ToList();
        if (list.Count == 0) return;
        await using var c = _db.Open();
        await using var tx = (SqliteTransaction)await c.BeginTransactionAsync(ct);
        foreach (var r in list)
        {
            ct.ThrowIfCancellationRequested();
            await c.ExecuteAsync(UpsertSql, Params(r), tx);
            await ReindexAsync(c, tx, r.CveId);
        }
        await tx.CommitAsync(ct);
    }

    private Task<CveRecord?> ReadAsync(SqliteConnection c, SqliteTransaction tx, string cveId) =>
        c.QuerySingleOrDefaultAsync<CveRecord>($"SELECT {Cols} FROM cves WHERE CveId = @cveId", new { cveId }, tx);

    public async Task<IReadOnlyList<CveChange>> UpsertTrackedAsync(IEnumerable<CveRecord> cves, string source, IReadOnlySet<string>? newThisCycle = null, CancellationToken ct = default)
    {
        var list = cves.ToList();
        var stored = new List<CveChange>();
        if (list.Count == 0) return stored;
        var now = _time.GetUtcNow();
        await using var c = _db.Open();
        await using var tx = (SqliteTransaction)await c.BeginTransactionAsync(ct);
        foreach (var r in list)
        {
            ct.ThrowIfCancellationRequested();
            var old = await ReadAsync(c, tx, r.CveId);
            await c.ExecuteAsync(UpsertSql, Params(r), tx);
            await ReindexAsync(c, tx, r.CveId);
            if (old is null || newThisCycle?.Contains(r.CveId) == true) continue;
            var merged = await ReadAsync(c, tx, r.CveId);
            if (merged is null) continue;
            var changes = ChangeDetector.Detect(old, merged, source, now);
            await ApplyChangesAsync(c, tx, old, changes, stored);
        }
        await tx.CommitAsync(ct);
        return stored;
    }

    /// <summary>Stores the changes and applies their side effects: unhide on KEV, clear a stale summary.</summary>
    private static async Task ApplyChangesAsync(SqliteConnection c, SqliteTransaction tx, CveRecord old, IReadOnlyList<CveChange> changes, List<CveChange> stored)
    {
        if (changes.Count == 0) return;
        foreach (var ch in changes)
        {
            var id = await c.ExecuteScalarAsync<long>("""
                INSERT INTO cve_changes (CveId, Kind, Field, OldValue, NewValue, Source, ChangedAt, Seen)
                VALUES (@CveId, @Kind, @Field, @OldValue, @NewValue, @Source, @At, 0);
                SELECT last_insert_rowid();
                """, new { ch.CveId, Kind = ch.Kind.ToString(), ch.Field, ch.OldValue, ch.NewValue, ch.Source, At = DbConvert.ToDb(ch.ChangedAt) }, tx);
            stored.Add(ch with { Id = id });
        }
        var cveId = changes[0].CveId;
        if (changes.Any(x => x.Kind == CveChangeKind.AddedToKev))
            await c.ExecuteAsync("UPDATE cves SET IsHidden = 0 WHERE CveId = @cveId", new { cveId }, tx);
        if (old.Summary is not null && changes.Any(x => x.Kind is CveChangeKind.AddedToKev or CveChangeKind.DescriptionChanged))
        {
            await c.ExecuteAsync("UPDATE cves SET Summary = NULL, SummaryModel = @m WHERE CveId = @cveId", new { cveId, m = SummaryUpdatedMarker }, tx);
            await ReindexAsync(c, tx, cveId);
        }
    }

    /// <summary>Set as SummaryModel (with Summary = NULL) when facts changed under an existing summary; the SummaryWorker picks these up regardless of age/severity.</summary>
    public const string SummaryUpdatedMarker = "updated";

    private static CveChange FromRow(ChangeRow r) => new(r.CveId, Enum.TryParse<CveChangeKind>(r.Kind, out var k) ? k : CveChangeKind.Other,
        r.Field, r.OldValue, r.NewValue, r.Source, DbConvert.ParseDto(r.ChangedAt)) { Id = r.Id, Seen = r.Seen != 0, AlertId = r.AlertId };

    private sealed class ChangeRow
    {
        public long Id { get; set; }
        public string CveId { get; set; } = "";
        public string Kind { get; set; } = "";
        public string Field { get; set; } = "";
        public string? OldValue { get; set; }
        public string? NewValue { get; set; }
        public string Source { get; set; } = "";
        public string ChangedAt { get; set; } = "";
        public string? AlertId { get; set; }
        public long Seen { get; set; }
    }

    public async Task<IReadOnlyList<CveChange>> GetChangesAsync(string cveId, CancellationToken ct = default)
    {
        await using var c = _db.Open();
        var rows = await c.QueryAsync<ChangeRow>("SELECT * FROM cve_changes WHERE CveId = @cveId COLLATE NOCASE ORDER BY ChangedAt DESC, Id DESC", new { cveId });
        return rows.Select(FromRow).ToList();
    }

    public async Task<IReadOnlyDictionary<string, CveChange>> GetUnseenChangesAsync(IEnumerable<string> cveIds, CancellationToken ct = default)
    {
        var ids = cveIds.Select(i => i.ToUpperInvariant()).Distinct().ToList();
        var result = new Dictionary<string, CveChange>(StringComparer.OrdinalIgnoreCase);
        if (ids.Count == 0) return result;
        await using var c = _db.Open();
        foreach (var chunk in ids.Chunk(500))
        {
            var rows = await c.QueryAsync<ChangeRow>("SELECT * FROM cve_changes WHERE Seen = 0 AND CveId IN @chunk", new { chunk });
            foreach (var g in rows.Select(FromRow).GroupBy(x => x.CveId, StringComparer.OrdinalIgnoreCase))
                result[g.Key] = g.OrderBy(x => (int)x.Kind).ThenByDescending(x => x.ChangedAt).ThenByDescending(x => x.Id).First();
        }
        return result;
    }

    public async Task MarkChangesSeenAsync(string cveId, CancellationToken ct = default)
    {
        await using var c = _db.Open();
        await c.ExecuteAsync("UPDATE cve_changes SET Seen = 1 WHERE CveId = @cveId COLLATE NOCASE AND Seen = 0", new { cveId });
    }

    public async Task<long> GetLastChangeIdAsync(CancellationToken ct = default)
    {
        await using var c = _db.Open();
        return await c.ExecuteScalarAsync<long>("SELECT COALESCE(MAX(Id), 0) FROM cve_changes");
    }

    public async Task<IReadOnlyList<CveChange>> GetChangesAfterAsync(long changeId, CancellationToken ct = default)
    {
        await using var c = _db.Open();
        var rows = await c.QueryAsync<ChangeRow>("SELECT * FROM cve_changes WHERE Id > @changeId ORDER BY Id", new { changeId });
        return rows.Select(FromRow).ToList();
    }

    public async Task SetChangeAlertIdAsync(IEnumerable<long> changeIds, string alertId, CancellationToken ct = default)
    {
        var ids = changeIds.Distinct().ToArray();
        if (ids.Length == 0) return;
        await using var c = _db.Open();
        await c.ExecuteAsync("UPDATE cve_changes SET AlertId = @alertId WHERE Id IN @ids", new { alertId, ids });
    }

    public async Task SetHiddenAsync(string cveId, bool hidden, CancellationToken ct = default)
    {
        await using var c = _db.Open();
        await c.ExecuteAsync("UPDATE cves SET IsHidden = @hidden WHERE CveId = @cveId COLLATE NOCASE", new { cveId, hidden });
    }

    public async Task<int> MarkAllReadAsync(FeedQuery q, CancellationToken ct = default)
    {
        if (!q.IncludeCves) return 0;
        var p = new DynamicParameters();
        var where = BuildWhere(q, p);
        await using var c = _db.Open();
        return await c.ExecuteAsync("UPDATE cves SET IsRead = 1 WHERE IsRead = 0 AND Id IN (SELECT Id FROM cves"
            + (where.Count > 0 ? " WHERE " + string.Join(" AND ", where) : "") + ")", p);
    }

    public async Task<CveRecord?> GetAsync(string cveId, CancellationToken ct = default)
    {
        await using var c = _db.Open();
        return await c.QuerySingleOrDefaultAsync<CveRecord>($"SELECT {Cols} FROM cves WHERE CveId = @cveId COLLATE NOCASE", new { cveId });
    }

    public async Task<IReadOnlyList<CveRecord>> GetManyAsync(IEnumerable<string> cveIds, CancellationToken ct = default)
    {
        var ids = cveIds.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var result = new List<CveRecord>(ids.Count);
        if (ids.Count == 0) return result;
        await using var c = _db.Open();
        foreach (var chunk in ids.Chunk(500))
            result.AddRange(await c.QueryAsync<CveRecord>($"SELECT {Cols} FROM cves WHERE CveId IN @chunk", new { chunk = chunk.Select(i => i.ToUpperInvariant()).ToArray() }));
        return result;
    }

    /// <summary>ORDER BY clause per sort; the last key is unique so LIMIT/OFFSET paging is stable.</summary>
    internal static string OrderBy(FeedSort sort) => sort switch
    {
        FeedSort.Oldest => "Published ASC, CveId ASC",
        FeedSort.Severity => "InKev DESC, (CvssScore IS NULL), CvssScore DESC, Published DESC, CveId DESC",
        FeedSort.Epss => "(Epss IS NULL), Epss DESC, Published DESC, CveId DESC",
        FeedSort.RecentlyUpdated => "LastModified DESC, CveId DESC",
        // Newest = latest activity: publication or the day CISA added it to KEV.
        _ => "MAX(Published, COALESCE(KevDateAdded, '')) DESC, CveId DESC",
    };

    /// <summary>Changes that bring an older CVE back into the date-windowed feed.</summary>
    private static readonly string[] RecentKinds =
    [
        nameof(CveChangeKind.AddedToKev), nameof(CveChangeKind.RansomwareUse), nameof(CveChangeKind.Rejected),
        nameof(CveChangeKind.SeverityRaised), nameof(CveChangeKind.FixAvailable), nameof(CveChangeKind.ExploitReference),
    ];

    private static List<string> BuildWhere(FeedQuery q, DynamicParameters p)
    {
        var where = new List<string>();
        if (q.Severities is { Count: > 0 } sevs)
        {
            where.Add("Severity IN @sevs");
            p.Add("sevs", sevs.Select(x => (int)x).Distinct().ToArray());
        }
        else if (q.MinSeverity > Severity.None) { where.Add("Severity >= @minSev"); p.Add("minSev", (int)q.MinSeverity); }
        if (q.ExploitedOnly) where.Add("InKev = 1");
        if (!string.IsNullOrWhiteSpace(q.Vendor))
        {
            where.Add("instr(',' || lower(Vendors) || ',', ',' || lower(@vendor) || ',') > 0");
            p.Add("vendor", q.Vendor.Trim());
        }
        if (q.Since is { } since)
        {
            // "Recent" means published, added to CISA KEV, or importantly changed in the window, so an old CVE
            // that is newly exploited (or newly fixed/raised) still shows in the 24 h / 7 day / 30 day feed.
            where.Add("(Published >= @since OR (InKev = 1 AND KevDateAdded >= @sinceDay) " +
                      "OR CveId IN (SELECT CveId FROM cve_changes WHERE ChangedAt >= @since AND Kind IN @recentKinds))");
            p.Add("since", DbConvert.ToDb(since));
            p.Add("sinceDay", since.UtcDateTime.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture));
            p.Add("recentKinds", RecentKinds);
        }
        var fts = FtsQuery.Build(q.Search);
        if (fts is not null)
        {
            where.Add("Id IN (SELECT rowid FROM cve_fts WHERE cve_fts MATCH @fts)");
            p.Add("fts", fts);
        }
        if (!q.IncludeHidden) where.Add("IsHidden = 0");
        return where;
    }

    public async Task<IReadOnlyList<CveRecord>> QueryAsync(FeedQuery q, CancellationToken ct = default)
    {
        if (!q.IncludeCves) return [];
        var p = new DynamicParameters();
        var where = BuildWhere(q, p);
        p.Add("limit", q.Limit);
        p.Add("offset", q.Offset);
        var sql = $"SELECT {Cols} FROM cves" + (where.Count > 0 ? " WHERE " + string.Join(" AND ", where) : "")
                  + " ORDER BY " + OrderBy(q.Sort) + " LIMIT @limit OFFSET @offset";
        await using var c = _db.Open();
        return (await c.QueryAsync<CveRecord>(sql, p)).AsList();
    }

    public Task<IReadOnlyList<CveRecord>> GetKevAsync(int limit = 500, CancellationToken ct = default) => GetKevAsync(limit, false, ct);

    public async Task<IReadOnlyList<CveRecord>> GetKevAsync(int limit, bool includeHidden, CancellationToken ct = default)
    {
        await using var c = _db.Open();
        return (await c.QueryAsync<CveRecord>(
            $"SELECT {Cols} FROM cves WHERE InKev = 1 {(includeHidden ? "" : "AND IsHidden = 0 ")}ORDER BY KevDateAdded DESC, CveId DESC LIMIT @limit", new { limit })).AsList();
    }

    public async Task<IReadOnlyList<CveRecord>> GetNeedingSummaryAsync(int limit, CancellationToken ct = default)
    {
        await using var c = _db.Open();
        return (await c.QueryAsync<CveRecord>(
            // Only recent, important items: KEV additions in the last 30 days, or High/Critical CVEs published in the last 3 days.
            // Older catalog entries keep their source description and get summarised on demand.
            $"SELECT {Cols} FROM cves WHERE Summary IS NULL AND Description <> '' AND IsHidden = 0 AND " +
            "((InKev = 1 AND KevDateAdded >= @kevSince) OR (Severity >= 3 AND Published >= @since) OR SummaryModel = 'updated') " +
            "ORDER BY InKev DESC, Severity DESC, Published DESC LIMIT @limit",
            new
            {
                limit,
                kevSince = DateOnly.FromDateTime(DateTime.UtcNow.AddDays(-30)).ToString("yyyy-MM-dd"),
                since = DbConvert.ToDb(DateTimeOffset.UtcNow.AddDays(-3)),
            })).AsList();
    }

    public async Task<IReadOnlyList<string>> GetRecentIdsAsync(TimeSpan window, CancellationToken ct = default)
    {
        var since = DbConvert.ToDb(DateTimeOffset.UtcNow - window);
        await using var c = _db.Open();
        return (await c.QueryAsync<string>("SELECT CveId FROM cves WHERE Published >= @since ORDER BY Published DESC", new { since })).AsList();
    }

    public async Task SetSummaryAsync(string cveId, string summary, string model, CancellationToken ct = default)
    {
        await using var c = _db.Open();
        await using var tx = (SqliteTransaction)await c.BeginTransactionAsync(ct);
        var n = await c.ExecuteAsync("UPDATE cves SET Summary=@summary, SummaryModel=@model WHERE CveId=@cveId", new { cveId, summary, model }, tx);
        if (n > 0) await ReindexAsync(c, tx, cveId);
        await tx.CommitAsync(ct);
    }

    public async Task SetKevAsync(IEnumerable<KevEntry> entries, CancellationToken ct = default)
    {
        var list = entries.ToList();
        if (list.Count == 0) return;
        await using var c = _db.Open();
        await using var tx = (SqliteTransaction)await c.BeginTransactionAsync(ct);
        var now = _time.GetUtcNow();
        var recent = DateOnly.FromDateTime((now - KevChangeWindow).UtcDateTime);
        var stored = new List<CveChange>();
        foreach (var e in list)
        {
            ct.ThrowIfCancellationRequested();
            var old = await ReadAsync(c, tx, e.CveId);
            var vendor = e.VendorProject?.Trim().ToLowerInvariant() ?? "";
            var product = e.Product?.Trim().ToLowerInvariant() ?? "";
            var added = DbConvert.ToDb(new DateTimeOffset(e.DateAdded.ToDateTime(TimeOnly.MinValue), TimeSpan.Zero));
            // Stub row for CVEs we have not seen via CVE List / NVD yet; later upserts fill the rest.
            await c.ExecuteAsync($"""
                INSERT INTO cves (CveId, Published, LastModified, Description, Title, Vendors, Products, InKev, KevDateAdded, KevDueDate, KevRansomwareUse, KevRequiredAction,
                                  RecommendedAction, RecommendedActionSource)
                VALUES (@CveId, @added, @added, @name, @name, @vendor, @product, 1, @dateAdded, @due, @ransom, @action, @kevAction, @kevSource)
                ON CONFLICT(CveId) DO UPDATE SET
                    InKev = 1, KevDateAdded = excluded.KevDateAdded, KevDueDate = excluded.KevDueDate,
                    KevRansomwareUse = excluded.KevRansomwareUse, KevRequiredAction = excluded.KevRequiredAction,
                    Vendors = CASE WHEN Vendors = '' THEN excluded.Vendors ELSE Vendors END,
                    Products = CASE WHEN Products = '' THEN excluded.Products ELSE Products END,
                    Title = COALESCE(Title, excluded.Title),
                    -- CISA's requiredAction is generic: only used when nothing better (msrc/cna/nvd) exists.
                    RecommendedActionSource = CASE WHEN excluded.RecommendedAction IS NOT NULL AND {KevRank} >= {OldRank} THEN 'kev' ELSE RecommendedActionSource END,
                    RecommendedAction = CASE WHEN excluded.RecommendedAction IS NOT NULL AND {KevRank} >= {OldRank} THEN excluded.RecommendedAction ELSE RecommendedAction END
                """, new
            {
                e.CveId,
                added,
                name = e.VulnerabilityName ?? "",
                vendor,
                product,
                dateAdded = DbConvert.ToDb(e.DateAdded),
                due = DbConvert.ToDb(e.DueDate),
                ransom = e.RansomwareUse,
                action = e.RequiredAction,
                kevAction = RecommendedActions.FromKev(e.RequiredAction),
                kevSource = RecommendedActions.FromKev(e.RequiredAction) is null ? null : ActionSources.Kev,
            }, tx);
            await ReindexAsync(c, tx, e.CveId);
            if (old is null) continue;
            var merged = await ReadAsync(c, tx, e.CveId);
            if (merged is null) continue;
            // Catalog back-fill (entries added long ago) is not news: record only recent additions.
            var changes = ChangeDetector.Detect(old, merged, "kev", now)
                .Where(x => x.Kind is CveChangeKind.AddedToKev or CveChangeKind.RansomwareUse && (x.Kind != CveChangeKind.AddedToKev || e.DateAdded >= recent)).ToList();
            await ApplyChangesAsync(c, tx, old, changes, stored);
        }
        await tx.CommitAsync(ct);
    }

    public async Task SetEpssAsync(IEnumerable<EpssScore> scores, CancellationToken ct = default)
    {
        var list = scores.ToList();
        if (list.Count == 0) return;
        await using var c = _db.Open();
        await using var tx = (SqliteTransaction)await c.BeginTransactionAsync(ct);
        var now = _time.GetUtcNow();
        var stored = new List<CveChange>();
        foreach (var s in list)
        {
            var before = await c.ExecuteScalarAsync<double?>("SELECT Epss FROM cves WHERE CveId = @CveId", new { s.CveId }, tx);
            await c.ExecuteAsync("UPDATE cves SET Epss=@Epss, EpssPercentile=@Percentile WHERE CveId=@CveId", new { s.CveId, s.Epss, s.Percentile }, tx);
            if (before is null) continue; // first score: no baseline
            var changes = ChangeDetector.Detect(new CveRecord { CveId = s.CveId, Epss = before }, new CveRecord { CveId = s.CveId, Epss = s.Epss }, "epss", now);
            await ApplyChangesAsync(c, tx, new CveRecord { CveId = s.CveId }, changes, stored);
        }
        await tx.CommitAsync(ct);
    }

    public async Task MarkReadAsync(string cveId, bool read, CancellationToken ct = default)
    {
        await using var c = _db.Open();
        await c.ExecuteAsync("UPDATE cves SET IsRead=@read WHERE CveId=@cveId", new { cveId, read });
    }

    public async Task SetPinnedAsync(string cveId, bool pinned, CancellationToken ct = default)
    {
        await using var c = _db.Open();
        await c.ExecuteAsync("UPDATE cves SET IsPinned=@pinned WHERE CveId=@cveId", new { cveId, pinned });
    }

    public async Task SetRecommendedActionAsync(string cveId, string action, string source, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(action)) return;
        source = source.ToLowerInvariant();
        await using var c = _db.Open();
        // Priority msrc > cna > nvd > kev > ai: only replaces a value of equal or lower rank (so AI only fills empty or AI-sourced actions).
        await c.ExecuteAsync($"""
            UPDATE cves SET RecommendedAction = @action, RecommendedActionSource = @source
            WHERE CveId = @cveId COLLATE NOCASE AND (RecommendedAction IS NULL OR {ActionSources.Rank(source)} >= {ActionSources.RankSql("RecommendedActionSource")})
            """, new { cveId, action = action.Trim(), source });
    }

    private static readonly string[] IgnoredVendors = ["", "n/a", "na", "unknown", "-", "*", "none"];

    public async Task<IReadOnlyList<VendorCount>> GetTopVendorsAsync(int limit, CancellationToken ct = default)
    {
        if (limit <= 0) return [];
        var since = DbConvert.ToDb(DateTimeOffset.UtcNow.AddDays(-365));
        var counts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        await using var c = _db.Open();
        // Narrow SELECT (one short column), counted in C#: ~50k rows take tens of milliseconds.
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var vendors in await c.QueryAsync<string>("SELECT Vendors FROM cves WHERE Published >= @since AND Vendors <> ''", new { since }))
        {
            seen.Clear();
            foreach (var raw in vendors.Split(','))
            {
                var v = raw.Trim();
                if (Array.IndexOf(IgnoredVendors, v.ToLowerInvariant()) >= 0 || !seen.Add(v)) continue;
                counts[v] = counts.GetValueOrDefault(v) + 1;
            }
        }
        return counts.OrderByDescending(kv => kv.Value).ThenBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase)
            .Take(limit).Select(kv => new VendorCount(kv.Key, kv.Value)).ToList();
    }

    public async Task<int> CountUnreadCriticalAsync(CancellationToken ct = default)
    {
        await using var c = _db.Open();
        return await c.ExecuteScalarAsync<int>("SELECT COUNT(*) FROM cves WHERE Severity = 4 AND IsRead = 0 AND IsHidden = 0");
    }
}
