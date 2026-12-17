using Dapper;
using Microsoft.Data.Sqlite;
using ThreatPulse.Core.Models;

namespace ThreatPulse.Core.Data;

public sealed class NewsRepository : INewsRepository
{
    private readonly IDatabase _db;
    private readonly TimeProvider _time;

    public NewsRepository(IDatabase db, TimeProvider? time = null)
    {
        DbConvert.RegisterHandlers();
        _db = db;
        _time = time ?? TimeProvider.System;
    }

    private sealed class Row
    {
        public long Id { get; set; }
        public string Url { get; set; } = "";
        public string Source { get; set; } = "";
        public string Title { get; set; } = "";
        public string Published { get; set; } = "";
        public string Snippet { get; set; } = "";
        public string? Summary { get; set; }
        public string Tags { get; set; } = "";
        public string? SummaryModel { get; set; }
        public bool IsRead { get; set; }
        public bool IsHidden { get; set; }
    }

    private static NewsItem Map(Row r, ILookup<long, string>? links) => new()
    {
        Id = r.Id,
        Url = r.Url,
        Source = r.Source,
        Title = r.Title,
        Published = DbConvert.ParseDto(r.Published),
        Snippet = r.Snippet,
        Summary = r.Summary,
        Tags = r.Tags,
        SummaryModel = r.SummaryModel,
        IsRead = r.IsRead,
        IsHidden = r.IsHidden,
        LinkedCves = links is null ? [] : links[r.Id].OrderBy(x => x).ToList(),
    };

    private static async Task<IReadOnlyList<NewsItem>> HydrateAsync(SqliteConnection c, IEnumerable<Row> rows)
    {
        var list = rows.ToList();
        if (list.Count == 0) return [];
        var ids = list.Select(r => r.Id).ToArray();
        var pairs = new List<(long NewsId, string CveId)>();
        foreach (var chunk in ids.Chunk(500))
            pairs.AddRange((await c.QueryAsync<(long, string)>("SELECT NewsId, CveId FROM news_cve_links WHERE NewsId IN @chunk", new { chunk })));
        var lookup = pairs.ToLookup(p => p.NewsId, p => p.CveId);
        return list.Select(r => Map(r, lookup)).ToList();
    }

    private static async Task ReindexAsync(SqliteConnection c, SqliteTransaction tx, long id)
    {
        await c.ExecuteAsync("DELETE FROM news_fts WHERE rowid = @id", new { id }, tx);
        await c.ExecuteAsync("""
            INSERT INTO news_fts(rowid, content)
            SELECT Id, Title || ' ' || Snippet || ' ' || COALESCE(Summary,'') || ' ' || Source FROM news WHERE Id = @id
            """, new { id }, tx);
    }

    public async Task<IReadOnlyList<NewsItem>> InsertNewAsync(IEnumerable<NewsItem> items, CancellationToken ct = default)
    {
        var inserted = new List<NewsItem>();
        await using var c = _db.Open();
        await using var tx = (SqliteTransaction)await c.BeginTransactionAsync(ct);
        foreach (var item in items)
        {
            ct.ThrowIfCancellationRequested();
            var n = await c.ExecuteAsync("""
                INSERT INTO news (Url, Source, Title, Published, Snippet, Summary, Tags, SummaryModel, IsRead)
                VALUES (@Url, @Source, @Title, @Published, @Snippet, @Summary, @Tags, @SummaryModel, @IsRead)
                ON CONFLICT(Url) DO NOTHING
                """, new
            {
                item.Url, item.Source, item.Title,
                Published = DbConvert.ToDb(item.Published),
                item.Snippet, item.Summary, item.Tags, item.SummaryModel, item.IsRead,
            }, tx);
            if (n == 0) continue;
            item.Id = await c.ExecuteScalarAsync<long>("SELECT last_insert_rowid()", transaction: tx);
            await ReindexAsync(c, tx, item.Id);
            inserted.Add(item);
        }
        await tx.CommitAsync(ct);
        return inserted;
    }

    public async Task<NewsItem?> GetAsync(long id, CancellationToken ct = default)
    {
        await using var c = _db.Open();
        var row = await c.QuerySingleOrDefaultAsync<Row>("SELECT * FROM news WHERE Id=@id", new { id });
        return row is null ? null : (await HydrateAsync(c, [row]))[0];
    }

    private static bool NotApplicable(FeedQuery q) =>
        !q.IncludeNews || q.ExploitedOnly || q.MinSeverity > Severity.None;

    private static List<string> BuildWhere(FeedQuery q, DynamicParameters p)
    {
        var where = new List<string>();
        if (!string.IsNullOrWhiteSpace(q.Vendor))
        {
            where.Add("(instr(lower(Title), lower(@vendor)) > 0 OR instr(lower(Snippet), lower(@vendor)) > 0)");
            p.Add("vendor", q.Vendor.Trim());
        }
        if (q.Since is { } since) { where.Add("Published >= @since"); p.Add("since", DbConvert.ToDb(since)); }
        var fts = FtsQuery.Build(q.Search);
        if (fts is not null)
        {
            where.Add("Id IN (SELECT rowid FROM news_fts WHERE news_fts MATCH @fts)");
            p.Add("fts", fts);
        }
        if (!q.IncludeHidden) where.Add("IsHidden = 0");
        return where;
    }

    public async Task<IReadOnlyList<NewsItem>> QueryAsync(FeedQuery q, CancellationToken ct = default)
    {
        // Severity / KEV filters only make sense for CVEs.
        if (NotApplicable(q)) return [];
        var p = new DynamicParameters();
        var where = BuildWhere(q, p);
        p.Add("limit", q.Limit);
        p.Add("offset", q.Offset);
        var sql = "SELECT * FROM news" + (where.Count > 0 ? " WHERE " + string.Join(" AND ", where) : "")
                  + (q.Sort == FeedSort.Oldest ? " ORDER BY Published ASC, Id ASC" : " ORDER BY Published DESC, Id DESC") + " LIMIT @limit OFFSET @offset";
        await using var c = _db.Open();
        return await HydrateAsync(c, await c.QueryAsync<Row>(sql, p));
    }

    public async Task<IReadOnlyList<NewsItem>> GetNeedingSummaryAsync(int limit, CancellationToken ct = default)
    {
        await using var c = _db.Open();
        return await HydrateAsync(c, await c.QueryAsync<Row>(
            "SELECT * FROM news WHERE Summary IS NULL ORDER BY Published DESC LIMIT @limit", new { limit }));
    }

    public async Task<IReadOnlyList<NewsItem>> GetForCveAsync(string cveId, CancellationToken ct = default)
    {
        await using var c = _db.Open();
        return await HydrateAsync(c, await c.QueryAsync<Row>("""
            SELECT n.* FROM news n JOIN news_cve_links l ON l.NewsId = n.Id
            WHERE l.CveId = @cveId COLLATE NOCASE ORDER BY n.Published DESC
            """, new { cveId }));
    }

    public async Task SetSummaryAsync(long id, string summary, string tags, string model, IEnumerable<string> linkedCves, CancellationToken ct = default)
    {
        await using var c = _db.Open();
        await using var tx = (SqliteTransaction)await c.BeginTransactionAsync(ct);
        await c.ExecuteAsync("UPDATE news SET Summary=@summary, Tags=@tags, SummaryModel=@model WHERE Id=@id", new { id, summary, tags, model }, tx);
        var previous = (await c.QueryAsync<string>("SELECT CveId FROM news_cve_links WHERE NewsId=@id", new { id }, tx)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var title = await c.ExecuteScalarAsync<string?>("SELECT Title FROM news WHERE Id=@id", new { id }, tx);
        await c.ExecuteAsync("DELETE FROM news_cve_links WHERE NewsId=@id", new { id }, tx);
        foreach (var cve in linkedCves.Select(x => x.Trim().ToUpperInvariant()).Where(x => x.Length > 0).Distinct())
        {
            await c.ExecuteAsync("INSERT OR IGNORE INTO news_cve_links(NewsId, CveId) SELECT @id, @cve WHERE EXISTS (SELECT 1 FROM news WHERE Id=@id)", new { id, cve }, tx);
            if (title is null || previous.Contains(cve)) continue;
            // A story newly linked to a CVE we already track is a recorded change ("Related news").
            await c.ExecuteAsync("""
                INSERT INTO cve_changes (CveId, Kind, Field, OldValue, NewValue, Source, ChangedAt, Seen)
                SELECT CveId, 'RelatedNews', 'Related news', NULL, @title, 'news', @at, 0 FROM cves WHERE CveId = @cve
                """, new { cve, title, at = DbConvert.ToDb(_time.GetUtcNow()) }, tx);
        }
        await ReindexAsync(c, tx, id);
        await tx.CommitAsync(ct);
    }

    public async Task MarkReadAsync(long id, bool read, CancellationToken ct = default)
    {
        await using var c = _db.Open();
        await c.ExecuteAsync("UPDATE news SET IsRead=@read WHERE Id=@id", new { id, read });
    }

    public async Task SetHiddenAsync(long id, bool hidden, CancellationToken ct = default)
    {
        await using var c = _db.Open();
        await c.ExecuteAsync("UPDATE news SET IsHidden=@hidden WHERE Id=@id", new { id, hidden });
    }

    public async Task<int> MarkAllReadAsync(FeedQuery q, CancellationToken ct = default)
    {
        if (NotApplicable(q)) return 0;
        var p = new DynamicParameters();
        var where = BuildWhere(q, p);
        await using var c = _db.Open();
        return await c.ExecuteAsync("UPDATE news SET IsRead = 1 WHERE IsRead = 0 AND Id IN (SELECT Id FROM news"
            + (where.Count > 0 ? " WHERE " + string.Join(" AND ", where) : "") + ")", p);
    }
}
