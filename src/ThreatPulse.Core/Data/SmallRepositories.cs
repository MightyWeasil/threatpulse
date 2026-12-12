using Dapper;
using ThreatPulse.Core.Models;

namespace ThreatPulse.Core.Data;

public sealed class WatchlistRepository : IWatchlistRepository
{
    private readonly IDatabase _db;
    public WatchlistRepository(IDatabase db) { DbConvert.RegisterHandlers(); _db = db; }

    private sealed record Row(long Id, string Kind, string Value);
    private static WatchItem Map(Row r) => new() { Id = r.Id, Kind = Enum.Parse<WatchKind>(r.Kind), Value = r.Value };

    public async Task<IReadOnlyList<WatchItem>> GetAllAsync(CancellationToken ct = default)
    {
        await using var c = _db.Open();
        return (await c.QueryAsync<Row>("SELECT Id, Kind, Value FROM watchlist ORDER BY Kind, Value")).Select(Map).ToList();
    }

    public async Task<WatchItem> AddAsync(WatchKind kind, string value, CancellationToken ct = default)
    {
        value = value.Trim();
        await using var c = _db.Open();
        await c.ExecuteAsync("INSERT OR IGNORE INTO watchlist(Kind, Value) VALUES (@kind, @value)", new { kind = kind.ToString(), value });
        var row = await c.QuerySingleAsync<Row>("SELECT Id, Kind, Value FROM watchlist WHERE Kind=@kind AND Value=@value", new { kind = kind.ToString(), value });
        return Map(row);
    }

    public async Task RemoveAsync(long id, CancellationToken ct = default)
    {
        await using var c = _db.Open();
        await c.ExecuteAsync("DELETE FROM watchlist WHERE Id=@id", new { id });
    }
}

public sealed class BriefingRepository : IBriefingRepository
{
    private readonly IDatabase _db;
    public BriefingRepository(IDatabase db) { DbConvert.RegisterHandlers(); _db = db; }

    private sealed record Row(string Date, string Content, string Model, string CreatedAt);
    private static Briefing Map(Row r) => new()
    {
        Date = DbConvert.ParseDate(r.Date),
        Content = r.Content,
        Model = r.Model,
        CreatedAt = DbConvert.ParseDto(r.CreatedAt),
    };

    public async Task<Briefing?> GetAsync(DateOnly date, CancellationToken ct = default)
    {
        await using var c = _db.Open();
        var row = await c.QuerySingleOrDefaultAsync<Row>("SELECT Date, Content, Model, CreatedAt FROM briefings WHERE Date=@d", new { d = DbConvert.ToDb(date) });
        return row is null ? null : Map(row);
    }

    public async Task<IReadOnlyList<Briefing>> GetRecentAsync(int count, CancellationToken ct = default)
    {
        await using var c = _db.Open();
        return (await c.QueryAsync<Row>("SELECT Date, Content, Model, CreatedAt FROM briefings ORDER BY Date DESC LIMIT @count", new { count })).Select(Map).ToList();
    }

    public async Task SaveAsync(Briefing b, CancellationToken ct = default)
    {
        await using var c = _db.Open();
        await c.ExecuteAsync("""
            INSERT INTO briefings(Date, Content, Model, CreatedAt) VALUES (@d, @content, @model, @created)
            ON CONFLICT(Date) DO UPDATE SET Content=excluded.Content, Model=excluded.Model, CreatedAt=excluded.CreatedAt
            """, new { d = DbConvert.ToDb(b.Date), content = b.Content, model = b.Model, created = DbConvert.ToDb(b.CreatedAt == default ? DateTimeOffset.UtcNow : b.CreatedAt) });
    }
}

public sealed class KeyValueStore : IKeyValueStore
{
    private readonly IDatabase _db;
    public KeyValueStore(IDatabase db) { DbConvert.RegisterHandlers(); _db = db; }

    public async Task<string?> GetAsync(string key, CancellationToken ct = default)
    {
        await using var c = _db.Open();
        return await c.QuerySingleOrDefaultAsync<string?>("SELECT Value FROM kv WHERE Key=@key", new { key });
    }

    public async Task SetAsync(string key, string? value, CancellationToken ct = default)
    {
        await using var c = _db.Open();
        if (value is null)
            await c.ExecuteAsync("DELETE FROM kv WHERE Key=@key", new { key });
        else
            await c.ExecuteAsync("INSERT INTO kv(Key, Value) VALUES (@key, @value) ON CONFLICT(Key) DO UPDATE SET Value=excluded.Value", new { key, value });
    }
}
