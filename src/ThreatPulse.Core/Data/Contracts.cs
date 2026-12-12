using ThreatPulse.Core.Models;

namespace ThreatPulse.Core.Data;

/// <summary>Owns the SQLite file and schema. One instance per app.</summary>
public interface IDatabase
{
    string Path { get; }
    Task InitializeAsync(CancellationToken ct = default);
    Microsoft.Data.Sqlite.SqliteConnection Open();
}

public interface ICveRepository
{
    Task UpsertAsync(IEnumerable<CveRecord> cves, CancellationToken ct = default);
    Task<CveRecord?> GetAsync(string cveId, CancellationToken ct = default);
    Task<IReadOnlyList<CveRecord>> GetManyAsync(IEnumerable<string> cveIds, CancellationToken ct = default);
    Task<IReadOnlyList<CveRecord>> QueryAsync(FeedQuery query, CancellationToken ct = default);
    Task<IReadOnlyList<CveRecord>> GetKevAsync(int limit = 500, CancellationToken ct = default);
    Task<IReadOnlyList<CveRecord>> GetNeedingSummaryAsync(int limit, CancellationToken ct = default);
    Task<IReadOnlyList<string>> GetRecentIdsAsync(TimeSpan window, CancellationToken ct = default);
    Task SetSummaryAsync(string cveId, string summary, string model, CancellationToken ct = default);
    Task SetKevAsync(IEnumerable<KevEntry> entries, CancellationToken ct = default);
    Task SetEpssAsync(IEnumerable<EpssScore> scores, CancellationToken ct = default);
    Task MarkReadAsync(string cveId, bool read, CancellationToken ct = default);
    Task SetPinnedAsync(string cveId, bool pinned, CancellationToken ct = default);
    Task<int> CountUnreadCriticalAsync(CancellationToken ct = default);
}

public interface INewsRepository
{
    /// <summary>Inserts items whose URL is new; returns the inserted items with Ids set.</summary>
    Task<IReadOnlyList<NewsItem>> InsertNewAsync(IEnumerable<NewsItem> items, CancellationToken ct = default);
    Task<NewsItem?> GetAsync(long id, CancellationToken ct = default);
    Task<IReadOnlyList<NewsItem>> QueryAsync(FeedQuery query, CancellationToken ct = default);
    Task<IReadOnlyList<NewsItem>> GetNeedingSummaryAsync(int limit, CancellationToken ct = default);
    Task<IReadOnlyList<NewsItem>> GetForCveAsync(string cveId, CancellationToken ct = default);
    Task SetSummaryAsync(long id, string summary, string tags, string model, IEnumerable<string> linkedCves, CancellationToken ct = default);
    Task MarkReadAsync(long id, bool read, CancellationToken ct = default);
}

public interface IWatchlistRepository
{
    Task<IReadOnlyList<WatchItem>> GetAllAsync(CancellationToken ct = default);
    Task<WatchItem> AddAsync(WatchKind kind, string value, CancellationToken ct = default);
    Task RemoveAsync(long id, CancellationToken ct = default);
}

public interface IBriefingRepository
{
    Task<Briefing?> GetAsync(DateOnly date, CancellationToken ct = default);
    Task<IReadOnlyList<Briefing>> GetRecentAsync(int count, CancellationToken ct = default);
    Task SaveAsync(Briefing briefing, CancellationToken ct = default);
}

/// <summary>Small key/value store for sync cursors and settings.</summary>
public interface IKeyValueStore
{
    Task<string?> GetAsync(string key, CancellationToken ct = default);
    Task SetAsync(string key, string? value, CancellationToken ct = default);
}

public sealed record KevEntry(string CveId, DateOnly DateAdded, DateOnly? DueDate, bool RansomwareUse, string? RequiredAction, string? VendorProject, string? Product, string? VulnerabilityName);

public sealed record EpssScore(string CveId, double Epss, double Percentile, DateOnly Date);
