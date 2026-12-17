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
    /// <summary>Most frequent vendors in the database (for watchlist suggestions), most common first.</summary>
    Task<IReadOnlyList<VendorCount>> GetTopVendorsAsync(int limit, CancellationToken ct = default)
        => Task.FromResult<IReadOnlyList<VendorCount>>([]);
    /// <summary>Saves a recommended action (used by the AI fallback). Never overwrites a non-AI source.</summary>
    Task SetRecommendedActionAsync(string cveId, string action, string source, CancellationToken ct = default) => Task.CompletedTask;
    Task SetHiddenAsync(string cveId, bool hidden, CancellationToken ct = default) => Task.CompletedTask;
    /// <summary>Marks every CVE matching the query as read; returns how many changed.</summary>
    Task<int> MarkAllReadAsync(FeedQuery query, CancellationToken ct = default) => Task.FromResult(0);
    /// <summary>Recorded changes for one CVE, newest first.</summary>
    Task<IReadOnlyList<CveChange>> GetChangesAsync(string cveId, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<CveChange>>([]);
    /// <summary>CVE ids with unseen changes (for the "Updated" tag), with the most important unseen change each.</summary>
    Task<IReadOnlyDictionary<string, CveChange>> GetUnseenChangesAsync(IEnumerable<string> cveIds, CancellationToken ct = default)
        => Task.FromResult<IReadOnlyDictionary<string, CveChange>>(new Dictionary<string, CveChange>());
    Task MarkChangesSeenAsync(string cveId, CancellationToken ct = default) => Task.CompletedTask;
    /// <summary>
    /// Like UpsertAsync, but compares each stored CVE with its merged result and records the changes (ChangeDetector) in the same
    /// transaction. Returns the stored changes (Ids set). New CVEs produce none. A CVE whose description changed loses its summary
    /// (SummaryModel = "updated") so the SummaryWorker redoes it. CVEs in <paramref name="newThisCycle"/> (first seen in the running sync)
    /// are enrichment of a brand-new CVE, not changes: nothing is recorded for them.
    /// </summary>
    Task<IReadOnlyList<CveChange>> UpsertTrackedAsync(IEnumerable<CveRecord> cves, string source, IReadOnlySet<string>? newThisCycle = null, CancellationToken ct = default)
        => UpsertAsync(cves, ct).ContinueWith(_ => (IReadOnlyList<CveChange>)[], ct);
    /// <summary>Highest stored change Id (0 if none); pair with GetChangesAfterAsync to collect what one sync cycle recorded.</summary>
    Task<long> GetLastChangeIdAsync(CancellationToken ct = default) => Task.FromResult(0L);
    Task<IReadOnlyList<CveChange>> GetChangesAfterAsync(long changeId, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<CveChange>>([]);
    /// <summary>Links stored changes to the alert they triggered (cve_changes.AlertId).</summary>
    Task SetChangeAlertIdAsync(IEnumerable<long> changeIds, string alertId, CancellationToken ct = default) => Task.CompletedTask;
    /// <summary>KEV list; hidden CVEs only when includeHidden.</summary>
    Task<IReadOnlyList<CveRecord>> GetKevAsync(int limit, bool includeHidden, CancellationToken ct = default) => GetKevAsync(limit, ct);
}

public sealed record VendorCount(string Vendor, int Count);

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
    Task SetHiddenAsync(long id, bool hidden, CancellationToken ct = default) => Task.CompletedTask;
    Task<int> MarkAllReadAsync(FeedQuery query, CancellationToken ct = default) => Task.FromResult(0);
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
