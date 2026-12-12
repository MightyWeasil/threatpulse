using ThreatPulse.Core.Data;
using ThreatPulse.Core.Models;

namespace ThreatPulse.Core.Feeds;

/// <summary>CVE List V5 (github.com/CVEProject/cvelistV5): deltaLog.json + raw record files.</summary>
public interface ICveListClient
{
    /// <summary>CVE IDs added or updated after <paramref name="since"/>, per the delta log.</summary>
    Task<IReadOnlyList<string>> GetChangedSinceAsync(DateTimeOffset since, CancellationToken ct = default);
    /// <summary>Downloads and parses one CVE JSON 5 record. Returns null if not found.</summary>
    Task<CveRecord?> GetRecordAsync(string cveId, CancellationToken ct = default);
}

/// <summary>NVD CVE API 2.0. Honors 5 req/30 s (no key) or 50 req/30 s (key), ~6 s pacing.</summary>
public interface INvdClient
{
    /// <summary>All CVEs whose lastModified is within [start, end]. Window is split into ≤120-day chunks.</summary>
    Task<IReadOnlyList<CveRecord>> GetModifiedAsync(DateTimeOffset start, DateTimeOffset end, CancellationToken ct = default);
}

public interface IKevClient
{
    /// <summary>Returns (catalogVersion, entries). Callers skip work if the version is unchanged.</summary>
    Task<(string CatalogVersion, IReadOnlyList<KevEntry> Entries)> GetCatalogAsync(CancellationToken ct = default);
}

public interface IEpssClient
{
    /// <summary>Scores for up to any number of CVEs; batched 100 per request.</summary>
    Task<IReadOnlyList<EpssScore>> GetScoresAsync(IEnumerable<string> cveIds, CancellationToken ct = default);
}

public sealed record FeedSource(string Name, string Url, bool Enabled = true);

public interface IRssClient
{
    Task<IReadOnlyList<NewsItem>> FetchAsync(FeedSource source, CancellationToken ct = default);
}

public static class DefaultFeeds
{
    public static readonly IReadOnlyList<FeedSource> News =
    [
        new("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
        new("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
        new("SecurityWeek", "https://www.securityweek.com/feed/"),
        new("The Record", "https://therecord.media/feed"),
        new("Krebs on Security", "https://krebsonsecurity.com/feed/"),
        new("CISA Advisories", "https://www.cisa.gov/cybersecurity-advisories/all.xml"),
        new("Microsoft Threat Intelligence", "https://www.microsoft.com/en-us/security/blog/topic/threat-intelligence/feed/"),
    ];
}

/// <summary>Fixes for one Microsoft CVE: one entry per affected product (KB article and/or fixed build).</summary>
public sealed record MsrcCveFixes(string CveId, DateTimeOffset Released, IReadOnlyList<FixedVersion> Fixes);

/// <summary>Microsoft Security Update Guide (CVRF API v3.0, no key).</summary>
public interface IMsrcClient
{
    /// <summary>Fixes from the current and previous monthly security update documents, merged per CVE.</summary>
    Task<IReadOnlyList<MsrcCveFixes>> GetFixesAsync(CancellationToken ct = default);
}
