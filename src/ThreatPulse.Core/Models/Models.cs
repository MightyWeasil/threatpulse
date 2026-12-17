namespace ThreatPulse.Core.Models;

public enum Severity { None = 0, Low = 1, Medium = 2, High = 3, Critical = 4 }

public static class SeverityExtensions
{
    /// <summary>CVSS v3/v4 qualitative bands.</summary>
    public static Severity FromCvss(double? score) => score switch
    {
        null => Severity.None,
        >= 9.0 => Severity.Critical,
        >= 7.0 => Severity.High,
        >= 4.0 => Severity.Medium,
        > 0.0 => Severity.Low,
        _ => Severity.None,
    };
}

/// <summary>One CVE, merged from CVE List V5, NVD, CISA KEV and EPSS.</summary>
public sealed class CveRecord
{
    public required string CveId { get; init; }
    public DateTimeOffset Published { get; set; }
    public DateTimeOffset LastModified { get; set; }
    public string Description { get; set; } = "";
    public string? Title { get; set; }
    public double? CvssScore { get; set; }
    public string? CvssVector { get; set; }
    public Severity Severity { get; set; }
    public string? Cwe { get; set; }
    /// <summary>Comma-separated, lower-case vendor names.</summary>
    public string Vendors { get; set; } = "";
    /// <summary>Comma-separated, lower-case product names.</summary>
    public string Products { get; set; } = "";
    public string References { get; set; } = ""; // newline-separated URLs
    public bool InKev { get; set; }
    public DateOnly? KevDateAdded { get; set; }
    public DateOnly? KevDueDate { get; set; }
    public bool KevRansomwareUse { get; set; }
    public string? KevRequiredAction { get; set; }
    public double? Epss { get; set; }
    public double? EpssPercentile { get; set; }
    public string? Summary { get; set; }
    public string? SummaryModel { get; set; }
    public bool IsRead { get; set; }
    public bool IsPinned { get; set; }
    /// <summary>One line, e.g. "Install version 16.1.1 or higher" or "Install update KB5071234". Null if unknown.</summary>
    public string? RecommendedAction { get; set; }
    /// <summary>Where RecommendedAction came from: "cna", "nvd", "msrc", "kev" or "ai" (AI-extracted: show "verify").</summary>
    public string? RecommendedActionSource { get; set; }
    /// <summary>Per affected product: first fixed version and/or KB article. Stored as JSON in the database.</summary>
    public List<FixedVersion> FixedVersions { get; set; } = [];
    /// <summary>Hidden from the Live feed and Exploited now (until unhidden, or until it newly enters KEV).</summary>
    public bool IsHidden { get; set; }
}

/// <summary>Fix information for one affected product. FixedIn = first non-affected version; Kb = e.g. "KB5071234".</summary>
public sealed record FixedVersion(string Vendor, string Product, string? FixedIn, string? Kb = null, string? Note = null);

public sealed class NewsItem
{
    public long Id { get; set; }
    public required string Url { get; init; }
    public required string Source { get; init; }
    public required string Title { get; init; }
    public DateTimeOffset Published { get; set; }
    /// <summary>Feed-provided snippet (never full article text).</summary>
    public string Snippet { get; set; } = "";
    public string? Summary { get; set; }
    /// <summary>Comma-separated tags: ransomware, breach, nation-state, phishing, supply-chain, vulnerability, malware, major.</summary>
    public string Tags { get; set; } = "";
    public string? SummaryModel { get; set; }
    public bool IsRead { get; set; }
    public IReadOnlyList<string> LinkedCves { get; set; } = [];
    public bool IsHidden { get; set; }
}

public enum WatchKind { Vendor, Product, Keyword }

public sealed class WatchItem
{
    public long Id { get; set; }
    public WatchKind Kind { get; set; }
    public required string Value { get; init; }
}

public sealed class Briefing
{
    public DateOnly Date { get; init; }
    public required string Content { get; init; }
    public string Model { get; init; } = "";
    public DateTimeOffset CreatedAt { get; init; }
}

public enum AlertKind { ExploitedWatchlist, CriticalWatchlist, HighEpss, BigNews, DailyBriefing }

public sealed record Alert(AlertKind Kind, string Title, string Body, string? CveId = null, long? NewsId = null)
{
    /// <summary>What triggered this alert (empty for news/briefing alerts or brand-new CVEs).</summary>
    public IReadOnlyList<CveChange> Changes { get; init; } = [];
    /// <summary>Stable id so the inbox, toasts and the CVE page can refer to the same alert.</summary>
    public string Id { get; init; } = Guid.NewGuid().ToString("N");
}

/// <summary>Kinds of tracked CVE changes, most important first.</summary>
public enum CveChangeKind
{
    AddedToKev, RansomwareUse, Rejected, SeverityRaised, FixAvailable, RecommendedActionChanged, NewWatchlistProduct,
    EpssRose, ExploitReference, DescriptionChanged, NewReferences, RelatedNews, SeverityLowered, Other,
}

/// <summary>One recorded change to a CVE: field, old → new, where it came from and when.</summary>
public sealed record CveChange(string CveId, CveChangeKind Kind, string Field, string? OldValue, string? NewValue, string Source, DateTimeOffset ChangedAt)
{
    public long Id { get; init; }
    /// <summary>Set once the user has seen it on the CVE page.</summary>
    public bool Seen { get; init; }
    /// <summary>Id of the alert this change triggered (Alert.Id), if any.</summary>
    public string? AlertId { get; init; }
}

/// <summary>A row in the Live feed: either a CVE or a news item.</summary>
public sealed record FeedEntry(DateTimeOffset When, CveRecord? Cve, NewsItem? News)
{
    public bool IsCve => Cve is not null;
}

public sealed record FeedQuery(
    bool IncludeCves = true,
    bool IncludeNews = true,
    Severity MinSeverity = Severity.None,
    bool ExploitedOnly = false,
    string? Vendor = null,
    string? Search = null,
    DateTimeOffset? Since = null,
    int Limit = 200,
    int Offset = 0,
    /// <summary>When set, only these severities are returned (any combination); overrides MinSeverity.</summary>
    IReadOnlySet<Severity>? Severities = null,
    FeedSort Sort = FeedSort.Newest,
    /// <summary>Include hidden CVEs/news (the "Show hidden" checkbox).</summary>
    bool IncludeHidden = false);

/// <summary>Live feed ordering.</summary>
public enum FeedSort
{
    /// <summary>Newest published first (default).</summary>
    Newest,
    /// <summary>Oldest published first.</summary>
    Oldest,
    /// <summary>Most severe first (KEV first, then CVSS score), newest within a tie.</summary>
    Severity,
    /// <summary>Highest EPSS first.</summary>
    Epss,
    /// <summary>Most recently modified (re-scored, newly exploited, updated) first.</summary>
    RecentlyUpdated,
}
