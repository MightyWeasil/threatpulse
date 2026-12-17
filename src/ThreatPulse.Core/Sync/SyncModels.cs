using ThreatPulse.Core.Models;

namespace ThreatPulse.Core.Sync;

public sealed record SyncProgress(string Stage, int Percent);

public sealed class SyncResult
{
    public DateTimeOffset StartedAt { get; set; }
    public DateTimeOffset FinishedAt { get; set; }
    public int NewCves { get; set; }
    public int UpdatedCves { get; set; }
    public int NewKevEntries { get; set; }
    public int NewNewsCount { get; set; }
    /// <summary>"Source: message" for every source that failed during the cycle.</summary>
    public List<string> Errors { get; } = [];
    /// <summary>New or materially changed CVEs (re-read from the DB, so merged with KEV/EPSS) for AlertEngine.</summary>
    public List<CveRecord> ChangedCves { get; } = [];
    public List<NewsItem> NewNews { get; } = [];
    /// <summary>Changes recorded during this cycle (ChangeDetector), by CVE id, most important first. Input for AlertEngine.</summary>
    public Dictionary<string, IReadOnlyList<CveChange>> Changes { get; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>True when another cycle was already running and this call did nothing.</summary>
    public bool Skipped { get; set; }
    public bool HasErrors => Errors.Count > 0;
}

public interface ISyncRunner
{
    Task<SyncResult> RunOnceAsync(CancellationToken ct = default);
}

/// <summary>Cursor keys in <see cref="Data.IKeyValueStore"/>.</summary>
public static class SyncKeys
{
    public const string CveListLast = "sync.cvelist.last";
    public const string NvdLast = "sync.nvd.last";
    public const string KevVersion = "sync.kev.version";
    public const string EpssDate = "sync.epss.date";
    public const string MsrcDate = "sync.msrc.date";
    /// <summary>Set once the one-off re-derivation of fixed versions for recent High/Critical CVEs has run (schema v2 backfill).</summary>
    public const string FixBackfillDone = "sync.fixbackfill.done";
}
