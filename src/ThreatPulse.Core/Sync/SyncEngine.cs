using System.Collections.Concurrent;
using System.Globalization;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using ThreatPulse.Core.Data;
using ThreatPulse.Core.Feeds;
using ThreatPulse.Core.Models;

namespace ThreatPulse.Core.Sync;

/// <summary>Runs one sync cycle across all sources. Each source is isolated so one failure doesn't stop the rest.</summary>
public sealed class SyncEngine : ISyncRunner
{
    private const int RecordParallelism = 8;
    private const int ChunkSize = 400;
    private static readonly TimeSpan EpssWindow = TimeSpan.FromDays(30);
    public const double HighEpssThreshold = 0.5;

    private readonly ICveListClient _cveList;
    private readonly INvdClient _nvd;
    private readonly IKevClient _kev;
    private readonly IEpssClient _epss;
    private readonly IRssClient _rss;
    private readonly IMsrcClient? _msrc;
    private readonly ICveRepository _cves;
    private readonly INewsRepository _news;
    private readonly IKeyValueStore _kv;
    private readonly Func<AppSettings> _settings;
    private readonly TimeProvider _time;
    private readonly ILogger _log;
    private readonly IReadOnlyList<FeedSource> _feeds;
    /// <summary>Raised during a cycle each time a batch of records has been saved (UI can refresh early).</summary>
    public event EventHandler? PartialDataSaved;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public event EventHandler<SyncProgress>? Progress;
    public event EventHandler<SyncResult>? Completed;

    public SyncEngine(ICveListClient cveList, INvdClient nvd, IKevClient kev, IEpssClient epss, IRssClient rss,
        ICveRepository cves, INewsRepository news, IKeyValueStore kv, Func<AppSettings> settings,
        TimeProvider? time = null, ILogger<SyncEngine>? logger = null, IReadOnlyList<FeedSource>? feeds = null,
        IMsrcClient? msrc = null)
    {
        _msrc = msrc;
        _cveList = cveList; _nvd = nvd; _kev = kev; _epss = epss; _rss = rss;
        _cves = cves; _news = news; _kv = kv; _settings = settings;
        _time = time ?? TimeProvider.System;
        _log = (ILogger?)logger ?? NullLogger.Instance;
        _feeds = feeds ?? DefaultFeeds.News;
    }

    public bool IsRunning => _gate.CurrentCount == 0;

    public async Task<SyncResult> RunOnceAsync(CancellationToken ct = default)
    {
        if (!await _gate.WaitAsync(0, ct).ConfigureAwait(false))
            return new SyncResult { StartedAt = _time.GetUtcNow(), FinishedAt = _time.GetUtcNow(), Skipped = true };
        try
        {
            var result = new SyncResult { StartedAt = _time.GetUtcNow() };
            var settings = _settings();
            var run = new Run(this, result, settings, result.StartedAt);
            await run.ExecuteAsync(ct).ConfigureAwait(false);
            result.FinishedAt = _time.GetUtcNow();
            Report("Done", 100);
            Completed?.Invoke(this, result);
            return result;
        }
        finally { _gate.Release(); }
    }

    private void Report(string stage, int percent) => Progress?.Invoke(this, new SyncProgress(stage, percent));

    private sealed class Run(SyncEngine e, SyncResult result, AppSettings settings, DateTimeOffset now)
    {
        private readonly HashSet<string> _newIds = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _changedIds = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _kevNewIds = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _epssAlertIds = new(StringComparer.OrdinalIgnoreCase);
        private DateTimeOffset BackfillStart => now - TimeSpan.FromDays(Math.Max(1, settings.BackfillDays));

        private DateTimeOffset _startCursor;
        private long _startChangeId;

        public async Task ExecuteAsync(CancellationToken ct)
        {
            _startChangeId = await e._cves.GetLastChangeIdAsync(ct);
            _startCursor = await Cursor(SyncKeys.CveListLast);
            await Isolated("CVE List", 0, "Fetching CVE List changes", CveListAsync, ct);
            await Isolated("NVD", 25, "Fetching NVD updates", NvdAsync, ct);
            await Isolated("Fix backfill", 45, "Looking up fixed versions", FixBackfillAsync, ct);
            await Isolated("MSRC", 48, "Fetching Microsoft security updates", MsrcAsync, ct);
            await Isolated("CISA KEV", 50, "Checking CISA KEV", KevAsync, ct);
            await Isolated("EPSS", 65, "Updating EPSS scores", EpssAsync, ct);
            await Isolated("News", 80, "Fetching news feeds", NewsAsync, ct);
            ct.ThrowIfCancellationRequested();

            result.NewCves = _newIds.Count;
            result.UpdatedCves = _changedIds.Count - _newIds.Count;
            result.NewKevEntries = _kevNewIds.Count;
            foreach (var g in (await e._cves.GetChangesAfterAsync(_startChangeId, ct)).GroupBy(c => c.CveId, StringComparer.OrdinalIgnoreCase))
                result.Changes[g.Key] = g.OrderBy(c => (int)c.Kind).ThenBy(c => c.Id).ToList();
            var alertIds = _changedIds.Concat(_kevNewIds).Concat(_epssAlertIds).Concat(result.Changes.Keys).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (alertIds.Count > 0)
                result.ChangedCves.AddRange(await e._cves.GetManyAsync(alertIds, ct));
        }

        private async Task Isolated(string name, int pct, string stage, Func<CancellationToken, Task> step, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            e.Report(stage, pct);
            try { await step(ct); }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception ex)
            {
                e._log.LogWarning(ex, "{Source} sync failed", name);
                result.Errors.Add($"{name}: {ex.Message}");
            }
        }

        private async Task<DateTimeOffset> Cursor(string key)
        {
            var s = await e._kv.GetAsync(key);
            return s is not null && DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var d) ? d : BackfillStart;
        }

        private Task SetCursor(string key, DateTimeOffset when, CancellationToken ct) =>
            e._kv.SetAsync(key, when.ToUniversalTime().ToString("o", CultureInfo.InvariantCulture), ct);

        private static bool Materially(CveRecord old, CveRecord inc) =>
            (inc.Description.Length > 0 && inc.Description != old.Description)
            || (inc.CvssScore is not null && inc.CvssScore != old.CvssScore)
            || (inc.CvssVector is not null && inc.CvssVector != old.CvssVector)
            || (inc.Vendors.Length > 0 && inc.Vendors != old.Vendors)
            || (inc.Products.Length > 0 && inc.Products != old.Products)
            || (inc.Cwe is not null && inc.Cwe != old.Cwe);

        /// <summary>Upserts and tracks which records are new / materially changed.</summary>
        private async Task UpsertTrackedAsync(IReadOnlyList<CveRecord> records, string source, CancellationToken ct)
        {
            if (records.Count == 0) return;
            var existing = (await e._cves.GetManyAsync(records.Select(r => r.CveId), ct))
                .ToDictionary(r => r.CveId, StringComparer.OrdinalIgnoreCase);
            foreach (var r in records)
            {
                if (!existing.TryGetValue(r.CveId, out var old)) { _newIds.Add(r.CveId); _changedIds.Add(r.CveId); }
                else if (Materially(old, r)) _changedIds.Add(r.CveId);
            }
            await e._cves.UpsertTrackedAsync(records, source, _newIds, ct);
        }

        private async Task CveListAsync(CancellationToken ct)
        {
            var since = await Cursor(SyncKeys.CveListLast);
            var ids = await e._cveList.GetChangedSinceAsync(since, ct);
            var failures = 0;
            var done = 0;
            // Fetch and save in chunks (newest first) so the UI can show records while a long first sync runs.
            foreach (var chunk in ids.Chunk(ChunkSize))
            {
                var fetched = new ConcurrentBag<CveRecord>();
                await Parallel.ForEachAsync(chunk, new ParallelOptions { MaxDegreeOfParallelism = RecordParallelism, CancellationToken = ct }, async (id, token) =>
                {
                    try
                    {
                        var rec = await e._cveList.GetRecordAsync(id, token);
                        if (rec is not null) fetched.Add(rec);
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        Interlocked.Increment(ref failures);
                        e._log.LogDebug(ex, "Failed to fetch {Id}", id);
                    }
                    var n = Interlocked.Increment(ref done);
                    if (n % 50 == 0) e.Report($"Fetching CVE records ({n:N0} of {ids.Count:N0})", 5 + 20 * n / Math.Max(1, ids.Count));
                });
                await UpsertTrackedAsync(fetched.ToList(), "cve-list", ct);
                e.PartialDataSaved?.Invoke(e, EventArgs.Empty);
            }
            if (failures > 0)
                result.Errors.Add($"CVE List: {failures} of {ids.Count} records failed to download (will retry next cycle)");
            else
                await SetCursor(SyncKeys.CveListLast, now, ct);
        }

        private async Task NvdAsync(CancellationToken ct)
        {
            var since = await Cursor(SyncKeys.NvdLast);
            if (since >= now) return;
            var records = await e._nvd.GetModifiedAsync(since, now, ct);
            await UpsertTrackedAsync(records, "nvd", ct);
            await SetCursor(SyncKeys.NvdLast, now, ct);
        }

        private const int BackfillMax = 2000;

        /// <summary>
        /// After the v2 migration, existing rows have no fixed versions: re-fetch the CVE JSON 5 record of High/Critical CVEs
        /// published in the last 30 days (once; at most 2000 per cycle, 8 in parallel).
        /// </summary>
        private async Task FixBackfillAsync(CancellationToken ct)
        {
            if (await e._kv.GetAsync(SyncKeys.FixBackfillDone, ct) is not null) return;
            var candidates = await e._cves.QueryAsync(new FeedQuery(IncludeNews: false, Severities: new HashSet<Severity> { Severity.High, Severity.Critical },
                Since: now - TimeSpan.FromDays(30), Limit: BackfillMax), ct);
            var ids = candidates.Where(c => c.FixedVersions.Count == 0 && ActionSources.Rank(c.RecommendedActionSource) < ActionSources.Rank(ActionSources.Cna))
                .Select(c => c.CveId).ToList();
            var failures = 0;
            var fetched = new ConcurrentBag<CveRecord>();
            await Parallel.ForEachAsync(ids, new ParallelOptions { MaxDegreeOfParallelism = RecordParallelism, CancellationToken = ct }, async (id, token) =>
            {
                try
                {
                    var rec = await e._cveList.GetRecordAsync(id, token);
                    if (rec is { FixedVersions.Count: > 0 }) fetched.Add(rec);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    Interlocked.Increment(ref failures);
                    e._log.LogDebug(ex, "Backfill fetch failed for {Id}", id);
                }
            });
            // Plain upsert (not UpsertTracked): refreshing fix data must not raise "changed CVE" alerts.
            if (!fetched.IsEmpty) await e._cves.UpsertAsync(fetched.ToList(), ct);
            if (failures > 0) result.Errors.Add($"Fix backfill: {failures} of {ids.Count} records failed (will retry next cycle)");
            else await e._kv.SetAsync(SyncKeys.FixBackfillDone, now.ToString("o", CultureInfo.InvariantCulture), ct);
        }

        /// <summary>Microsoft KB articles / fixed builds, once per day, merged only into CVEs that already exist locally.</summary>
        private async Task MsrcAsync(CancellationToken ct)
        {
            if (e._msrc is null) return;
            var today = DateOnly.FromDateTime(now.UtcDateTime).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            if (await e._kv.GetAsync(SyncKeys.MsrcDate, ct) == today) return;
            var fixes = await e._msrc.GetFixesAsync(ct);
            var existing = (await e._cves.GetManyAsync(fixes.Select(f => f.CveId), ct)).Select(r => r.CveId).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var stubs = new List<CveRecord>();
            foreach (var f in fixes)
            {
                if (!existing.Contains(f.CveId)) continue; // never create CVE rows from MSRC
                var stub = new CveRecord { CveId = f.CveId, FixedVersions = [.. f.Fixes] }; // other fields empty: the upsert keeps stored values
                stub.RecommendedAction = RecommendedActions.Build(stub.FixedVersions, f.Released);
                if (stub.RecommendedAction is not null) stub.RecommendedActionSource = ActionSources.Msrc;
                else continue;
                stubs.Add(stub);
            }
            if (stubs.Count > 0) await e._cves.UpsertTrackedAsync(stubs, "msrc", _newIds, ct);
            await e._kv.SetAsync(SyncKeys.MsrcDate, today, ct);
        }

        private async Task KevAsync(CancellationToken ct)
        {
            var (version, entries) = await e._kev.GetCatalogAsync(ct);
            var previous = await e._kv.GetAsync(SyncKeys.KevVersion, ct);
            if (previous is not null && previous == version) return;

            var existing = (await e._cves.GetManyAsync(entries.Select(x => x.CveId), ct))
                .ToDictionary(r => r.CveId, StringComparer.OrdinalIgnoreCase);
            var cutoff = DateOnly.FromDateTime((previous is null ? BackfillStart : _startCursor).UtcDateTime.AddDays(-1));
            foreach (var k in entries)
            {
                var wasKev = existing.TryGetValue(k.CveId, out var rec) && rec.InKev;
                if (!wasKev && k.DateAdded >= cutoff) _kevNewIds.Add(k.CveId);
            }
            await e._cves.SetKevAsync(entries, ct);
            await e._kv.SetAsync(SyncKeys.KevVersion, version, ct);
        }

        private async Task EpssAsync(CancellationToken ct)
        {
            var today = DateOnly.FromDateTime(now.UtcDateTime).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            if (await e._kv.GetAsync(SyncKeys.EpssDate, ct) == today) return;
            var ids = await e._cves.GetRecentIdsAsync(EpssWindow, ct);
            if (ids.Count > 0)
            {
                var before = (await e._cves.GetManyAsync(ids, ct)).ToDictionary(r => r.CveId, r => r.Epss ?? 0, StringComparer.OrdinalIgnoreCase);
                var scores = await e._epss.GetScoresAsync(ids, ct);
                await e._cves.SetEpssAsync(scores, ct);
                foreach (var s in scores)
                    if (s.Epss >= HighEpssThreshold && before.GetValueOrDefault(s.CveId) < HighEpssThreshold)
                        _epssAlertIds.Add(s.CveId);
            }
            await e._kv.SetAsync(SyncKeys.EpssDate, today, ct);
        }

        private async Task NewsAsync(CancellationToken ct)
        {
            var all = e._feeds.ToList();
            foreach (var cf in settings.CustomFeeds)
                if (!string.IsNullOrWhiteSpace(cf.Url) && !all.Any(f => string.Equals(f.Name, cf.Name, StringComparison.OrdinalIgnoreCase) || string.Equals(f.Url, cf.Url, StringComparison.OrdinalIgnoreCase)))
                    all.Add(new FeedSource(cf.Name, cf.Url));
            var sources = all.Where(f => f.Enabled && !settings.DisabledFeeds.Contains(f.Name, StringComparer.OrdinalIgnoreCase)).ToList();
            var errors = new ConcurrentBag<string>();
            var inserted = new ConcurrentBag<NewsItem>();
            await Parallel.ForEachAsync(sources, new ParallelOptions { MaxDegreeOfParallelism = 4, CancellationToken = ct }, async (src, token) =>
            {
                try
                {
                    var items = await e._rss.FetchAsync(src, token);
                    foreach (var n in await e._news.InsertNewAsync(items, token)) inserted.Add(n);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    e._log.LogWarning(ex, "Feed {Feed} failed", src.Name);
                    errors.Add($"{src.Name}: {ex.Message}");
                }
            });
            result.NewNews.AddRange(inserted.OrderByDescending(n => n.Published));
            result.NewNewsCount = result.NewNews.Count;
            foreach (var err in errors.OrderBy(x => x)) result.Errors.Add(err);
        }
    }
}
