using ThreatPulse.App.Services;
using ThreatPulse.Core;
using ThreatPulse.Core.Ai;
using ThreatPulse.Core.Data;
using ThreatPulse.Core.LocalAi;
using ThreatPulse.Core.Models;

namespace ThreatPulse.App.DesignData;

public sealed class FakeCveRepository : ICveRepository
{
    private readonly List<CveRecord> _cves;
    private readonly List<CveChange> _changes;
    private long _nextChangeId = 1;
    public FakeCveRepository(DateTimeOffset? now = null)
    {
        var t = now ?? DateTimeOffset.Now;
        _cves = SampleData.Cves(t).ToList();
        _changes = SampleData.Changes(t).Select(c => c with { Id = _nextChangeId++ }).ToList();
    }

    /// <summary>For tests: records a change (unseen unless told otherwise).</summary>
    public void AddChange(CveChange change) => _changes.Add(change with { Id = _nextChangeId++ });
    public IReadOnlyList<CveChange> AllChanges => _changes;
    public Task SetHiddenAsync(string cveId, bool hidden, CancellationToken ct = default)
    {
        var c = _cves.FirstOrDefault(x => x.CveId.Equals(cveId, StringComparison.OrdinalIgnoreCase));
        if (c is not null) c.IsHidden = hidden;
        return Task.CompletedTask;
    }
    public async Task<int> MarkAllReadAsync(FeedQuery query, CancellationToken ct = default)
    {
        var rows = await QueryAsync(query with { Limit = int.MaxValue, Offset = 0 }, ct);
        var n = 0;
        foreach (var c in rows) if (!c.IsRead) { c.IsRead = true; n++; }
        return n;
    }
    public Task<IReadOnlyList<CveChange>> GetChangesAsync(string cveId, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<CveChange>>(_changes.Where(c => c.CveId.Equals(cveId, StringComparison.OrdinalIgnoreCase)).OrderByDescending(c => c.ChangedAt).ToList());
    public Task<IReadOnlyDictionary<string, CveChange>> GetUnseenChangesAsync(IEnumerable<string> cveIds, CancellationToken ct = default)
    {
        var set = cveIds.ToHashSet(StringComparer.OrdinalIgnoreCase);
        // Most important unseen change per CVE = lowest CveChangeKind value.
        IReadOnlyDictionary<string, CveChange> r = _changes.Where(c => !c.Seen && set.Contains(c.CveId))
            .GroupBy(c => c.CveId, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.OrderBy(c => (int)c.Kind).ThenByDescending(c => c.ChangedAt).First(), StringComparer.OrdinalIgnoreCase);
        return Task.FromResult(r);
    }
    public Task MarkChangesSeenAsync(string cveId, CancellationToken ct = default)
    {
        for (var i = 0; i < _changes.Count; i++)
            if (_changes[i].CveId.Equals(cveId, StringComparison.OrdinalIgnoreCase) && !_changes[i].Seen) _changes[i] = _changes[i] with { Seen = true };
        return Task.CompletedTask;
    }

    public Task UpsertAsync(IEnumerable<CveRecord> cves, CancellationToken ct = default)
    {
        foreach (var c in cves) { _cves.RemoveAll(x => x.CveId == c.CveId); _cves.Add(c); }
        return Task.CompletedTask;
    }
    public Task<CveRecord?> GetAsync(string cveId, CancellationToken ct = default) =>
        Task.FromResult(_cves.FirstOrDefault(c => c.CveId.Equals(cveId, StringComparison.OrdinalIgnoreCase)));
    public Task<IReadOnlyList<CveRecord>> GetManyAsync(IEnumerable<string> cveIds, CancellationToken ct = default)
    {
        var set = cveIds.ToHashSet(StringComparer.OrdinalIgnoreCase);
        return Task.FromResult<IReadOnlyList<CveRecord>>(_cves.Where(c => set.Contains(c.CveId)).ToList());
    }
    public Task<IReadOnlyList<CveRecord>> QueryAsync(FeedQuery q, CancellationToken ct = default)
    {
        IEnumerable<CveRecord> r = _cves;
        if (!q.IncludeCves) r = [];
        if (!q.IncludeHidden) r = r.Where(c => !c.IsHidden);
        r = q.Severities is { } sev ? r.Where(c => sev.Contains(c.Severity)) : r.Where(c => c.Severity >= q.MinSeverity);
        if (q.ExploitedOnly) r = r.Where(c => c.InKev);
        if (!string.IsNullOrWhiteSpace(q.Vendor)) r = r.Where(c => c.Vendors.Contains(q.Vendor, StringComparison.OrdinalIgnoreCase) || c.Products.Contains(q.Vendor, StringComparison.OrdinalIgnoreCase));
        if (!string.IsNullOrWhiteSpace(q.Search)) r = r.Where(c => c.CveId.Contains(q.Search, StringComparison.OrdinalIgnoreCase) || c.Description.Contains(q.Search, StringComparison.OrdinalIgnoreCase) || (c.Title?.Contains(q.Search, StringComparison.OrdinalIgnoreCase) ?? false) || c.Vendors.Contains(q.Search, StringComparison.OrdinalIgnoreCase));
        if (q.Since is { } s) r = r.Where(c => c.Published >= s);
        r = q.Sort switch
        {
            FeedSort.Oldest => r.OrderBy(c => c.Published),
            FeedSort.Severity => r.OrderByDescending(c => c.InKev).ThenByDescending(c => c.CvssScore.HasValue).ThenByDescending(c => c.CvssScore).ThenByDescending(c => c.Published),
            FeedSort.Epss => r.OrderByDescending(c => c.Epss.HasValue).ThenByDescending(c => c.Epss).ThenByDescending(c => c.Published),
            FeedSort.RecentlyUpdated => r.OrderByDescending(c => c.LastModified),
            _ => r.OrderByDescending(c => c.Published),
        };
        return Task.FromResult<IReadOnlyList<CveRecord>>(r.Skip(q.Offset).Take(q.Limit).ToList());
    }
    public Task<IReadOnlyList<CveRecord>> GetKevAsync(int limit = 500, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<CveRecord>>(_cves.Where(c => c.InKev && !c.IsHidden).OrderByDescending(c => c.KevDateAdded).Take(limit).ToList());
    public Task<IReadOnlyList<CveRecord>> GetNeedingSummaryAsync(int limit, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<CveRecord>>(_cves.Where(c => c.Summary is null).Take(limit).ToList());
    public Task<IReadOnlyList<string>> GetRecentIdsAsync(TimeSpan window, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<string>>(_cves.Where(c => c.Published >= DateTimeOffset.Now - window).Select(c => c.CveId).ToList());
    public Task SetSummaryAsync(string cveId, string summary, string model, CancellationToken ct = default)
    {
        var c = _cves.FirstOrDefault(x => x.CveId == cveId);
        if (c is not null) { c.Summary = summary; c.SummaryModel = model; }
        return Task.CompletedTask;
    }
    public Task SetKevAsync(IEnumerable<KevEntry> entries, CancellationToken ct = default) => Task.CompletedTask;
    public Task SetEpssAsync(IEnumerable<EpssScore> scores, CancellationToken ct = default) => Task.CompletedTask;
    public Task MarkReadAsync(string cveId, bool read, CancellationToken ct = default)
    {
        var c = _cves.FirstOrDefault(x => x.CveId == cveId);
        if (c is not null) c.IsRead = read;
        return Task.CompletedTask;
    }
    public Task SetPinnedAsync(string cveId, bool pinned, CancellationToken ct = default)
    {
        var c = _cves.FirstOrDefault(x => x.CveId == cveId);
        if (c is not null) c.IsPinned = pinned;
        return Task.CompletedTask;
    }
    public Task<int> CountUnreadCriticalAsync(CancellationToken ct = default) =>
        Task.FromResult(_cves.Count(c => !c.IsRead && !c.IsHidden && c.Severity == Severity.Critical));
    public Task<IReadOnlyList<VendorCount>> GetTopVendorsAsync(int limit, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<VendorCount>>(SampleData.TopVendors.OrderByDescending(v => v.Count).Take(limit).ToList());
    public Task SetRecommendedActionAsync(string cveId, string action, string source, CancellationToken ct = default)
    {
        var c = _cves.FirstOrDefault(x => x.CveId == cveId);
        if (c is not null && (c.RecommendedActionSource is null or "ai")) { c.RecommendedAction = action; c.RecommendedActionSource = source; }
        return Task.CompletedTask;
    }
}

public sealed class FakeNewsRepository : INewsRepository
{
    private readonly List<NewsItem> _news;
    public FakeNewsRepository(DateTimeOffset? now = null) => _news = SampleData.News(now ?? DateTimeOffset.Now).ToList();

    public Task<IReadOnlyList<NewsItem>> InsertNewAsync(IEnumerable<NewsItem> items, CancellationToken ct = default)
    {
        var added = items.Where(i => _news.All(n => n.Url != i.Url)).ToList();
        _news.AddRange(added);
        return Task.FromResult<IReadOnlyList<NewsItem>>(added);
    }
    public Task<NewsItem?> GetAsync(long id, CancellationToken ct = default) => Task.FromResult(_news.FirstOrDefault(n => n.Id == id));
    public Task<IReadOnlyList<NewsItem>> QueryAsync(FeedQuery q, CancellationToken ct = default)
    {
        IEnumerable<NewsItem> r = _news;
        if (!q.IncludeHidden) r = r.Where(n => !n.IsHidden);
        if (!q.IncludeNews || q.ExploitedOnly || q.MinSeverity > Severity.None) r = [];
        if (!string.IsNullOrWhiteSpace(q.Vendor)) r = r.Where(n => n.Title.Contains(q.Vendor, StringComparison.OrdinalIgnoreCase));
        if (!string.IsNullOrWhiteSpace(q.Search)) r = r.Where(n => n.Title.Contains(q.Search, StringComparison.OrdinalIgnoreCase) || (n.Summary?.Contains(q.Search, StringComparison.OrdinalIgnoreCase) ?? false));
        if (q.Since is { } s) r = r.Where(n => n.Published >= s);
        return Task.FromResult<IReadOnlyList<NewsItem>>((q.Sort == FeedSort.Oldest ? r.OrderBy(n => n.Published) : r.OrderByDescending(n => n.Published)).Skip(q.Offset).Take(q.Limit).ToList());
    }
    public Task<IReadOnlyList<NewsItem>> GetNeedingSummaryAsync(int limit, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<NewsItem>>(_news.Where(n => n.Summary is null).Take(limit).ToList());
    public Task<IReadOnlyList<NewsItem>> GetForCveAsync(string cveId, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<NewsItem>>(_news.Where(n => n.LinkedCves.Contains(cveId, StringComparer.OrdinalIgnoreCase)).OrderByDescending(n => n.Published).ToList());
    public Task SetSummaryAsync(long id, string summary, string tags, string model, IEnumerable<string> linkedCves, CancellationToken ct = default) => Task.CompletedTask;
    public Task MarkReadAsync(long id, bool read, CancellationToken ct = default)
    {
        var n = _news.FirstOrDefault(x => x.Id == id);
        if (n is not null) n.IsRead = read;
        return Task.CompletedTask;
    }
    public Task SetHiddenAsync(long id, bool hidden, CancellationToken ct = default)
    {
        var n = _news.FirstOrDefault(x => x.Id == id);
        if (n is not null) n.IsHidden = hidden;
        return Task.CompletedTask;
    }
    public async Task<int> MarkAllReadAsync(FeedQuery query, CancellationToken ct = default)
    {
        var rows = await QueryAsync(query with { Limit = int.MaxValue, Offset = 0 }, ct);
        var count = 0;
        foreach (var n in rows) if (!n.IsRead) { n.IsRead = true; count++; }
        return count;
    }
}

public sealed class FakeWatchlistRepository : IWatchlistRepository
{
    private readonly List<WatchItem> _items =
    [
        new() { Id = 1, Kind = WatchKind.Vendor, Value = "Microsoft" },
        new() { Id = 2, Kind = WatchKind.Vendor, Value = "Fortinet" },
        new() { Id = 3, Kind = WatchKind.Product, Value = "Exchange Server" },
        new() { Id = 4, Kind = WatchKind.Keyword, Value = "ransomware" },
    ];
    private long _next = 10;
    public Task<IReadOnlyList<WatchItem>> GetAllAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<WatchItem>>(_items.ToList());
    public Task<WatchItem> AddAsync(WatchKind kind, string value, CancellationToken ct = default)
    {
        var ex = _items.FirstOrDefault(i => i.Kind == kind && i.Value.Equals(value, StringComparison.OrdinalIgnoreCase));
        if (ex is not null) return Task.FromResult(ex);
        var w = new WatchItem { Id = _next++, Kind = kind, Value = value };
        _items.Add(w);
        return Task.FromResult(w);
    }
    public Task RemoveAsync(long id, CancellationToken ct = default) { _items.RemoveAll(i => i.Id == id); return Task.CompletedTask; }
}

public sealed class FakeBriefingRepository : IBriefingRepository
{
    private readonly List<Briefing> _items;
    public FakeBriefingRepository(DateTimeOffset? now = null) => _items = SampleData.Briefings(now ?? DateTimeOffset.Now).ToList();
    public Task<Briefing?> GetAsync(DateOnly date, CancellationToken ct = default) => Task.FromResult(_items.FirstOrDefault(b => b.Date == date));
    public Task<IReadOnlyList<Briefing>> GetRecentAsync(int count, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<Briefing>>(_items.OrderByDescending(b => b.Date).Take(count).ToList());
    public Task SaveAsync(Briefing briefing, CancellationToken ct = default)
    {
        _items.RemoveAll(b => b.Date == briefing.Date); _items.Add(briefing); return Task.CompletedTask;
    }
}

public sealed class FakeBriefingGenerator : IBriefingGenerator
{
    private readonly IBriefingRepository _repo;
    public FakeBriefingGenerator(IBriefingRepository repo) => _repo = repo;
    public async Task<Briefing> GenerateAsync(DateOnly date, CancellationToken ct = default)
    {
        await Task.Delay(600, ct);
        var b = new Briefing { Date = date, Content = SampleData.BriefingMarkdown(date), Model = "Qwen3.5 2B", CreatedAt = DateTimeOffset.Now };
        await _repo.SaveAsync(b, ct);
        return b;
    }
}

public sealed class FakeSyncService : ISyncService
{
    public bool IsSyncing { get; private set; }
    public DateTimeOffset? LastSync { get; private set; } = DateTimeOffset.Now.AddMinutes(-4);
    public string? LastError => null;
    public event EventHandler? StateChanged;
    public event EventHandler? DataChanged;
    public async Task RefreshAsync(CancellationToken ct = default)
    {
        if (IsSyncing) return;
        IsSyncing = true; StateChanged?.Invoke(this, EventArgs.Empty);
        try { await Task.Delay(1200, ct); LastSync = DateTimeOffset.Now; }
        finally { IsSyncing = false; StateChanged?.Invoke(this, EventArgs.Empty); DataChanged?.Invoke(this, EventArgs.Empty); }
    }
}

public sealed class FakeSecretStore : ISecretStore
{
    private readonly Dictionary<string, string?> _v = [];
    public string? Get(string name) => _v.GetValueOrDefault(name);
    public void Set(string name, string? value) => _v[name] = value;
}

public sealed class FakeHardwareProbe : IHardwareProbe
{
    public HardwareInfo Probe(string modelsDirectory) =>
        new(16L << 30, [new GpuInfo("NVIDIA RTX 3060", 12L << 30)], 220L << 30);
}

public sealed class FakeModelCatalog : IModelCatalog
{
    private static ModelInfo M(ModelTier t, string id, string name, double gb, double ramGb, double vramGb) =>
        new(t, id, name, id + ".gguf", "https://example.invalid/" + id, (long)(gb * (1L << 30)), "", (long)(ramGb * (1L << 30)), (long)(vramGb * (1L << 30)));

    public IReadOnlyList<ModelInfo> All { get; } =
    [
        M(ModelTier.Basic, "qwen3.5-2b-q4_k_m", "Qwen3.5 2B", 1.5, 6, 0),
        M(ModelTier.Standard, "qwen3.5-4b-q4_k_m", "Qwen3.5 4B", 2.8, 8, 0),
        M(ModelTier.High, "qwen3.5-9b-q4_k_m", "Qwen3.5 9B", 5.6, 16, 8),
        M(ModelTier.Max, "qwen3.5-27b-q4_k_m", "Qwen3.5 27B", 16.5, 32, 20),
    ];
    public ModelInfo Default => All[0];
    public bool CanRun(ModelInfo m, HardwareInfo hw) => hw.TotalRamBytes >= m.MinRamBytes && hw.BestVramBytes >= m.MinVramBytes;
    public ModelInfo? Recommended(HardwareInfo hw) => All.LastOrDefault(m => CanRun(m, hw));
}

public sealed class FakeModelStore : IModelStore
{
    private readonly HashSet<string> _installed;
    private readonly double? _holdAtFraction;
    private readonly IModelCatalog _catalog;

    /// <param name="holdAtFraction">If set, downloads stall at this fraction (for screenshots).</param>
    public FakeModelStore(IModelCatalog catalog, IEnumerable<string>? installed = null, string? active = null, double? holdAtFraction = null)
    {
        _catalog = catalog;
        _installed = (installed ?? [catalog.All[0].Id]).ToHashSet();
        ActiveModel = catalog.All.FirstOrDefault(m => m.Id == (active ?? catalog.All[0].Id) && _installed.Contains(m.Id));
        _holdAtFraction = holdAtFraction;
    }
    public string ModelsDirectory { get; private set; } = Path.Combine(Path.GetTempPath(), "ThreatPulse", "models");
    /// <summary>Screenshots: a model move stalls at this fraction.</summary>
    public double? MoveHoldFraction { get; set; }
    public ModelInfo? ActiveModel { get; private set; }
    public async Task ChangeDirectoryAsync(string newDirectory, bool moveExisting, IProgress<DownloadProgress>? progress, CancellationToken ct = default)
    {
        if (moveExisting)
        {
            var total = _installed.Sum(id => _catalog.All.First(m => m.Id == id).SizeBytes);
            for (var i = 1; i <= 25; i++)
            {
                var f = i / 25.0;
                if (MoveHoldFraction is { } h && f > h)
                {
                    progress?.Report(new DownloadProgress((long)(h * total), total, 90_000_000));
                    await Task.Delay(Timeout.Infinite, ct);
                }
                progress?.Report(new DownloadProgress((long)(f * total), total, 90_000_000));
                await Task.Delay(20, ct);
            }
        }
        else
        {
            _installed.Clear();
            ActiveModel = null;
        }
        ModelsDirectory = newDirectory;
    }
    public bool IsInstalled(ModelInfo model) => _installed.Contains(model.Id);
    public string PathFor(ModelInfo model) => Path.Combine(ModelsDirectory, model.FileName);
    public void Delete(ModelInfo model) { _installed.Remove(model.Id); if (ActiveModel?.Id == model.Id) ActiveModel = null; }
    public void SetActive(ModelInfo model) => ActiveModel = model;
    public async Task DownloadAsync(ModelInfo model, IProgress<DownloadProgress>? progress, CancellationToken ct = default)
    {
        var steps = 50;
        for (var i = 1; i <= steps; i++)
        {
            var f = (double)i / steps;
            if (_holdAtFraction is { } h && f > h)
            {
                progress?.Report(new DownloadProgress((long)(h * model.SizeBytes), model.SizeBytes, 18_000_000));
                await Task.Delay(Timeout.Infinite, ct);
            }
            progress?.Report(new DownloadProgress((long)(f * model.SizeBytes), model.SizeBytes, 18_000_000));
            await Task.Delay(120, ct);
        }
        _installed.Add(model.Id);
    }
}

public sealed class FakeLocalEngine : ILocalEngine
{
    public EngineState State { get; private set; } = EngineState.Ready;
    public Uri? BaseUrl => null;
    public ModelInfo? LoadedModel { get; private set; }
    public event EventHandler<EngineState>? StateChanged;
    public Task StartAsync(ModelInfo model, CancellationToken ct = default) { LoadedModel = model; State = EngineState.Ready; StateChanged?.Invoke(this, State); return Task.CompletedTask; }
    public Task StopAsync() { LoadedModel = null; State = EngineState.Stopped; StateChanged?.Invoke(this, State); return Task.CompletedTask; }
    public Task EnsureRunningAsync(CancellationToken ct = default) => Task.CompletedTask;
    public ValueTask DisposeAsync() => ValueTask.CompletedTask;
}

public sealed class FakeSummarizer : ISummarizer
{
    public AiProviderKind Kind => AiProviderKind.Local;
    public string DisplayName => "Qwen3.5 2B (local)";
    public Task<bool> IsAvailableAsync(CancellationToken ct = default) => Task.FromResult(true);
    public Task<CveSummaryResult> SummarizeCveAsync(CveRecord cve, CancellationToken ct = default) => Task.FromResult(new CveSummaryResult("Sample summary.", DisplayName));
    public Task<NewsSummaryResult> SummarizeNewsAsync(NewsItem item, CancellationToken ct = default) => Task.FromResult(new NewsSummaryResult("Sample summary.", [], [], [], DisplayName));
    public Task<string> WriteBriefingAsync(IReadOnlyList<CveRecord> cves, IReadOnlyList<NewsItem> news, DateOnly date, CancellationToken ct = default) => Task.FromResult(SampleData.BriefingMarkdown(date));
    public async Task<string> AskAsync(CveRecord cve, IReadOnlyList<NewsItem> related, string question, CancellationToken ct = default)
    {
        await Task.Delay(500, ct);
        return $"{cve.CveId} affects {cve.Vendors} {cve.Products}. " +
               (cve.InKev ? "It is being exploited in the wild, so patch or mitigate first and review logs for signs of compromise. " : "No exploitation has been reported yet, so schedule it with your normal patch cycle. ") +
               "Check the vendor advisory for the fixed version and any workarounds.";
    }
}

public sealed class FakeSummarizerRouter : ISummarizerRouter
{
    private readonly ISummarizer _s = new FakeSummarizer();
    public ISummarizer For(AiJob job) => _s;
    public Task<T> RunAsync<T>(AiJob job, Func<ISummarizer, Task<T>> work, CancellationToken ct = default) => work(_s);
}

public sealed class NullNotifier : INotifier
{
    public void Show(Alert alert) { }
}

public sealed class NullShell : IShell
{
    public string? LastUrl { get; private set; }
    public string? LastCopied { get; private set; }
    public bool IsMainWindowActive => true;
    public Task OpenUrlAsync(string url) { LastUrl = url; return Task.CompletedTask; }
    public Task CopyTextAsync(string text) { LastCopied = text; return Task.CompletedTask; }
    public void ShowMainWindow() { }
}

public sealed class NullStartupRegistration : IStartupRegistration
{
    private bool _on;
    public bool IsSupported => true;
    public bool IsEnabled() => _on;
    public void SetEnabled(bool enabled) => _on = enabled;
}

public static class FakeAiHooks
{
    public static AiHooks Create() => new(
        async url => { await Task.Delay(150); return ["llama3.2:3b", "qwen3:4b", "mistral:7b-instruct"]; },
        async kind => { await Task.Delay(400); return (true, "Connected"); });
}
