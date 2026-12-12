#if REAL_SERVICES
using Avalonia.Threading;
using ThreatPulse.Core;
using ThreatPulse.Core.Alerts;
using ThreatPulse.Core.Data;
using ThreatPulse.Core.Ai;
using ThreatPulse.Core.Models;
using ThreatPulse.Core.Sync;

namespace ThreatPulse.App.Services;

/// <summary>Adapts BriefingService to the UI's IBriefingGenerator.</summary>
public sealed class RealBriefingGenerator(BriefingService svc) : IBriefingGenerator
{
    public Task<Briefing> GenerateAsync(DateOnly date, CancellationToken ct = default) => svc.GenerateAsync(date, ct);
}

/// <summary>
/// Adapts SyncEngine to ISyncService and runs alert evaluation after each sync.
/// New/changed CVEs are found by id window so it does not depend on SyncResult internals.
/// </summary>
public sealed class RealSyncService : ISyncService
{
    private readonly SyncEngine _engine;
    private readonly ICveRepository _cves;
    private readonly INewsRepository _news;
    private readonly IWatchlistRepository _watch;
    private readonly AlertEngine _alerts;
    private readonly INotifier _notifier;
    private int _running;

    public RealSyncService(SyncEngine engine, ICveRepository cves, INewsRepository news, IWatchlistRepository watch, AlertEngine alerts, INotifier notifier)
    {
        _engine = engine; _cves = cves; _news = news; _watch = watch; _alerts = alerts; _notifier = notifier;
        _engine.Completed += (_, _) => Dispatcher.UIThread.Post(() => _ = OnCompletedAsync());
    }

    public bool IsSyncing => _running > 0;
    public DateTimeOffset? LastSync { get; private set; }
    public string? LastError { get; private set; }
    public event EventHandler? StateChanged;
    public event EventHandler? DataChanged;

    public async Task RefreshAsync(CancellationToken ct = default)
    {
        if (Interlocked.Increment(ref _running) > 1) { Interlocked.Decrement(ref _running); return; }
        Dispatcher.UIThread.Post(() => StateChanged?.Invoke(this, EventArgs.Empty));
        try { await _engine.RunOnceAsync(ct); LastError = null; }
        catch (Exception ex) { LastError = ex.Message; }
        finally
        {
            LastSync = DateTimeOffset.Now;
            Interlocked.Decrement(ref _running);
            Dispatcher.UIThread.Post(() => StateChanged?.Invoke(this, EventArgs.Empty));
        }
    }

    private async Task OnCompletedAsync()
    {
        LastSync = DateTimeOffset.Now;
        try
        {
            var ids = await _cves.GetRecentIdsAsync(TimeSpan.FromMinutes(20));
            var changed = await _cves.GetManyAsync(ids);
            var news = await _news.QueryAsync(new FeedQuery(IncludeCves: false, Since: DateTimeOffset.Now.AddMinutes(-20), Limit: 50));
            var watch = await _watch.GetAllAsync();
            foreach (var a in _alerts.Evaluate(changed, news, watch, DateTimeOffset.Now)) _notifier.Show(a);
        }
        catch (Exception) { /* alerting is best-effort */ }
        DataChanged?.Invoke(this, EventArgs.Empty);
        StateChanged?.Invoke(this, EventArgs.Empty);
    }
}
#endif
