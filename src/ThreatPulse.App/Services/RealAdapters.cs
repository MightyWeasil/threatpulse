#if REAL_SERVICES
using Avalonia.Threading;
using Microsoft.Extensions.Logging;
using ThreatPulse.Core.LocalAi;
using Microsoft.Extensions.DependencyInjection;
using ThreatPulse.Core;
using ThreatPulse.Core.Ai;
using ThreatPulse.Core.Alerts;
using ThreatPulse.Core.Data;
using ThreatPulse.Core.Models;
using ThreatPulse.Core.Sync;

namespace ThreatPulse.App.Services;

/// <summary>Settings-page hooks for the real build.</summary>
public static class RealAiHooks
{
    public static AiHooks Create(IServiceProvider sp) => new(
        async url =>
        {
            var models = await sp.GetRequiredService<OllamaClient>().ListModelsAsync(string.IsNullOrWhiteSpace(url) ? null : url);
            return (IReadOnlyList<string>)models.Select(m => m.Name).ToList();
        },
        async kind =>
        {
            var summarizer = sp.GetServices<ISummarizer>().FirstOrDefault(x => x.Kind == kind);
            if (summarizer is null) return (false, $"{kind} is not available in this build.");
            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
                var (ok, message) = await summarizer.TestConnectionAsync(cts.Token);
                return (ok, message);
            }
            catch (Exception ex) { return (false, ex.Message); }
        });
}

/// <summary>Adapts BriefingService to the UI's IBriefingGenerator.</summary>
public sealed class RealBriefingGenerator(BriefingService svc) : IBriefingGenerator
{
    public Task<Briefing> GenerateAsync(DateOnly date, CancellationToken ct = default) => svc.GenerateAsync(date, ct);
}

/// <summary>
/// Bridges SyncEngine/SyncScheduler to the UI. After every completed cycle (timer or manual):
/// 1) evaluate alert rules on the cycle's new/changed items, 2) tell the UI to reload,
/// 3) work through the AI summary queue, reloading the UI as summaries land.
/// Also generates the daily briefing at AppSettings.BriefingTime.
/// </summary>
public sealed class RealSyncService : ISyncService
{
    private readonly SyncEngine _engine;
    private readonly SyncScheduler _scheduler;
    private readonly IWatchlistRepository _watch;
    private readonly IBriefingRepository _briefings;
    private readonly AlertEngine _alerts;
    private readonly EmailNotifier? _email;
    private readonly ICveRepository? _cves;
    private readonly SummaryWorker _summaries;
    private readonly BriefingService _briefing;
    private readonly INotifier _notifier;
    private readonly AppSettings _settings;
    private readonly SemaphoreSlim _summaryGate = new(1, 1);
    private int _running;
    private readonly ILogger<RealSyncService> _log;
    private const int BulkThreshold = 300;

    public RealSyncService(SyncEngine engine, SyncScheduler scheduler, IWatchlistRepository watch, IBriefingRepository briefings,
        AlertEngine alerts, SummaryWorker summaries, BriefingService briefing, INotifier notifier, AppSettings settings,
        ILogger<RealSyncService> log, EmailNotifier? email = null, ICveRepository? cves = null)
    {
        _log = log; _email = email; _cves = cves;
        _engine = engine; _scheduler = scheduler; _watch = watch; _briefings = briefings; _alerts = alerts;
        _summaries = summaries; _briefing = briefing; _notifier = notifier; _settings = settings;
        _engine.Progress += (_, p) =>
        {
            Interlocked.Exchange(ref _running, 1);
            ProgressText = p.Stage;
            Post(() => StateChanged?.Invoke(this, EventArgs.Empty));
        };
        _engine.Completed += (_, result) => _ = OnCompletedAsync(result);
        _engine.PartialDataSaved += (_, _) => Post(() => DataChanged?.Invoke(this, EventArgs.Empty));
    }

    public bool IsSyncing => Volatile.Read(ref _running) > 0;
    public DateTimeOffset? LastSync { get; private set; }
    public string? LastError { get; private set; }
    public string? ProgressText { get; private set; }
    public event EventHandler? StateChanged;
    public event EventHandler? DataChanged;

    public async Task RefreshAsync(CancellationToken ct = default)
    {
        Interlocked.Exchange(ref _running, 1);
        Post(() => StateChanged?.Invoke(this, EventArgs.Empty));
        try { await _scheduler.TriggerNow(); }
        catch (Exception ex) { LastError = ex.Message; Interlocked.Exchange(ref _running, 0); Post(() => StateChanged?.Invoke(this, EventArgs.Empty)); }
    }

    private async Task OnCompletedAsync(SyncResult result)
    {
        if (result.Skipped) return;
        LastSync = result.FinishedAt.ToLocalTime();
        LastError = result.HasErrors ? string.Join("; ", result.Errors) : null;
        _log.LogInformation("Sync finished in {Seconds:F0}s: {New} new CVEs, {Updated} updated, {Kev} new KEV, {News} news, {Errors} errors {ErrorText}",
            (result.FinishedAt - result.StartedAt).TotalSeconds, result.NewCves, result.UpdatedCves, result.NewKevEntries, result.NewNewsCount,
            result.Errors.Count, LastError ?? "");
        Interlocked.Exchange(ref _running, 0);
        ProgressText = null;

        try
        {
            if (result.ChangedCves.Count > BulkThreshold)
            {
                // First run / long offline gap: one summary instead of a flood of per-item alerts.
                var kev = result.ChangedCves.Count(c => c.InKev && c.KevDateAdded >= DateOnly.FromDateTime(DateTime.Today.AddDays(-7)));
                Post(() => _notifier.Show(new Alert(AlertKind.BigNews, "ThreatPulse is up to date",
                    $"Loaded {result.NewCves:N0} CVEs, {kev} exploited this week, and {result.NewNewsCount} news stories.")));
            }
            else
            {
                var watch = await _watch.GetAllAsync();
                var alerts = _alerts.Evaluate(result.ChangedCves, result.NewNews, watch, DateTimeOffset.Now, result.Changes);
                await LinkChangesToAlertsAsync(alerts);
                Post(() => { foreach (var a in alerts.Take(5)) _notifier.Show(a); }); // never more than 5 toasts per cycle
                if (_email is not null && alerts.Count > 0) _ = SendEmailAsync(alerts); // one mail per sync
            }
        }
        catch (Exception ex) { _log.LogWarning(ex, "Alerting failed"); }
        if (_email is { PendingCount: > 0 }) _ = _email.FlushPendingAsync(); // held by the 5-minute limit earlier

        Post(() => { StateChanged?.Invoke(this, EventArgs.Empty); DataChanged?.Invoke(this, EventArgs.Empty); });
        await RunSummariesAsync();
    }

    /// <summary>Stores each alert's id on the changes that triggered it (cve_changes.AlertId).</summary>
    private async Task LinkChangesToAlertsAsync(IReadOnlyList<Alert> alerts)
    {
        if (_cves is null) return;
        try
        {
            foreach (var a in alerts.Where(a => a.Changes.Count > 0))
                await _cves.SetChangeAlertIdAsync(a.Changes.Select(c => c.Id).Where(id => id != 0), a.Id);
        }
        catch (Exception ex) { _log.LogWarning(ex, "Could not link changes to alerts"); }
    }

    private async Task SendEmailAsync(IReadOnlyList<Alert> alerts)
    {
        try { await _email!.SendBatchAsync(alerts); }
        catch (Exception ex) { _log.LogWarning(ex, "Email alert failed"); } // EmailNotifier does not throw; this is belt and braces
    }

    /// <summary>Processes the AI queue in small batches so new summaries appear progressively.</summary>
    private async Task RunSummariesAsync()
    {
        if (!await _summaryGate.WaitAsync(0)) return; // already running
        try
        {
            for (var round = 0; round < 50; round++)
            {
                int done;
                try { done = await _summaries.ProcessPendingAsync(CancellationToken.None); }
                catch (Exception ex) { _log.LogWarning(ex, "Summaries failed"); break; }
                if (done == 0) break;
                Post(() => DataChanged?.Invoke(this, EventArgs.Empty));
            }
        }
        finally { _summaryGate.Release(); }
    }

    /// <summary>Once a day at BriefingTime (or at startup if today's is missing and the time has passed).</summary>
    public async Task RunDailyBriefingLoopAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(5));
        do
        {
            try
            {
                var now = DateTime.Now;
                var today = DateOnly.FromDateTime(now);
                if (TimeOnly.FromDateTime(now) >= _settings.BriefingTime && await _briefings.GetAsync(today, ct) is null
                    && LastSync is not null) // wait for at least one sync so there is data to brief on
                {
                    await _summaryGate.WaitAsync(ct); // don't compete with the summary queue for the local model
                    Briefing? generated;
                    try { generated = await _briefing.GenerateAsync(today, ct); }
                    finally { _summaryGate.Release(); }
                    if (_email is not null && generated is not null) _ = _email.SendBriefingAsync(today, generated.Content, ct);
                    Post(() => _notifier.Show(new Alert(AlertKind.DailyBriefing, "Your daily briefing is ready",
                        "Today's top threats, summarised. Open ThreatPulse to read it.")));
                    Post(() => DataChanged?.Invoke(this, EventArgs.Empty));
                }
            }
            catch (OperationCanceledException) { break; }
            catch (EnginePausedException) { _log.LogInformation("Briefing postponed: game or full-screen app in front"); } // expected; retried on the next tick
            catch (Exception ex) { _log.LogWarning(ex, "Briefing failed"); }
        } while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false));
    }

    private static void Post(Action a) => Dispatcher.UIThread.Post(a);
}
#endif
