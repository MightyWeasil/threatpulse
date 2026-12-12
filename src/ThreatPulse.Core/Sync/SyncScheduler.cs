using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace ThreatPulse.Core.Sync;

/// <summary>Runs the sync engine once on Start (catch-up) and then every <see cref="AppSettings.RefreshMinutes"/>.</summary>
public sealed class SyncScheduler : IDisposable
{
    private readonly ISyncRunner _runner;
    private readonly Func<AppSettings> _settings;
    private readonly TimeProvider _time;
    private readonly ILogger _log;
    private readonly object _lock = new();
    private CancellationTokenSource? _cts;
    private Task? _loop;

    public SyncScheduler(ISyncRunner runner, Func<AppSettings> settings, TimeProvider? time = null, ILogger<SyncScheduler>? logger = null)
    {
        _runner = runner;
        _settings = settings;
        _time = time ?? TimeProvider.System;
        _log = (ILogger?)logger ?? NullLogger.Instance;
    }

    public bool IsStarted { get { lock (_lock) return _cts is not null; } }

    public void Start()
    {
        lock (_lock)
        {
            if (_cts is not null) return;
            _cts = new CancellationTokenSource();
            var token = _cts.Token;
            _loop = Task.Run(() => LoopAsync(token));
        }
    }

    public void Stop()
    {
        Task? loop;
        lock (_lock)
        {
            if (_cts is null) return;
            _cts.Cancel();
            loop = _loop;
            _cts.Dispose();
            _cts = null;
            _loop = null;
        }
        try { loop?.Wait(TimeSpan.FromSeconds(5)); } catch (AggregateException) { /* cancelled */ }
    }

    /// <summary>Starts a cycle immediately (no-op result if one is already running).</summary>
    public async Task TriggerNow()
    {
        CancellationToken ct;
        lock (_lock) ct = _cts?.Token ?? CancellationToken.None;
        await RunSafeAsync(ct).ConfigureAwait(false);
    }

    private async Task LoopAsync(CancellationToken ct)
    {
        await RunSafeAsync(ct).ConfigureAwait(false);
        while (!ct.IsCancellationRequested)
        {
            var minutes = Math.Max(1, _settings().RefreshMinutes);
            using var timer = new PeriodicTimer(TimeSpan.FromMinutes(minutes), _time);
            try
            {
                while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
                {
                    await RunSafeAsync(ct).ConfigureAwait(false);
                    if (Math.Max(1, _settings().RefreshMinutes) != minutes) break; // interval changed: rebuild timer
                }
            }
            catch (OperationCanceledException) { return; }
        }
    }

    private async Task RunSafeAsync(CancellationToken ct)
    {
        try { await _runner.RunOnceAsync(ct).ConfigureAwait(false); }
        catch (OperationCanceledException) { }
        catch (Exception ex) { _log.LogError(ex, "Sync cycle failed"); }
    }

    public void Dispose() => Stop();
}
