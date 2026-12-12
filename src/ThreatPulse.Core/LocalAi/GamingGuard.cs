using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace ThreatPulse.Core.LocalAi;

/// <summary>
/// Polls IFullscreenDetector every 10 s. While a game / full-screen app is in front (and AppSettings.PauseAiWhileGaming),
/// IsBusy is true, the local engine is stopped immediately and refuses to start (EnginePausedException) until it clears.
/// </summary>
public sealed class GamingGuard : IDisposable
{
    public static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(10);

    private readonly IFullscreenDetector _detector;
    private readonly ILocalEngine _engine;
    private readonly AppSettings _settings;
    private readonly ILogger _log;
    private readonly ITimer _timer;
    private int _polling;
    private volatile bool _busy;

    public GamingGuard(IFullscreenDetector detector, ILocalEngine engine, AppSettings settings,
        TimeProvider? time = null, ILogger<GamingGuard>? logger = null)
    {
        _detector = detector; _engine = engine; _settings = settings;
        _log = (ILogger?)logger ?? NullLogger.Instance;
        _timer = (time ?? TimeProvider.System).CreateTimer(_ => _ = PollAsync(), null, TimeSpan.Zero, PollInterval);
    }

    /// <summary>True while work must be held back (detector busy AND the setting is on).</summary>
    public bool IsBusy => _busy;

    /// <summary>Raised on the polling thread when IsBusy flips.</summary>
    public event Action<bool>? BusyChanged;

    /// <summary>One poll (also called by the timer). Public so tests and the settings toggle can force a re-evaluation.</summary>
    public async Task PollAsync()
    {
        if (Interlocked.Exchange(ref _polling, 1) == 1) return;
        try
        {
            var busy = _settings.PauseAiWhileGaming && _detector.IsBusy();
            if (busy == _busy) return;
            _busy = busy;
            _log.LogInformation("Gaming guard: busy={Busy}", busy);
            _engine.SetPaused(busy);
            if (busy)
            {
                try { await _engine.StopAsync().ConfigureAwait(false); }
                catch (Exception ex) { _log.LogWarning(ex, "Stopping the engine for gaming failed"); }
            }
            try { BusyChanged?.Invoke(busy); } catch (Exception ex) { _log.LogWarning(ex, "BusyChanged handler failed"); }
        }
        catch (Exception ex) { _log.LogWarning(ex, "Gaming guard poll failed"); }
        finally { Volatile.Write(ref _polling, 0); }
    }

    public void Dispose() => _timer.Dispose();
}
