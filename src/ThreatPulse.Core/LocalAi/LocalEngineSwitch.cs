using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace ThreatPulse.Core.LocalAi;

/// <summary>
/// The single ILocalEngine the app registers. Delegates to the bundled engine, the user's own llama.cpp engine or the
/// external (Ollama / URL) engine according to AppSettings.LocalEngineMode. When the mode changes, the previous engine is stopped
/// on the next call (or call <see cref="ApplyModeAsync"/> right after saving settings).
/// </summary>
public sealed class LocalEngineSwitch : ILocalEngine
{
    private readonly AppSettings _settings;
    private readonly ILocalEngine _bundled, _own, _external;
    private readonly ILogger _log;
    private readonly object _lock = new();
    private ILocalEngine _active;
    private bool _paused;

    public LocalEngineSwitch(AppSettings settings, ILocalEngine bundled, ILocalEngine ownLlamaCpp, ILocalEngine external, ILogger<LocalEngineSwitch>? logger = null)
    {
        _settings = settings; _bundled = bundled; _own = ownLlamaCpp; _external = external;
        _log = (ILogger?)logger ?? NullLogger.Instance;
        _active = Pick();
        foreach (var e in new[] { bundled, ownLlamaCpp, external })
        {
            var captured = e;
            e.StateChanged += (_, s) => { if (ReferenceEquals(captured, _active)) StateChanged?.Invoke(this, s); };
        }
    }

    private ILocalEngine Pick() => _settings.LocalEngineMode switch
    {
        LocalEngineMode.OwnLlamaCpp => _own,
        LocalEngineMode.Ollama or LocalEngineMode.ExternalUrl => _external,
        _ => _bundled,
    };

    private ILocalEngine Current => _active; // changes only in ApplyModeAsync

    /// <summary>Stops the previous engine if the mode changed. Returns the engine now in use.</summary>
    public async Task<ILocalEngine> ApplyModeAsync()
    {
        ILocalEngine? old = null;
        var next = Pick();
        lock (_lock)
        {
            if (!ReferenceEquals(next, _active)) { old = _active; _active = next; next.SetPaused(_paused); }
        }
        if (old is not null)
        {
            _log.LogInformation("Local AI mode changed to {Mode}; stopping the previous engine", _settings.LocalEngineMode);
            try { await old.StopAsync().ConfigureAwait(false); } catch (Exception ex) { _log.LogWarning(ex, "Stopping the previous engine failed"); }
            StateChanged?.Invoke(this, _active.State);
        }
        else if (_settings.LocalEngineMode is LocalEngineMode.Ollama or LocalEngineMode.ExternalUrl && ReferenceEquals(_active, _external))
        {
            // Ollama <-> ExternalUrl share one engine: it re-reads the settings on the next EnsureRunning.
        }
        return _active;
    }

    public EngineState State => Current.State;
    public Uri? BaseUrl => Current.BaseUrl;
    public string? ApiKey => Current.ApiKey;
    public ModelInfo? LoadedModel => Current.LoadedModel;
    public string? ModelName => Current.ModelName;
    public bool IsOllama => Current.IsOllama;
    public event EventHandler<EngineState>? StateChanged;

    public void Touch() => Current.Touch();
    public IDisposable BeginRequest() => Current.BeginRequest();
    public void QueueDrained() => Current.QueueDrained();

    public void SetPaused(bool paused)
    {
        _paused = paused;
        _bundled.SetPaused(paused); _own.SetPaused(paused); _external.SetPaused(paused);
    }

    public async Task StartAsync(ModelInfo model, CancellationToken ct = default) =>
        await (await ApplyModeAsync().ConfigureAwait(false)).StartAsync(model, ct).ConfigureAwait(false);

    public async Task EnsureRunningAsync(CancellationToken ct = default) =>
        await (await ApplyModeAsync().ConfigureAwait(false)).EnsureRunningAsync(ct).ConfigureAwait(false);

    public async Task StopAsync()
    {
        // Stop all of them: cheap, and covers a mode change that has not been applied yet.
        foreach (var e in new[] { _bundled, _own, _external })
            try { await e.StopAsync().ConfigureAwait(false); } catch (Exception ex) { _log.LogWarning(ex, "Stop failed"); }
    }

    public async ValueTask DisposeAsync()
    {
        foreach (var e in new[] { _bundled, _own, _external })
            try { await e.DisposeAsync().ConfigureAwait(false); } catch { }
    }
}
