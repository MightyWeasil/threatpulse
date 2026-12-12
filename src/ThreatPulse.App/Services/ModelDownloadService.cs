using CommunityToolkit.Mvvm.ComponentModel;
using ThreatPulse.Core;
using ThreatPulse.Core.LocalAi;

namespace ThreatPulse.App.Services;

/// <summary>
/// Owns the (single) in-flight model download so it survives page navigation and the
/// first-run window closing; the top bar and Settings both observe it.
/// </summary>
public sealed partial class ModelDownloadService : ObservableObject
{
    private readonly IModelStore _store;
    private readonly ILocalEngine _engine;
    private readonly SettingsService _settings;
    private readonly NotificationCenter _center;
    private CancellationTokenSource? _cts;

    public ModelDownloadService(IModelStore store, ILocalEngine engine, SettingsService settings, NotificationCenter center)
    {
        _store = store; _engine = engine; _settings = settings; _center = center;
        _engine.StateChanged += (_, _) => Avalonia.Threading.Dispatcher.UIThread.Post(() => Changed?.Invoke(this, EventArgs.Empty));
    }

    public event EventHandler? Changed;

    [ObservableProperty] private ModelInfo? _current;
    [ObservableProperty] private double _fraction;
    [ObservableProperty] private double _bytesPerSecond;
    [ObservableProperty] private string? _error;

    public bool IsDownloading => Current is not null;
    public int Percent => (int)Math.Round(Fraction * 100);

    public IModelStore Store => _store;
    public ILocalEngine Engine => _engine;

    public void Start(ModelInfo model)
    {
        if (Current is not null || _store.IsInstalled(model)) return;
        _cts = new CancellationTokenSource();
        Current = model; Fraction = 0; BytesPerSecond = 0; Error = null;
        RaiseChanged();
        _ = RunAsync(model, _cts.Token);
    }

    public void Cancel() => _cts?.Cancel();

    private async Task RunAsync(ModelInfo model, CancellationToken ct)
    {
        var progress = new Progress<DownloadProgress>(p =>
        {
            Fraction = p.TotalBytes > 0 ? Math.Clamp((double)p.BytesReceived / p.TotalBytes, 0, 1) : 0;
            BytesPerSecond = p.BytesPerSecond;
            RaiseChanged();
        });
        try
        {
            await _store.DownloadAsync(model, progress, ct);
            if (_store.ActiveModel is null) SetActive(model);
            _center.Post($"{model.DisplayName} is ready", "The local AI model finished downloading.");
        }
        catch (OperationCanceledException) { /* user cancelled; partial file kept for resume */ }
        catch (Exception ex)
        {
            Error = ex.Message;
            _center.Post("Model download failed", ex.Message);
        }
        finally
        {
            Current = null; Fraction = 0;
            _cts?.Dispose(); _cts = null;
            RaiseChanged();
        }
    }

    public void SetActive(ModelInfo model)
    {
        _store.SetActive(model);
        _settings.Current.ActiveModelId = model.Id;
        _settings.Save();
        if (_engine.LoadedModel is not null && _engine.LoadedModel.Id != model.Id) _ = _engine.StopAsync();
        RaiseChanged();
    }

    public void Delete(ModelInfo model)
    {
        if (_engine.LoadedModel?.Id == model.Id) _ = _engine.StopAsync();
        _store.Delete(model);
        if (_settings.Current.ActiveModelId == model.Id) { _settings.Current.ActiveModelId = null; _settings.Save(); }
        RaiseChanged();
    }

    /// <summary>Short status for the top bar.</summary>
    public (string Text, string Kind) Status()
    {
        if (Current is { } c) return ($"Local AI: downloading {Percent}%", "busy");
        // A game or full-screen app is in front: the engine was unloaded on purpose.
        if (_engine.State == EngineState.Paused) return ("Local AI: paused (game running)", "busy");
        var cfg = _settings.Current;
        if (cfg.LocalEngineMode != LocalEngineMode.Bundled)
        {
            var (name, model) = cfg.LocalEngineMode switch
            {
                LocalEngineMode.Ollama => ("Ollama", cfg.OllamaModel),
                LocalEngineMode.OwnLlamaCpp => ("own llama.cpp", string.IsNullOrEmpty(cfg.OwnModelPath) ? null : Path.GetFileNameWithoutExtension(cfg.OwnModelPath)),
                _ => ("local server", cfg.ExternalModel),
            };
            var label = string.IsNullOrWhiteSpace(model) ? name : $"{name} · {model}";
            return _engine.State switch
            {
                EngineState.Starting => ($"Local AI: {label} starting", "busy"),
                EngineState.Failed => ($"Local AI: {label} error", "bad"),
                _ => ($"Local AI: {label}", "ok"),
            };
        }
        if (_store.ActiveModel is { } m)
        {
            return _engine.State switch
            {
                EngineState.Starting => ($"Local AI: {m.DisplayName} starting", "busy"),
                EngineState.Failed => ($"Local AI: {m.DisplayName} error", "bad"),
                _ => ($"Local AI: {m.DisplayName} ready", "ok"),
            };
        }
        return ("Local AI: off", "off");
    }

    private void RaiseChanged()
    {
        OnPropertyChanged(nameof(IsDownloading));
        OnPropertyChanged(nameof(Percent));
        Changed?.Invoke(this, EventArgs.Empty);
    }
}
