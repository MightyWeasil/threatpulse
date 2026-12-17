namespace ThreatPulse.Core.LocalAi;

public sealed record GpuInfo(string Name, long DedicatedVramBytes);

public sealed record HardwareInfo(long TotalRamBytes, IReadOnlyList<GpuInfo> Gpus, long FreeDiskBytes)
{
    public long BestVramBytes => Gpus.Count == 0 ? 0 : Gpus.Max(g => g.DedicatedVramBytes);
}

public interface IHardwareProbe
{
    HardwareInfo Probe(string modelsDirectory);
}

public enum ModelTier { Basic = 1, Standard = 2, High = 3, Max = 4 }

/// <summary>A downloadable GGUF model. Sha256 is pinned in the app.</summary>
public sealed record ModelInfo(
    ModelTier Tier,
    string Id,               // e.g. "qwen3.5-2b-q4_k_m"
    string DisplayName,      // e.g. "Qwen3.5 2B"
    string FileName,
    string DownloadUrl,
    long SizeBytes,
    string Sha256,
    long MinRamBytes,
    long MinVramBytes,       // 0 = CPU is fine
    bool IsHidden = false);  // hidden models (Tiny test model) are never offered as a tier

public interface IModelCatalog
{
    IReadOnlyList<ModelInfo> All { get; }
    ModelInfo Default { get; }
    /// <summary>Highest tier this hardware can run (null if below the Basic requirement).</summary>
    ModelInfo? Recommended(HardwareInfo hw);
    bool CanRun(ModelInfo model, HardwareInfo hw);
}

public sealed record DownloadProgress(long BytesReceived, long TotalBytes, double BytesPerSecond);

public interface IModelStore
{
    string ModelsDirectory { get; }
    /// <summary>True when a custom model folder is configured but missing (drive unplugged): show "Model folder not found – choose again".</summary>
    bool DirectoryMissing => false;
    bool IsInstalled(ModelInfo model);
    string PathFor(ModelInfo model);
    /// <summary>Resumable download to a .part file, SHA-256 verified, then atomically renamed.</summary>
    Task DownloadAsync(ModelInfo model, IProgress<DownloadProgress>? progress, CancellationToken ct = default);
    void Delete(ModelInfo model);
    ModelInfo? ActiveModel { get; }
    void SetActive(ModelInfo model);
    /// <summary>
    /// Moves installed models to a new folder (copy, verify SHA-256, then delete the originals) or, with moveExisting=false,
    /// just starts using the new (possibly empty) folder. Updates AppSettings.ModelsDirectory. Caller stops the engine first.
    /// </summary>
    Task ChangeDirectoryAsync(string newDirectory, bool moveExisting, IProgress<DownloadProgress>? progress, CancellationToken ct = default)
        => throw new NotSupportedException();
}

public enum EngineState { Stopped, Starting, Ready, Failed, Paused }

/// <summary>Which local AI backend to use.</summary>
public enum LocalEngineMode
{
    /// <summary>The bundled llama-server.exe with a catalog model (default).</summary>
    Bundled,
    /// <summary>User's Ollama (default http://127.0.0.1:11434), model picked from its installed list.</summary>
    Ollama,
    /// <summary>User's own llama-server.exe and .gguf file, started and stopped by ThreatPulse.</summary>
    OwnLlamaCpp,
    /// <summary>Any already-running OpenAI-compatible local server (LM Studio http://127.0.0.1:1234/v1, a running llama-server, vLLM...).</summary>
    ExternalUrl,
}

/// <summary>Detects when the user is gaming or in a full-screen app, so AI work and toasts can be held back.</summary>
public interface IFullscreenDetector
{
    /// <summary>True while a full-screen Direct3D app, presentation mode or "busy" (full-screen) app is in front.</summary>
    bool IsBusy();
}

/// <summary>Runs the bundled llama-server.exe on 127.0.0.1 and exposes its OpenAI-compatible base URL.</summary>
public interface ILocalEngine : IAsyncDisposable
{
    EngineState State { get; }
    Uri? BaseUrl { get; }
    /// <summary>Per-start random bearer key the server requires, so other local programs and web pages can't use it.</summary>
    string? ApiKey => null;
    ModelInfo? LoadedModel { get; }
    event EventHandler<EngineState>? StateChanged;
    Task StartAsync(ModelInfo model, CancellationToken ct = default);
    Task StopAsync();
    /// <summary>Start lazily if stopped (idle-unloaded). Throws if no model is installed.</summary>
    Task EnsureRunningAsync(CancellationToken ct = default);
    /// <summary>Reset the idle-unload timer.</summary>
    void Touch() { }
    /// <summary>Mark a request as in flight (prevents idle unload); dispose when done.</summary>
    IDisposable BeginRequest() => NullScope.Instance;
    /// <summary>Model name to put in the request's "model" field (external engines: the user's chosen model). Default: LoadedModel.Id.</summary>
    string? ModelName => LoadedModel?.Id;
    /// <summary>True when the engine is the user's Ollama: callers then use Ollama's native /api/chat (reliable "think": false, no hidden-reasoning surprises).</summary>
    bool IsOllama => false;
    /// <summary>While paused (gaming), EnsureRunningAsync throws EnginePausedException. GamingGuard calls this; also call StopAsync.</summary>
    void SetPaused(bool paused) { }
    /// <summary>The summary queue is empty: the engine may unload after a short grace period instead of waiting for the full idle time.</summary>
    void QueueDrained() { }
}

/// <summary>Thrown when AI work is held back (gaming / full-screen). Callers should try again later, not fall back to another provider.</summary>
public sealed class EnginePausedException(string? message = null)
    : InvalidOperationException(message ?? "Local AI is paused while a game or full-screen app is in front.");

internal sealed class NullScope : IDisposable
{
    public static readonly NullScope Instance = new();
    public void Dispose() { }
}
