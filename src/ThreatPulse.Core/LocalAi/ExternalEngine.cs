using System.Net.Http.Headers;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace ThreatPulse.Core.LocalAi;

/// <summary>
/// A local AI server the user runs themselves: Ollama (OpenAI-compatible at {OllamaUrl}/v1) or any OpenAI-compatible URL
/// (LM Studio, running llama-server, vLLM...). Starts and stops nothing; "Ready" means the server answered /v1/models.
/// The mode (Ollama vs ExternalUrl) is read from AppSettings.LocalEngineMode on every call.
/// </summary>
public sealed class ExternalEngine : ILocalEngine
{
    private readonly AppSettings _settings;
    private readonly ISecretStore? _secrets;
    private readonly HttpClient _http;
    private readonly ILogger _log;
    private readonly OllamaClient _ollama;
    private readonly TimeProvider _time = TimeProvider.System;
    private volatile bool _paused;
    private EngineState _state = EngineState.Stopped;
    private long _probedAt;
    private string? _probedKey;

    public ExternalEngine(AppSettings settings, ISecretStore? secrets = null, HttpClient? http = null, ILogger<ExternalEngine>? logger = null)
    {
        _settings = settings; _secrets = secrets;
        _http = http ?? new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
        _ollama = new OllamaClient(_http);
        _log = (ILogger?)logger ?? NullLogger.Instance;
    }

    public EngineState State => _state;
    public Uri? BaseUrl { get; private set; }
    public string? ApiKey { get; private set; }
    public ModelInfo? LoadedModel => null;
    public string? ModelName { get; private set; }
    public event EventHandler<EngineState>? StateChanged;

    private bool IsOllama => _settings.LocalEngineMode == LocalEngineMode.Ollama;

    private void SetState(EngineState s)
    {
        if (_state == s) return;
        _state = s;
        try { StateChanged?.Invoke(this, s); } catch (Exception ex) { _log.LogWarning(ex, "StateChanged handler failed"); }
    }

    /// <summary>"http://host:1234/v1" or "http://host:1234" -> "http://host:1234/" (LocalSummarizer appends v1/...).</summary>
    internal static Uri? NormalizeRoot(string? url)
    {
        if (string.IsNullOrWhiteSpace(url)) return null;
        var t = url.Trim();
        if (!t.EndsWith('/')) t += "/";
        if (t.EndsWith("/v1/", StringComparison.OrdinalIgnoreCase)) t = t[..^3];
        return Uri.TryCreate(t, UriKind.Absolute, out var u) && u.Scheme is "http" or "https" ? u : null;
    }

    public void SetPaused(bool paused)
    {
        _paused = paused;
        if (paused) SetState(EngineState.Paused);
        else if (_state == EngineState.Paused) SetState(EngineState.Stopped);
    }

    public Task StartAsync(ModelInfo model, CancellationToken ct = default) => EnsureRunningAsync(ct);

    public async Task EnsureRunningAsync(CancellationToken ct = default)
    {
        if (_paused) throw new EnginePausedException();
        var root = NormalizeRoot(IsOllama ? _settings.OllamaUrl : _settings.ExternalUrl)
            ?? throw new InvalidOperationException(IsOllama ? "The Ollama URL in Settings is not valid." : "Enter the URL of your local AI server in Settings.");
        var key = IsOllama ? null : _secrets?.Get(SecretNames.ExternalLocalApiKey);
        var configured = (IsOllama ? _settings.OllamaModel : _settings.ExternalModel)?.Trim();

        var cacheKey = $"{root}|{configured}|{key}";
        if (_state == EngineState.Ready && cacheKey == _probedKey && _time.GetElapsedTime(_probedAt) < TimeSpan.FromSeconds(30)) return;

        SetState(EngineState.Starting);
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(8));
            using var req = new HttpRequestMessage(HttpMethod.Get, new Uri(root, "v1/models"));
            if (!string.IsNullOrWhiteSpace(key)) req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", key);
            using var resp = await _http.SendAsync(req, cts.Token).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode) throw new HttpRequestException($"The server answered {(int)resp.StatusCode} on /v1/models.");
            string? first = null;
            try
            {
                var node = JsonNode.Parse(await resp.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false));
                first = (node?["data"] as JsonArray)?.Select(m => m?["id"]?.GetValue<string>()).FirstOrDefault(n => !string.IsNullOrWhiteSpace(n));
            }
            catch (System.Text.Json.JsonException) { }
            ModelName = string.IsNullOrWhiteSpace(configured) ? first : configured;
            if (string.IsNullOrWhiteSpace(ModelName))
                throw new InvalidOperationException(IsOllama ? "Pick one of your Ollama models in Settings." : "Enter the model name of your local server in Settings.");
            BaseUrl = root; ApiKey = string.IsNullOrWhiteSpace(key) ? null : key;
            _probedKey = cacheKey; _probedAt = _time.GetTimestamp();
            SetState(EngineState.Ready);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { BaseUrl = null; SetState(EngineState.Stopped); throw; }
        catch (Exception ex)
        {
            BaseUrl = null;
            SetState(EngineState.Failed);
            if (ex is InvalidOperationException) throw;
            throw new InvalidOperationException($"Could not reach your local AI server at {root}: {ex.Message}", ex);
        }
    }

    public void QueueDrained()
    {
        if (_state == EngineState.Ready && IsOllama && ModelName is { } m && BaseUrl is { } r)
        {
            _ = _ollama.UnloadAsync(r.ToString(), m);
            _probedKey = null; // re-probe next time
        }
    }

    public async Task StopAsync()
    {
        var wasReady = _state == EngineState.Ready;
        var model = ModelName;
        var root = BaseUrl;
        BaseUrl = null;
        SetState(_paused ? EngineState.Paused : EngineState.Stopped);
        // Ollama keeps models in (GPU) memory for minutes: ask it to drop ours, so games get the VRAM back.
        if (wasReady && IsOllama && model is not null && root is not null)
            await _ollama.UnloadAsync(root.ToString(), model).ConfigureAwait(false);
    }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;
}
