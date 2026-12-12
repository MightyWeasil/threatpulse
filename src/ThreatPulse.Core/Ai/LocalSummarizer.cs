using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ThreatPulse.Core.LocalAi;

namespace ThreatPulse.Core.Ai;

/// <summary>Talks to the bundled llama-server through its OpenAI-compatible API.</summary>
public sealed class LocalSummarizer : TextModelSummarizer
{
    private readonly ILocalEngine _engine;
    private readonly HttpClient _http;
    private readonly IModelStore? _store;

    public TimeSpan RequestTimeout { get; set; } = TimeSpan.FromMinutes(5);

    public LocalSummarizer(ILocalEngine engine, HttpClient http, IModelStore? store = null)
    {
        _engine = engine; _http = http; _store = store;
    }

    public override AiProviderKind Kind => AiProviderKind.Local;
    public override string DisplayName => _engine.LoadedModel?.DisplayName ?? _engine.ModelName ?? _store?.ActiveModel?.DisplayName ?? "Local model";

    public override Task<bool> IsAvailableAsync(CancellationToken ct = default) =>
        Task.FromResult(_engine.State == EngineState.Ready || _store?.ActiveModel is not null || _engine.ModelName is not null);

    /// <summary>Starts the engine (or probes the external server) and makes a 16-token call.</summary>
    public override async Task<(bool Ok, string Message)> TestConnectionAsync(CancellationToken ct = default)
    {
        try
        {
            await PrepareAsync(AiJob.Ask, ct).ConfigureAwait(false);
            var sw = System.Diagnostics.Stopwatch.StartNew();
            await CompleteAsync(new(AiJob.Ask, "Reply with the single word OK.", "ping", 16), ct).ConfigureAwait(false);
            return (true, $"{DisplayName} responded in {sw.Elapsed.TotalSeconds:0.0}s.");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex) { return (false, ex.Message.Length > 300 ? ex.Message[..300] : ex.Message); }
    }

    protected override string ModelLabel(AiJob job) => DisplayName;

    protected override Task PrepareAsync(AiJob job, CancellationToken ct) => _engine.EnsureRunningAsync(ct);

    internal static JsonObject BuildBody(ModelRequest r, string modelName)
    {
        var body = new JsonObject
        {
            ["model"] = modelName,
            ["messages"] = new JsonArray(
                new JsonObject { ["role"] = "system", ["content"] = r.System },
                new JsonObject { ["role"] = "user", ["content"] = r.User }),
            ["temperature"] = 0.2,
            ["max_tokens"] = r.MaxTokens,
            ["stream"] = false,
            // Belt and braces: the server is also started with --reasoning off.
            ["chat_template_kwargs"] = new JsonObject { ["enable_thinking"] = false },
        };
        if (r.Schema is not null)
        {
            body["response_format"] = new JsonObject
            {
                ["type"] = "json_schema",
                ["json_schema"] = new JsonObject
                {
                    ["name"] = r.SchemaName ?? "result",
                    ["strict"] = true,
                    ["schema"] = r.Schema.DeepClone(),
                },
            };
        }
        return body;
    }

    protected override async Task<string> CompleteAsync(ModelRequest request, CancellationToken ct)
    {
        var baseUrl = _engine.BaseUrl ?? throw new InvalidOperationException("Local engine is not running.");
        using var scope = _engine.BeginRequest();
        var body = BuildBody(request, _engine.ModelName ?? _engine.LoadedModel?.Id ?? "local");
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(RequestTimeout);
        using var content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json");
        using var req = new HttpRequestMessage(HttpMethod.Post, new Uri(baseUrl, "v1/chat/completions")) { Content = content };
        if (_engine.ApiKey is { } key) req.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", key);
        using var resp = await _http.SendAsync(req, cts.Token).ConfigureAwait(false);
        var text = await resp.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode) throw new HttpRequestException($"llama-server returned {(int)resp.StatusCode}: {Trim(text)}");
        var node = JsonNode.Parse(text);
        return node?["choices"]?[0]?["message"]?["content"]?.GetValue<string>()
            ?? throw new InvalidOperationException("Unexpected response from llama-server: " + Trim(text));
    }

    private static string Trim(string s) => s.Length > 300 ? s[..300] : s;
}
