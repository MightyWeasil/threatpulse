using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using ThreatPulse.Core.LocalAi;

namespace ThreatPulse.Core.Ai;

/// <summary>Talks to the bundled llama-server through its OpenAI-compatible API.</summary>
public sealed class LocalSummarizer : TextModelSummarizer
{
    private readonly ILocalEngine _engine;
    private readonly HttpClient _http;
    private readonly IModelStore? _store;
    private readonly AppSettings? _settings;
    private readonly ILogger _log;

    public TimeSpan RequestTimeout { get; set; } = TimeSpan.FromMinutes(5);

    public LocalSummarizer(ILocalEngine engine, HttpClient http, IModelStore? store = null, AppSettings? settings = null, ILogger<LocalSummarizer>? logger = null)
    {
        _engine = engine; _http = http; _store = store; _settings = settings;
        _log = (ILogger?)logger ?? NullLogger.Instance;
    }

    /// <summary>"Ollama · qwen-uncensored-iq2", "Local engine · Qwen3.5 0.8B": the active backend and model for the UI.</summary>
    public string BackendLabel
    {
        get
        {
            var mode = _settings?.LocalEngineMode ?? LocalEngineMode.Bundled;
            var model = mode switch
            {
                LocalEngineMode.Ollama => Pick(_settings?.OllamaModel, _engine.ModelName),
                LocalEngineMode.ExternalUrl => Pick(_settings?.ExternalModel, _engine.ModelName),
                _ => DisplayName,
            };
            if (model.EndsWith(":latest", StringComparison.OrdinalIgnoreCase)) model = model[..^7];
            return mode switch
            {
                LocalEngineMode.Ollama => "Ollama",
                LocalEngineMode.ExternalUrl => "Local server",
                LocalEngineMode.OwnLlamaCpp => "llama.cpp",
                _ => "Local engine",
            } + " · " + model;
        }
    }

    private static string Pick(string? a, string? b) => !string.IsNullOrWhiteSpace(a) ? a.Trim() : !string.IsNullOrWhiteSpace(b) ? b.Trim() : "no model chosen";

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
            await CompleteAsync(new(AiJob.Ask, "Reply with the single word OK.", "ping", 16, AllowEmpty: true), ct).ConfigureAwait(false);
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

    internal const string ThinkingOnlyMessage = "The model only produced hidden reasoning and no answer. Try a non-thinking model or a larger quantisation.";
    internal const string EmptyMessage = "The model returned an empty answer. Try another model, or check that it is loaded in your AI server.";

    private static int LargerBudget(int n) => Math.Max(n * 4, 1500);

    protected override async Task<string> CompleteAsync(ModelRequest request, CancellationToken ct)
    {
        var baseUrl = _engine.BaseUrl ?? throw new InvalidOperationException("Local engine is not running.");
        using var scope = _engine.BeginRequest();
        var model = _engine.ModelName ?? _engine.LoadedModel?.Id ?? "local";
        return _engine.IsOllama
            ? await CompleteOllamaAsync(baseUrl, model, request, ct).ConfigureAwait(false)
            : await CompleteOpenAiAsync(baseUrl, model, request, ct).ConfigureAwait(false);
    }

    private async Task<(int Status, string Text)> PostAsync(Uri url, JsonObject body, bool bearer, CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(RequestTimeout);
        using var content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json");
        using var req = new HttpRequestMessage(HttpMethod.Post, url) { Content = content };
        if (bearer && _engine.ApiKey is { } key) req.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", key);
        using var resp = await _http.SendAsync(req, cts.Token).ConfigureAwait(false);
        return ((int)resp.StatusCode, await resp.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false));
    }

    // ---- Ollama native API ----

    internal JsonObject BuildOllamaBody(ModelRequest r, string model, bool omitThink, bool withSchema, int budget)
    {
        var user = withSchema || r.Schema is null ? r.User : WithJsonInstruction(r);
        var minutes = _settings?.EngineIdleUnloadMinutes ?? 2;
        var body = new JsonObject
        {
            ["model"] = model,
            ["stream"] = false,
            ["messages"] = new JsonArray(
                new JsonObject { ["role"] = "system", ["content"] = r.System },
                new JsonObject { ["role"] = "user", ["content"] = user }),
            ["options"] = new JsonObject { ["temperature"] = 0.2, ["num_predict"] = budget, ["num_ctx"] = 8192 },
            ["keep_alive"] = minutes <= 0 ? "0" : minutes + "m",
        };
        if (!omitThink) body["think"] = false;
        if (withSchema && r.Schema is not null) body["format"] = r.Schema.DeepClone();
        return body;
    }

    private async Task<string> CompleteOllamaAsync(Uri root, string model, ModelRequest r, CancellationToken ct)
    {
        var url = new Uri(root, "api/chat");
        var budget = r.MaxTokens;
        var sawReasoning = false;
        // 1: think off + schema. 2: same with a bigger budget (reasoning ate the first). 3: no schema, "answer in JSON only".
        (bool Schema, int Budget)[] plan = r.Schema is null
            ? [(false, budget), (false, LargerBudget(budget))]
            : [(true, budget), (true, LargerBudget(budget)), (false, LargerBudget(budget))];
        var noThinkField = false;
        ChatReply? last = null; int lastStatus = 0; string lastRaw = "";
        for (var i = 0; i < plan.Length; i++)
        {
            if (i == 1 && last is { CutOffByReasoning: false }) continue; // empty for another reason: a bigger budget will not help
            var (withSchema, b) = plan[i];
            var (status, text) = await PostAsync(url, BuildOllamaBody(r, model, omitThink: noThinkField, withSchema, b), bearer: false, ct).ConfigureAwait(false);
            if (status == 400 && !noThinkField)
            {
                // Older Ollama versions reject the "think" field.
                _log.LogInformation("Ollama answered 400 to think=false ({Raw}); retrying without it", AiCallException.Snip(text));
                noThinkField = true;
                (status, text) = await PostAsync(url, BuildOllamaBody(r, model, omitThink: true, withSchema, b), bearer: false, ct).ConfigureAwait(false);
            }
            if (status == 400 && withSchema && i < plan.Length - 1) { lastStatus = status; lastRaw = text; _log.LogInformation("Ollama rejected the schema ({Raw}); retrying without", AiCallException.Snip(text)); i = plan.Length - 2; continue; }
            lastStatus = status; lastRaw = text;
            if (status is < 200 or >= 300)
                throw AiCallException.Log(_log, OllamaHttpMessage(status, text, model), model, "Ollama", status, text);
            last = ChatReply.FromOllama(text);
            if (last is null)
                throw AiCallException.Log(_log, "Unexpected response from Ollama.", model, "Ollama", status, text);
            sawReasoning |= last.HadReasoning;
            if (!last.IsEmpty || r.AllowEmpty) return last.Content;
            _log.LogInformation("Ollama returned no visible answer (attempt {N}/{Of}, reasoning={Reasoning}, done_reason={Done})", i + 1, plan.Length, last.HadReasoning, last.FinishReason);
        }
        throw AiCallException.Log(_log, sawReasoning ? ThinkingOnlyMessage : EmptyMessage, model, "Ollama", lastStatus, lastRaw);
    }

    private static string OllamaHttpMessage(int status, string text, string model)
    {
        var detail = "";
        try { detail = JsonNode.Parse(text)?["error"]?.ToString() ?? ""; } catch (JsonException) { }
        if (status == 404) return $"Ollama does not have the model \"{model}\". Pull it first (ollama pull {model}) or pick another one in Settings.";
        return $"Ollama returned HTTP {status}" + (detail.Length > 0 ? ": " + AiCallException.Snip(detail) : ".");
    }

    // ---- OpenAI-compatible (bundled llama-server, own llama.cpp, LM Studio, vLLM...) ----

    private async Task<string> CompleteOpenAiAsync(Uri root, string model, ModelRequest r, CancellationToken ct)
    {
        var mode = _settings?.LocalEngineMode switch
        {
            LocalEngineMode.ExternalUrl => "External server",
            LocalEngineMode.OwnLlamaCpp => "Own llama.cpp",
            _ => "Bundled engine",
        };
        var url = new Uri(root, "v1/chat/completions");
        var body = BuildBody(r, model);
        var (status, text) = await PostAsync(url, body, bearer: true, ct).ConfigureAwait(false);
        if (status == 400 && r.Schema is not null)
        {
            // Server without json_schema support: ask for JSON in the prompt instead.
            _log.LogInformation("{Mode} rejected response_format ({Raw}); retrying without it", mode, AiCallException.Snip(text));
            body.Remove("response_format");
            body["messages"]![1]!["content"] = WithJsonInstruction(r);
            (status, text) = await PostAsync(url, body, bearer: true, ct).ConfigureAwait(false);
        }
        if (status is < 200 or >= 300)
            throw AiCallException.Log(_log, $"The AI server returned HTTP {status}: {AiCallException.Snip(text)}", model, mode, status, text);
        var reply = ChatReply.FromOpenAi(text)
            ?? throw AiCallException.Log(_log, "Unexpected response from the AI server.", model, mode, status, text);
        if (reply.IsEmpty && !r.AllowEmpty && reply.CutOffByReasoning)
        {
            // A reasoning model spent the whole budget thinking. Retry with more room and thinking switched off where supported.
            _log.LogInformation("{Mode}: empty content with reasoning (finish={Finish}); retrying with max_tokens {N} and thinking off", mode, reply.FinishReason, LargerBudget(r.MaxTokens));
            body["max_tokens"] = LargerBudget(r.MaxTokens);
            body["chat_template_kwargs"] = new JsonObject { ["enable_thinking"] = false };
            body["reasoning_effort"] = "none";
            (status, text) = await PostAsync(url, body, bearer: true, ct).ConfigureAwait(false);
            if (status == 400) { body.Remove("reasoning_effort"); (status, text) = await PostAsync(url, body, bearer: true, ct).ConfigureAwait(false); }
            if (status is < 200 or >= 300)
                throw AiCallException.Log(_log, $"The AI server returned HTTP {status}: {AiCallException.Snip(text)}", model, mode, status, text);
            var second = ChatReply.FromOpenAi(text)
                ?? throw AiCallException.Log(_log, "Unexpected response from the AI server.", model, mode, status, text);
            reply = second with { HadReasoning = second.HadReasoning || reply.HadReasoning };
        }
        if (reply.IsEmpty && !r.AllowEmpty)
            throw AiCallException.Log(_log, reply.HadReasoning ? ThinkingOnlyMessage : EmptyMessage, model, mode, status, text);
        return reply.Content;
    }
}
