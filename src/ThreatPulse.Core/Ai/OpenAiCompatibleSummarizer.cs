using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace ThreatPulse.Core.Ai;

/// <summary>OpenAI, DeepSeek, Gemini, Mistral and OpenRouter through their OpenAI-compatible chat/completions endpoints.</summary>
public sealed class OpenAiCompatibleSummarizer : TextModelSummarizer
{
    private readonly CloudProvider _provider;
    private readonly HttpClient _http;
    private readonly AppSettings _settings;
    private readonly ISecretStore _secrets;
    private readonly Uri? _baseOverride;
    private readonly ILogger _log;

    public TimeSpan RequestTimeout { get; set; } = TimeSpan.FromMinutes(2);

    /// <param name="baseUrlOverride">Tests only.</param>
    public OpenAiCompatibleSummarizer(AiProviderKind kind, HttpClient http, AppSettings settings, ISecretStore secrets, Uri? baseUrlOverride = null, ILogger<OpenAiCompatibleSummarizer>? logger = null)
    {
        _log = (ILogger?)logger ?? NullLogger.Instance;
        _provider = CloudProviderCatalog.Get(kind);
        _http = http; _settings = settings; _secrets = secrets; _baseOverride = baseUrlOverride;
    }

    public override AiProviderKind Kind => _provider.Kind;
    public override string DisplayName => _provider.DisplayName;
    public string BackendLabel => _provider.DisplayName + " · " + Model;

    // Reasoning-capable models spend part of the budget on hidden thinking, so leave plenty of room.
    protected override int SummaryTokens => 1500;
    protected override int BriefingTokens => 3500;

    public string Model => _settings.CloudModels.TryGetValue(_provider.Kind, out var m) && !string.IsNullOrWhiteSpace(m) ? m.Trim() : _provider.DefaultModel;
    protected override string ModelLabel(AiJob job) => Model;

    private string? Key => _secrets.Get(SecretNames.ProviderKey(_provider.Kind));

    public override Task<bool> IsAvailableAsync(CancellationToken ct = default) =>
        Task.FromResult(!string.IsNullOrWhiteSpace(Key));

    internal Uri Endpoint => new((_baseOverride?.ToString() ?? _provider.BaseUrl).TrimEnd('/') + "/chat/completions");

    internal JsonObject BuildBody(ModelRequest r, bool withSchema)
    {
        var useSchema = withSchema && r.Schema is not null && _provider.SupportsJsonSchema;
        var body = new JsonObject
        {
            ["model"] = Model,
            ["messages"] = new JsonArray(
                new JsonObject { ["role"] = "system", ["content"] = r.System },
                new JsonObject { ["role"] = "user", ["content"] = useSchema ? r.User : WithJsonInstruction(r) }),
            ["stream"] = false,
        };
        body[_provider.UseMaxCompletionTokens ? "max_completion_tokens" : "max_tokens"] = r.MaxTokens;
        if (_provider.AllowTemperature) body["temperature"] = 0.2;
        if (useSchema)
        {
            body["response_format"] = new JsonObject
            {
                ["type"] = "json_schema",
                ["json_schema"] = new JsonObject { ["name"] = r.SchemaName ?? "result", ["strict"] = true, ["schema"] = r.Schema!.DeepClone() },
            };
        }
        else if (r.Schema is not null && _provider.Kind == AiProviderKind.DeepSeek)
        {
            body["response_format"] = new JsonObject { ["type"] = "json_object" };
        }
        if (_provider.Kind == AiProviderKind.DeepSeek) body["thinking"] = new JsonObject { ["type"] = "disabled" };
        return body;
    }

    protected override async Task<string> CompleteAsync(ModelRequest request, CancellationToken ct)
    {
        var key = Key;
        if (string.IsNullOrWhiteSpace(key)) throw new InvalidOperationException($"No {DisplayName} API key is configured.");
        var mode = DisplayName + " (cloud)";
        var body = BuildBody(request, withSchema: true);
        var (status, text) = await PostAsync(body, key, ct).ConfigureAwait(false);
        // Some models behind OpenRouter / Gemini reject strict schemas: retry once as plain "answer in JSON".
        if (status == HttpStatusCode.BadRequest && request.Schema is not null && _provider.SupportsJsonSchema)
        {
            body = BuildBody(request, withSchema: false);
            (status, text) = await PostAsync(body, key, ct).ConfigureAwait(false);
        }
        if ((int)status is < 200 or >= 300)
            throw AiCallException.Log(_log, $"{DisplayName} returned HTTP {(int)status}: {AiCallException.Snip(text)}", Model, mode, (int)status, text);
        var reply = ChatReply.FromOpenAi(text)
            ?? throw AiCallException.Log(_log, $"Unexpected response from {DisplayName}.", Model, mode, (int)status, text);
        if (reply.IsEmpty && !request.AllowEmpty && reply.CutOffByReasoning)
        {
            // Reasoning model: all tokens went into hidden thinking. Retry with more room and thinking off.
            var more = Math.Max(request.MaxTokens * 3, 3000);
            _log.LogInformation("{Provider}: empty content with reasoning (finish={Finish}); retrying with {N} tokens and reasoning_effort=none", DisplayName, reply.FinishReason, more);
            body[_provider.UseMaxCompletionTokens ? "max_completion_tokens" : "max_tokens"] = more;
            body["reasoning_effort"] = "none";
            (status, text) = await PostAsync(body, key, ct).ConfigureAwait(false);
            if (status == HttpStatusCode.BadRequest) { body.Remove("reasoning_effort"); (status, text) = await PostAsync(body, key, ct).ConfigureAwait(false); }
            if ((int)status is < 200 or >= 300)
                throw AiCallException.Log(_log, $"{DisplayName} returned HTTP {(int)status}: {AiCallException.Snip(text)}", Model, mode, (int)status, text);
            var second = ChatReply.FromOpenAi(text)
                ?? throw AiCallException.Log(_log, $"Unexpected response from {DisplayName}.", Model, mode, (int)status, text);
            reply = second with { HadReasoning = second.HadReasoning || reply.HadReasoning };
        }
        if (reply.IsEmpty && !request.AllowEmpty)
            throw AiCallException.Log(_log, reply.HadReasoning ? LocalSummarizer.ThinkingOnlyMessage : LocalSummarizer.EmptyMessage, Model, mode, (int)status, text);
        return reply.Content; // empty is fine for connection tests
    }

    private async Task<(HttpStatusCode, string)> PostAsync(JsonObject body, string key, CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(RequestTimeout);
        using var req = new HttpRequestMessage(HttpMethod.Post, Endpoint)
        {
            Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json"),
        };
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", key);
        if (_provider.Kind == AiProviderKind.OpenRouter) req.Headers.TryAddWithoutValidation("X-Title", "ThreatPulse");
        using var resp = await _http.SendAsync(req, cts.Token).ConfigureAwait(false);
        return (resp.StatusCode, await resp.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false));
    }
}
