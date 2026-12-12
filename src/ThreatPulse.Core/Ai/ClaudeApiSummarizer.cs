using System.Text;
using System.Text.Json.Nodes;
using ThreatPulse.Core.Models;

namespace ThreatPulse.Core.Ai;

public sealed class ClaudeApiSummarizer : TextModelSummarizer
{
    public const string DefaultEndpoint = "https://api.anthropic.com/v1/messages";
    private readonly HttpClient _http;
    private readonly AppSettings _settings;
    private readonly ISecretStore _secrets;
    private readonly Uri _endpoint;

    public ClaudeApiSummarizer(HttpClient http, AppSettings settings, ISecretStore secrets, Uri? endpoint = null)
    {
        _http = http; _settings = settings; _secrets = secrets;
        _endpoint = endpoint ?? new Uri(DefaultEndpoint);
    }

    public override AiProviderKind Kind => AiProviderKind.ClaudeApi;
    public override string DisplayName => "Claude API";
    public override Task<bool> IsAvailableAsync(CancellationToken ct = default) =>
        Task.FromResult(!string.IsNullOrWhiteSpace(_secrets.Get(SecretNames.ClaudeApiKey)));

    protected override int SummaryTokens => 500;
    protected override int BriefingTokens => 1500;

    private string ModelFor(AiJob job) => job is AiJob.Briefing or AiJob.Ask ? _settings.ClaudeBriefingModel : _settings.ClaudeSummaryModel;
    protected override string ModelLabel(AiJob job) => ModelFor(job);

    internal static JsonObject BuildBody(ModelRequest r, string model) => new()
    {
        ["model"] = model,
        ["max_tokens"] = r.MaxTokens,
        ["temperature"] = 0.2,
        ["system"] = r.System,
        ["messages"] = new JsonArray(new JsonObject { ["role"] = "user", ["content"] = WithJsonInstruction(r) }),
    };

    protected override async Task<string> CompleteAsync(ModelRequest request, CancellationToken ct)
    {
        var key = _secrets.Get(SecretNames.ClaudeApiKey);
        if (string.IsNullOrWhiteSpace(key)) throw new InvalidOperationException("No Claude API key is configured.");
        using var req = new HttpRequestMessage(HttpMethod.Post, _endpoint)
        {
            Content = new StringContent(BuildBody(request, ModelFor(request.Job)).ToJsonString(), Encoding.UTF8, "application/json"),
        };
        req.Headers.Add("x-api-key", key);
        req.Headers.Add("anthropic-version", "2023-06-01");
        using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
        var text = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
            throw new HttpRequestException($"Claude API returned {(int)resp.StatusCode}: {(text.Length > 300 ? text[..300] : text)}");
        var node = JsonNode.Parse(text);
        var sb = new StringBuilder();
        if (node?["content"] is JsonArray blocks)
            foreach (var b in blocks)
                if (b?["type"]?.GetValue<string>() == "text") sb.Append(b["text"]?.GetValue<string>());
        if (sb.Length == 0) throw new InvalidOperationException("Claude API returned no text.");
        return sb.ToString();
    }
}
