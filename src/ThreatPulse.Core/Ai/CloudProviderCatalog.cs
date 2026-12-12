namespace ThreatPulse.Core.Ai;

/// <param name="Kind">The provider.</param>
/// <param name="DisplayName">Shown in Settings.</param>
/// <param name="BaseUrl">OpenAI-compatible base URL, no trailing slash; requests go to {BaseUrl}/chat/completions.</param>
/// <param name="DefaultModel">Small, cheap model that is good enough for 2-3 sentence summaries.</param>
/// <param name="FlagshipModel">The provider's top model (suggestion for the model box).</param>
/// <param name="KeyPageUrl">Where the user creates an API key.</param>
/// <param name="SupportsJsonSchema">true: send response_format json_schema; false: JSON mode / instruction only.</param>
public sealed record CloudProvider(
    AiProviderKind Kind, string DisplayName, string BaseUrl, string DefaultModel, string FlagshipModel, string KeyPageUrl,
    bool SupportsJsonSchema, bool UseMaxCompletionTokens = false, bool AllowTemperature = true);

/// <summary>Static facts about the OpenAI-compatible cloud providers (checked against the providers' docs, Dec 2026).</summary>
public static class CloudProviderCatalog
{
    public static readonly IReadOnlyList<CloudProvider> All =
    [
        // OpenAI: gpt-6-luna is the cheapest ($0.10 / $0.50 per MTok), gpt-6.3-astra the flagship. Newer OpenAI models want
        // max_completion_tokens and only accept the default temperature.
        new(AiProviderKind.OpenAI, "OpenAI", "https://api.openai.com/v1", "gpt-6-luna", "gpt-6.3-astra",
            "https://platform.openai.com/api-keys", SupportsJsonSchema: true, UseMaxCompletionTokens: true, AllowTemperature: false),
        // DeepSeek: chat/completions supports json_object only (no json_schema).
        new(AiProviderKind.DeepSeek, "DeepSeek", "https://api.deepseek.com", "deepseek-flash", "deepseek-v4-pro",
            "https://platform.deepseek.com/api_keys", SupportsJsonSchema: false),
        new(AiProviderKind.Gemini, "Google Gemini", "https://generativelanguage.googleapis.com/v1beta/openai", "gemini-3.5-flash-lite", "gemini-4-argon",
            "https://aistudio.google.com/apikey", SupportsJsonSchema: true),
        new(AiProviderKind.Mistral, "Mistral", "https://api.mistral.ai/v1", "mistral-small-latest", "mistral-large-4-0",
            "https://console.mistral.ai/api-keys", SupportsJsonSchema: true),
        new(AiProviderKind.OpenRouter, "OpenRouter", "https://openrouter.ai/api/v1", "openai/gpt-6-luna", "openai/gpt-6.3-astra",
            "https://openrouter.ai/settings/keys", SupportsJsonSchema: true),
    ];

    public static bool IsCloud(AiProviderKind kind) => All.Any(p => p.Kind == kind);

    public static CloudProvider Get(AiProviderKind kind) =>
        All.FirstOrDefault(p => p.Kind == kind) ?? throw new ArgumentException($"{kind} is not an OpenAI-compatible cloud provider.", nameof(kind));

    public static string DefaultModelFor(AiProviderKind kind) => Get(kind).DefaultModel;
}
