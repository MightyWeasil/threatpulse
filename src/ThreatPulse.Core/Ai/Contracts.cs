using ThreatPulse.Core.Models;

namespace ThreatPulse.Core.Ai;

public enum AiJob { CveSummary, NewsSummary, Briefing, Ask }

public enum AiProviderKind
{
    Local, ClaudeApi, ClaudeCode,
    // OpenAI-compatible cloud APIs (API key per provider in ISecretStore, name "ThreatPulse/ApiKey/{kind}")
    OpenAI, DeepSeek, Gemini, Mistral, OpenRouter,
}

/// <param name="FixedVersion">Optional: first fixed version, if the model found one in the CVE text (format-checked only).</param>
/// <param name="Kb">Optional: Microsoft KB id like "KB5071234" (format-checked only).</param>
public sealed record CveSummaryResult(string Summary, string Model, string? FixedVersion = null, string? Kb = null);

public sealed record NewsSummaryResult(string Summary, IReadOnlyList<string> Tags, IReadOnlyList<string> CveIds, IReadOnlyList<string> Vendors, string Model);

/// <summary>
/// One AI backend. Untrusted feed text must be wrapped in clearly delimited data tags,
/// the model is given no tools, and output is treated as plain text.
/// </summary>
public interface ISummarizer
{
    AiProviderKind Kind { get; }
    string DisplayName { get; }
    /// <summary>What the UI shows as "Using: ..." for this backend, e.g. "Ollama · qwen3:0.6b" or "Claude Code".</summary>
    string BackendLabel => DisplayName;
    /// <summary>True if the backend is configured and reachable right now.</summary>
    Task<bool> IsAvailableAsync(CancellationToken ct = default);
    Task<CveSummaryResult> SummarizeCveAsync(CveRecord cve, CancellationToken ct = default);
    Task<NewsSummaryResult> SummarizeNewsAsync(NewsItem item, CancellationToken ct = default);
    Task<string> WriteBriefingAsync(IReadOnlyList<CveRecord> cves, IReadOnlyList<NewsItem> news, DateOnly date, CancellationToken ct = default);
    Task<string> AskAsync(CveRecord cve, IReadOnlyList<NewsItem> related, string question, CancellationToken ct = default);
    /// <summary>Cheapest possible real call, for the Settings "Test connection" button. Never throws (except cancellation).</summary>
    async Task<(bool Ok, string Message)> TestConnectionAsync(CancellationToken ct = default)
    {
        try
        {
            return await IsAvailableAsync(ct).ConfigureAwait(false) ? (true, DisplayName + " is available.") : (false, DisplayName + " is not configured.");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex) { return (false, ex.Message); }
    }
}

/// <summary>Picks a backend per job from settings, falling back to Local when the preferred one fails.</summary>
public interface ISummarizerRouter
{
    ISummarizer For(AiJob job);
    Task<T> RunAsync<T>(AiJob job, Func<ISummarizer, Task<T>> work, CancellationToken ct = default);
}
