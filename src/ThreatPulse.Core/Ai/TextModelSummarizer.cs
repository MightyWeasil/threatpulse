using System.Text.Json.Nodes;
using ThreatPulse.Core.Models;

namespace ThreatPulse.Core.Ai;

/// <summary>A model call: system + user text, optionally constrained to a JSON schema.</summary>
/// <param name="AllowEmpty">Connection tests: an empty answer from a successful call is fine.</param>
public sealed record ModelRequest(AiJob Job, string System, string User, int MaxTokens, string? SchemaName = null, JsonObject? Schema = null, bool AllowEmpty = false);

/// <summary>Shared summarising logic; subclasses only provide "send prompt, get text".</summary>
public abstract class TextModelSummarizer : ISummarizer
{
    public abstract AiProviderKind Kind { get; }
    public abstract string DisplayName { get; }
    public abstract Task<bool> IsAvailableAsync(CancellationToken ct = default);

    /// <summary>Name recorded with generated summaries.</summary>
    protected abstract string ModelLabel(AiJob job);
    protected abstract Task<string> CompleteAsync(ModelRequest request, CancellationToken ct);
    /// <summary>Called after CompleteAsync so a local engine can report the model it actually used.</summary>
    protected virtual Task PrepareAsync(AiJob job, CancellationToken ct) => Task.CompletedTask;

    protected virtual int SummaryTokens => 300;
    protected virtual int BriefingTokens => 900;

    public async Task<CveSummaryResult> SummarizeCveAsync(CveRecord cve, CancellationToken ct = default)
    {
        await PrepareAsync(AiJob.CveSummary, ct).ConfigureAwait(false);
        var raw = await CompleteAsync(new(AiJob.CveSummary, Prompts.SystemPrompt, Prompts.CveUserPrompt(cve), SummaryTokens, "cve_summary", Prompts.CveSchema()), ct).ConfigureAwait(false);
        var obj = Prompts.ExtractJsonObject(raw);
        // Tiny / low-bit models often break the JSON: use the summary field if we can find one, else the plain text.
        var summary = Prompts.CleanSummary(Prompts.SummaryFrom(obj, raw));
        if (summary.Length == 0) throw new InvalidOperationException("Model returned an empty summary.");
        return new(summary, ModelLabel(AiJob.CveSummary), Prompts.CleanFixedVersion(Str(obj, "fixed_version")), Prompts.CleanKb(Str(obj, "kb")));
    }

    public async Task<NewsSummaryResult> SummarizeNewsAsync(NewsItem item, CancellationToken ct = default)
    {
        await PrepareAsync(AiJob.NewsSummary, ct).ConfigureAwait(false);
        var raw = await CompleteAsync(new(AiJob.NewsSummary, Prompts.SystemPrompt, Prompts.NewsUserPrompt(item), SummaryTokens, "news_summary", Prompts.NewsSchema()), ct).ConfigureAwait(false);
        var obj = Prompts.ExtractJsonObject(raw);
        var summary = Prompts.CleanSummary(Prompts.SummaryFrom(obj, raw));
        if (summary.Length == 0) throw new InvalidOperationException("Model returned an empty summary.");
        obj ??= new JsonObject();
        var cves = Prompts.CleanCveIds(Prompts.StringArray(obj, "cves"));
        return new(summary, Prompts.CleanTags(Prompts.StringArray(obj, "tags")), cves, Prompts.CleanVendors(Prompts.StringArray(obj, "vendors")), ModelLabel(AiJob.NewsSummary));
    }

    public async Task<string> WriteBriefingAsync(IReadOnlyList<CveRecord> cves, IReadOnlyList<NewsItem> news, DateOnly date, CancellationToken ct = default)
    {
        await PrepareAsync(AiJob.Briefing, ct).ConfigureAwait(false);
        var raw = await CompleteAsync(new(AiJob.Briefing, Prompts.SystemPrompt, Prompts.BriefingUserPrompt(cves, news, date), BriefingTokens), ct).ConfigureAwait(false);
        var text = Prompts.StripThinking(raw);
        if (text.Length > Prompts.MaxBriefingChars) text = text[..Prompts.MaxBriefingChars];
        if (text.Length == 0) throw new InvalidOperationException("Model returned an empty briefing.");
        return text;
    }

    public async Task<string> AskAsync(CveRecord cve, IReadOnlyList<NewsItem> related, string question, CancellationToken ct = default)
    {
        await PrepareAsync(AiJob.Ask, ct).ConfigureAwait(false);
        var raw = await CompleteAsync(new(AiJob.Ask, Prompts.SystemPrompt, Prompts.AskUserPrompt(cve, related, question), BriefingTokens), ct).ConfigureAwait(false);
        var text = Prompts.StripThinking(raw);
        if (text.Length == 0) throw new InvalidOperationException("Model returned an empty answer.");
        return text.Length > Prompts.MaxBriefingChars ? text[..Prompts.MaxBriefingChars] : text;
    }

    private static string? Str(JsonObject? o, string name) => o?[name] is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;

    /// <summary>Cheapest real call: a 16-token completion. Any HTTP success counts, even if the text is empty.</summary>
    public virtual async Task<(bool Ok, string Message)> TestConnectionAsync(CancellationToken ct = default)
    {
        try
        {
            if (!await IsAvailableAsync(ct).ConfigureAwait(false)) return (false, DisplayName + " is not configured (no API key / not installed).");
            await PrepareAsync(AiJob.Ask, ct).ConfigureAwait(false);
            var sw = System.Diagnostics.Stopwatch.StartNew();
            await CompleteAsync(new(AiJob.Ask, "Reply with the single word OK.", "ping", 16, AllowEmpty: true), ct).ConfigureAwait(false);
            return (true, $"{DisplayName} responded in {sw.Elapsed.TotalSeconds:0.0}s.");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex) { return (false, ex.Message.Length > 300 ? ex.Message[..300] : ex.Message); }
    }

    /// <summary>For backends without schema enforcement: tell the model to answer in JSON.</summary>
    protected static string WithJsonInstruction(ModelRequest r) =>
        r.Schema is null ? r.User
            : r.User + "\n\nRespond with ONLY a JSON object matching this JSON schema, no markdown fences, no commentary:\n" + r.Schema.ToJsonString();
}
