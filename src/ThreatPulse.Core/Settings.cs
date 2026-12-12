using System.Text.Json;
using System.Text.Json.Serialization;
using ThreatPulse.Core.Ai;

namespace ThreatPulse.Core;

/// <summary>User settings, stored as JSON. Secrets (API keys) are NOT stored here: see ISecretStore.</summary>
public sealed class AppSettings
{
    public int RefreshMinutes { get; set; } = 15;
    public bool StartWithWindows { get; set; } = true;
    public TimeOnly BriefingTime { get; set; } = new(7, 0);
    public TimeOnly QuietStart { get; set; } = new(22, 0);
    public TimeOnly QuietEnd { get; set; } = new(6, 0);
    public int BackfillDays { get; set; } = 7;
    public string Theme { get; set; } = "System"; // System | Light | Dark
    public Dictionary<AiJob, AiProviderKind> AiRouting { get; set; } = new()
    {
        [AiJob.CveSummary] = AiProviderKind.Local,
        [AiJob.NewsSummary] = AiProviderKind.Local,
        [AiJob.Briefing] = AiProviderKind.Local,
        [AiJob.Ask] = AiProviderKind.Local,
    };
    public string ClaudeSummaryModel { get; set; } = "claude-haiku-5-5";
    public string ClaudeBriefingModel { get; set; } = "claude-sonnet-5-5";
    public string? ActiveModelId { get; set; }
    public bool PauseAiOnBattery { get; set; } = true;
    public int EngineIdleUnloadMinutes { get; set; } = 10;
    public List<string> DisabledFeeds { get; set; } = [];
    public bool FirstRunComplete { get; set; }
    /// <summary>Model id we last suggested upgrading to (so the suggestion is shown once per model).</summary>
    public string? UpgradeOfferedModelId { get; set; }

    private static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
    };

    public static AppSettings Load(string path)
    {
        try
        {
            if (File.Exists(path))
                return JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(path), Json) ?? new();
        }
        catch (JsonException) { /* fall through to defaults */ }
        return new();
    }

    public void Save(string path)
    {
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(this, Json));
        File.Move(tmp, path, overwrite: true);
    }
}

/// <summary>Windows Credential Manager on Windows; in-memory elsewhere (tests).</summary>
public interface ISecretStore
{
    string? Get(string name);
    void Set(string name, string? value);
}

public static class SecretNames
{
    public const string ClaudeApiKey = "ThreatPulse/ClaudeApiKey";
    public const string NvdApiKey = "ThreatPulse/NvdApiKey";
}
