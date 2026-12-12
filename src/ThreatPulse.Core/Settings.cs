using System.Text.Json;
using System.Text.Json.Serialization;
using ThreatPulse.Core.Ai;
using ThreatPulse.Core.LocalAi;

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
    public int EngineIdleUnloadMinutes { get; set; } = 2;
    /// <summary>Unload the local model and hold summaries/toasts while a game or full-screen app is in front.</summary>
    public bool PauseAiWhileGaming { get; set; } = true;
    /// <summary>false = run the bundled model on the CPU only (--n-gpu-layers 0), leaving the GPU to games.</summary>
    public bool UseGpuForLocalAi { get; set; } = true;
    public LocalEngineMode LocalEngineMode { get; set; } = LocalEngineMode.Bundled;
    public string? OwnLlamaServerPath { get; set; }
    public string? OwnModelPath { get; set; }
    public string OllamaUrl { get; set; } = "http://127.0.0.1:11434";
    public string? OllamaModel { get; set; }
    public string? ExternalUrl { get; set; } = "http://127.0.0.1:1234/v1";
    public string? ExternalModel { get; set; }
    /// <summary>Model name per cloud provider (editable; defaults come from the provider catalog).</summary>
    public Dictionary<AiProviderKind, string> CloudModels { get; set; } = new();
    /// <summary>"Exploited now" column widths in pixels, by column key.</summary>
    public Dictionary<string, double> ExploitedColumnWidths { get; set; } = new();
    /// <summary>GitHub repo URL that hosts Velopack releases, e.g. https://github.com/user/threatpulse. Null = updates off.</summary>
    public string? UpdateRepoUrl { get; set; } = "https://github.com/MightyWeasil/threatpulse";
    public bool AutoCheckUpdates { get; set; } = true;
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
    public const string ExternalLocalApiKey = "ThreatPulse/ExternalLocalApiKey";
    public static string ProviderKey(Ai.AiProviderKind kind) => $"ThreatPulse/ApiKey/{kind}";
}
