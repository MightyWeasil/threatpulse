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
    /// <summary>Settings-file schema version; null/old values trigger one-time migrations on load (see SettingsMigrations).</summary>
    public int? SettingsVersion { get; set; }
    /// <summary>Where AI models are stored; null = default (%LOCALAPPDATA%\ThreatPulse\models).</summary>
    public string? ModelsDirectory { get; set; }
    /// <summary>Live feed "Show hidden" checkbox.</summary>
    public bool ShowHidden { get; set; }
    /// <summary>User-added RSS/Atom feeds (in addition to DefaultFeeds.News). Disabling uses DisabledFeeds by name.</summary>
    public List<CustomFeed> CustomFeeds { get; set; } = [];
    /// <summary>Play a sound when an alert notification appears.</summary>
    public bool PlayAlertSound { get; set; } = true;
    /// <summary>Live feed sort order (remembered).</summary>
    public Models.FeedSort FeedSort { get; set; } = Models.FeedSort.Newest;
    public EmailSettings Email { get; set; } = new();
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
            if (File.Exists(path) && JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(path), Json) is { } loaded)
            {
                if (SettingsMigrations.Apply(loaded))
                {
                    try { loaded.Save(path); } catch (IOException) { /* read-only profile: migrated in memory only, retried next start */ }
                }
                return loaded;
            }
        }
        catch (JsonException) { /* fall through to defaults */ }
        return new() { SettingsVersion = SettingsMigrations.CurrentVersion };
    }

    public void Save(string path)
    {
        SettingsVersion ??= SettingsMigrations.CurrentVersion; // anything we write is current: a later load must not re-run migrations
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
    public const string SmtpPassword = "ThreatPulse/SmtpPassword";
}


public sealed class CustomFeed
{
    public string Name { get; set; } = "";
    public string Url { get; set; } = "";
}

/// <summary>SMTP email notifications. The SMTP password is in ISecretStore (SecretNames.SmtpPassword), never here.</summary>
public sealed class EmailSettings
{
    public bool Enabled { get; set; }
    public string Host { get; set; } = "";
    public int Port { get; set; } = 587;
    /// <summary>"StartTls" (587), "SslOnConnect" (465) or "None".</summary>
    public string Security { get; set; } = "StartTls";
    public string Username { get; set; } = "";
    public string From { get; set; } = "";
    /// <summary>Comma-separated recipients.</summary>
    public string To { get; set; } = "";
    /// <summary>Which alert kinds are emailed (default: exploited + critical on watchlist, daily briefing).</summary>
    public List<Alerts.AlertKindName> Kinds { get; set; } = [Alerts.AlertKindName.ExploitedWatchlist, Alerts.AlertKindName.CriticalWatchlist, Alerts.AlertKindName.DailyBriefing];
    /// <summary>Respect quiet hours for email too (default off: email is not intrusive).</summary>
    public bool RespectQuietHours { get; set; }
}
