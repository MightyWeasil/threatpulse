namespace ThreatPulse.Core;

/// <summary>All on-disk locations. On Windows: %LOCALAPPDATA%\ThreatPulse.</summary>
public sealed class AppPaths
{
    public AppPaths(string? root = null)
    {
        Root = root ?? System.IO.Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ThreatPulse");
        Directory.CreateDirectory(Root);
        Directory.CreateDirectory(ModelsDirectory);
        Directory.CreateDirectory(LogsDirectory);
    }

    public string Root { get; }
    public string DatabasePath => System.IO.Path.Combine(Root, "threatpulse.db");
    public string ModelsDirectory => System.IO.Path.Combine(Root, "models");
    /// <summary>The folder models are stored in: <see cref="AppSettings.ModelsDirectory"/> when set, else the default.</summary>
    public string ModelsDirectoryFor(AppSettings settings) =>
        string.IsNullOrWhiteSpace(settings.ModelsDirectory) ? ModelsDirectory : settings.ModelsDirectory;
    public string LogsDirectory => System.IO.Path.Combine(Root, "logs");
    public string SettingsPath => System.IO.Path.Combine(Root, "settings.json");

    /// <summary>Folder next to the exe that holds llama-server.exe and its DLLs.</summary>
    public static string EngineDirectory => System.IO.Path.Combine(AppContext.BaseDirectory, "engine");
}
