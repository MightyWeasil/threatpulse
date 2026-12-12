using Avalonia;
using Avalonia.Styling;
using ThreatPulse.Core;

namespace ThreatPulse.App.Services;

/// <summary>Holds the live AppSettings, persists them, and applies the theme.</summary>
public sealed class SettingsService
{
    private readonly AppPaths _paths;

    public SettingsService(AppPaths paths, AppSettings settings)
    {
        _paths = paths;
        Current = settings;
    }

    public AppSettings Current { get; }
    public AppPaths Paths => _paths;
    public event EventHandler? Saved;

    public void Save()
    {
        try { Current.Save(_paths.SettingsPath); }
        catch (IOException) { /* non-fatal: keep running with in-memory settings */ }
        Saved?.Invoke(this, EventArgs.Empty);
    }

    public void ApplyTheme()
    {
        if (Application.Current is null) return;
        Application.Current.RequestedThemeVariant = Current.Theme switch
        {
            "Light" => ThemeVariant.Light,
            "Dark" => ThemeVariant.Dark,
            _ => ThemeVariant.Default,
        };
    }
}
