using Avalonia;

namespace ThreatPulse.App.Services;

/// <summary>Reads hover texts from Styles/Glossary.axaml so code-built tooltips use the same wording as the views.</summary>
public static class Glossary
{
    public static string Get(string key) =>
        Application.Current is { } app && app.TryGetResource(key, app.ActualThemeVariant, out var v) && v is string s ? s : "";
}
