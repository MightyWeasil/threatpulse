namespace ThreatPulse.App.Services;

/// <summary>Folder-related OS integration (picker, Explorer). Implemented by <see cref="AvaloniaShell"/>; faked in tests.</summary>
public interface IFolderShell
{
    /// <summary>Folder picker. Returns the chosen folder or null when cancelled.</summary>
    Task<string?> PickFolderAsync(string title, string? startFolder = null);
    /// <summary>Opens the folder in Explorer.</summary>
    Task OpenFolderAsync(string path);
}
