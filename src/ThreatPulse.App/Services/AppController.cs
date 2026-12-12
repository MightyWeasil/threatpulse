using Avalonia.Threading;

namespace ThreatPulse.App.Services;

/// <summary>
/// Small mediator between OS-level entry points (toast clicks, tray menu, second launch)
/// and the main window view model. All callbacks are marshalled to the UI thread.
/// </summary>
public sealed class AppController
{
    public event Action<string>? OpenCveRequested;
    public event Action? ShowWindowRequested;
    public event Action? RefreshRequested;
    public event Action? OpenSettingsRequested;

    /// <summary>(cveId, isRead): raised when a CVE's read state changes anywhere in the UI.</summary>
    public event Action<string, bool>? ReadChanged;
    public void NotifyReadChanged(string cveId, bool read) => ReadChanged?.Invoke(cveId, read);

    public DateTimeOffset? AlertsPausedUntil { get; private set; }
    public bool AlertsPaused => AlertsPausedUntil is { } t && t > DateTimeOffset.Now;
    public event Action? PauseChanged;

    public void OpenCve(string cveId) => Dispatcher.UIThread.Post(() => OpenCveRequested?.Invoke(cveId));
    public void ShowWindow() => Dispatcher.UIThread.Post(() => ShowWindowRequested?.Invoke());
    public void Refresh() => Dispatcher.UIThread.Post(() => RefreshRequested?.Invoke());
    public void OpenSettings() => Dispatcher.UIThread.Post(() => OpenSettingsRequested?.Invoke());

    public void PauseAlerts(TimeSpan? duration)
    {
        AlertsPausedUntil = duration is null ? null : DateTimeOffset.Now + duration.Value;
        PauseChanged?.Invoke();
    }
}
