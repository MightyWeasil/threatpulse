using Avalonia.Threading;

namespace ThreatPulse.App.Services;

/// <summary>
/// Small mediator between OS-level entry points (toast clicks, tray menu, second launch)
/// and the main window view model. All callbacks are marshalled to the UI thread.
/// </summary>
public sealed class AppController
{
    /// <summary>A CVE was requested from anywhere (toast, bell, feed). Listeners that only care about the id (alert markers) use this one.</summary>
    public event Action<string>? OpenCveRequested;
    /// <summary>(cveId, alertId): same request, plus the alert that triggered it so the page can highlight what changed. Navigation listens to this one.</summary>
    public event Action<string, string?>? OpenCveWithAlertRequested;
    /// <summary>Raised when the user has seen (or dismissed) the recorded changes of a CVE, so "Updated" tags go away.</summary>
    public event Action<string>? ChangesSeen;
    public void NotifyChangesSeen(string cveId) => ChangesSeen?.Invoke(cveId);
    /// <summary>Raised after "Mark all as read" (many CVEs at once) so the tray's unread count refreshes.</summary>
    public event Action? BulkReadChanged;
    public void NotifyBulkReadChanged() => BulkReadChanged?.Invoke();
    public event Action? ShowWindowRequested;
    public event Action? RefreshRequested;
    public event Action? OpenSettingsRequested;
    /// <summary>Raised (UI thread) by <see cref="ReportBug"/>; SettingsViewModel selects "Report a bug" and applies the prefill.</summary>
    public event Action<string?>? ReportBugRequested;

    /// <summary>(cveId, isRead): raised when a CVE's read state changes anywhere in the UI.</summary>
    public event Action<string, bool>? ReadChanged;
    public void NotifyReadChanged(string cveId, bool read) => ReadChanged?.Invoke(cveId, read);

    /// <summary>Raised when a summary was written on demand (so lists can reload).</summary>
    public event Action<string>? SummaryChanged;
    public void NotifySummaryChanged(string cveId) => SummaryChanged?.Invoke(cveId);

    public DateTimeOffset? AlertsPausedUntil { get; private set; }
    public bool AlertsPaused => AlertsPausedUntil is { } t && t > DateTimeOffset.Now;
    public event Action? PauseChanged;

    // ---- Window visibility / gaming signals (UI animation + timer gating, notification holding) ----
    private bool _windowVisible;
    private bool _gaming;

    /// <summary>True while the main window is shown and not minimised. Animations and UI timers only run while this is true.</summary>
    public bool IsWindowVisible => _windowVisible;
    /// <summary>True while a game / full-screen app is in front (set by the integration layer, see SetGaming).</summary>
    public bool IsGaming => _gaming;
    /// <summary>Single switch the UI uses: visible window and not gaming.</summary>
    public bool AnimationsEnabled => _windowVisible && !_gaming;
    /// <summary>Raised (on the calling thread) when AnimationsEnabled may have changed.</summary>
    public event Action<bool>? AnimationsEnabledChanged;
    /// <summary>Raised when the gaming flag flips; argument = new value.</summary>
    public event Action<bool>? GamingChanged;

    public void SetWindowVisible(bool visible)
    {
        if (_windowVisible == visible) return;
        var before = AnimationsEnabled;
        _windowVisible = visible;
        if (before != AnimationsEnabled) AnimationsEnabledChanged?.Invoke(AnimationsEnabled);
    }

    /// <summary>Call from the GamingGuard.BusyChanged handler (any thread).</summary>
    public void SetGaming(bool gaming)
    {
        if (Dispatcher.UIThread.CheckAccess()) ApplyGaming(gaming); else Dispatcher.UIThread.Post(() => ApplyGaming(gaming));
    }

    private void ApplyGaming(bool gaming)
    {
        if (_gaming == gaming) return;
        var before = AnimationsEnabled;
        _gaming = gaming;
        GamingChanged?.Invoke(gaming);
        if (before != AnimationsEnabled) AnimationsEnabledChanged?.Invoke(AnimationsEnabled);
    }

    public void OpenCve(string cveId) => OpenCve(cveId, null);
    /// <summary>Opens a CVE; with an alert id the page shows "What's new" for that alert's changes.</summary>
    public void OpenCve(string cveId, string? alertId) => Dispatcher.UIThread.Post(() =>
    {
        OpenCveRequested?.Invoke(cveId);
        OpenCveWithAlertRequested?.Invoke(cveId, alertId);
    });
    public void ShowWindow() => Dispatcher.UIThread.Post(() => ShowWindowRequested?.Invoke());
    public void Refresh() => Dispatcher.UIThread.Post(() => RefreshRequested?.Invoke());
    /// <summary>
    /// Opens Settings > Report a bug. <paramref name="prefill"/> (e.g. an AI error text) is put into "What happened?" when that box is empty
    /// and is also shown in the diagnostics preview. Safe to call from any thread.
    /// </summary>
    public void ReportBug(string? prefill = null)
    {
        Dispatcher.UIThread.Post(() =>
        {
            ShowWindowRequested?.Invoke();
            ReportBugRequested?.Invoke(prefill);
            OpenSettingsRequested?.Invoke();
        });
    }
    public void OpenSettings() => Dispatcher.UIThread.Post(() => OpenSettingsRequested?.Invoke());

    public void PauseAlerts(TimeSpan? duration)
    {
        AlertsPausedUntil = duration is null ? null : DateTimeOffset.Now + duration.Value;
        PauseChanged?.Invoke();
    }
}
