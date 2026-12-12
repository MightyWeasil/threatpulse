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
