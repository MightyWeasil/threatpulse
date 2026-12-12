using ThreatPulse.Core.Models;

namespace ThreatPulse.App.Services;

/// <summary>Raises an OS-level (or in-app) notification for an alert.</summary>
public interface INotifier
{
    void Show(Alert alert);
    /// <summary>Always sends an OS notification (ignores pause and window focus). For Settings → Send test.</summary>
    void ShowTest(Alert alert) => Show(alert);
}

/// <summary>Window/OS integration the view models need (browser, clipboard, window visibility).</summary>
public interface IShell
{
    Task OpenUrlAsync(string url);
    Task CopyTextAsync(string text);
    void ShowMainWindow();
    bool IsMainWindowActive { get; }
}

/// <summary>Triggers and observes the data sync (wraps SyncEngine / SyncScheduler).</summary>
public interface ISyncService
{
    bool IsSyncing { get; }
    DateTimeOffset? LastSync { get; }
    /// <summary>Current stage while syncing, e.g. "Fetching CVE records (2300/4693)".</summary>
    string? ProgressText => null;
    string? LastError { get; }
    event EventHandler? StateChanged;
    /// <summary>Raised on the UI thread after a sync that may have changed stored data.</summary>
    event EventHandler? DataChanged;
    Task RefreshAsync(CancellationToken ct = default);
}

/// <summary>Generates (and stores) the briefing for a date. Wraps BriefingService.</summary>
public interface IBriefingGenerator
{
    Task<Briefing> GenerateAsync(DateOnly date, CancellationToken ct = default);
}

public interface IStartupRegistration
{
    bool IsSupported { get; }
    bool IsEnabled();
    void SetEnabled(bool enabled);
}
