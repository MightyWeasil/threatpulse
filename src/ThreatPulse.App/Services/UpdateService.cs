using System.Reflection;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using Velopack;
using Velopack.Sources;

namespace ThreatPulse.App.Services;

/// <summary>An update that can be downloaded and applied. Handle is engine specific.</summary>
public sealed record UpdateOffer(string Version, object Handle);

/// <summary>Thin seam over Velopack so the update flow can be tested without an installed app.</summary>
public interface IUpdateEngine
{
    /// <summary>False when the app was not installed by Velopack (dev build, portable copy): updates are impossible.</summary>
    bool IsInstalled { get; }
    string? CurrentVersion { get; }
    /// <summary>An update already downloaded and waiting for a restart, if any.</summary>
    UpdateOffer? PendingRestart { get; }
    Task<UpdateOffer?> CheckAsync(CancellationToken ct);
    Task DownloadAsync(UpdateOffer offer, Action<int> progress, CancellationToken ct);
    void ApplyAndRestart(UpdateOffer offer);
}

/// <summary>Velopack UpdateManager reading releases from a GitHub repository (public releases, no token).</summary>
public sealed class VelopackUpdateEngine : IUpdateEngine
{
    private readonly UpdateManager _mgr;

    public VelopackUpdateEngine(string repoUrl) =>
        _mgr = new UpdateManager(new GithubSource(repoUrl, accessToken: null, prerelease: false));

    public bool IsInstalled => _mgr.IsInstalled;
    public string? CurrentVersion => _mgr.CurrentVersion?.ToString();
    public UpdateOffer? PendingRestart => _mgr.UpdatePendingRestart is { } a ? new UpdateOffer(a.Version.ToString(), a) : null;

    public async Task<UpdateOffer?> CheckAsync(CancellationToken ct)
    {
        var info = await _mgr.CheckForUpdatesAsync().WaitAsync(ct).ConfigureAwait(false);
        return info is null ? null : new UpdateOffer(info.TargetFullRelease.Version.ToString(), info);
    }

    public Task DownloadAsync(UpdateOffer offer, Action<int> progress, CancellationToken ct) =>
        _mgr.DownloadUpdatesAsync((UpdateInfo)offer.Handle, progress, ct);

    public void ApplyAndRestart(UpdateOffer offer) =>
        _mgr.ApplyUpdatesAndRestart(offer.Handle is UpdateInfo i ? i.TargetFullRelease : (VelopackAsset)offer.Handle);
}

public enum UpdateState { Disabled, Idle, Checking, Downloading, Ready, UpToDate, Error }

/// <summary>
/// Checks GitHub (via Velopack) for a new release: once about a minute after start and then every 24 hours while
/// AppSettings.AutoCheckUpdates is on. A found update downloads in the background; when ready an in-app
/// notification offers "Restart to update". Disabled when UpdateRepoUrl is empty or the app is not installed.
/// </summary>
public sealed partial class UpdateService : ObservableObject
{
    private readonly SettingsService _settings;
    private readonly NotificationCenter _center;
    private readonly Func<string, IUpdateEngine> _factory;
    private readonly TimeSpan _initialDelay;
    private readonly TimeSpan _interval;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private IUpdateEngine? _engine;
    private string? _engineRepo;
    private UpdateOffer? _ready;
    private string? _announcedVersion;

    public UpdateService(SettingsService settings, NotificationCenter center, Func<string, IUpdateEngine>? factory = null,
        TimeSpan? initialDelay = null, TimeSpan? interval = null)
    {
        _settings = settings; _center = center;
        _factory = factory ?? (url => new VelopackUpdateEngine(url));
        _initialDelay = initialDelay ?? TimeSpan.FromMinutes(1);
        _interval = interval ?? TimeSpan.FromHours(24);
        Refresh();
    }

    [ObservableProperty] private UpdateState _state;
    [ObservableProperty] private string _statusText = "";
    [ObservableProperty] private int _percent;
    [ObservableProperty] private string? _readyVersion;

    public bool IsBusy => State is UpdateState.Checking or UpdateState.Downloading;
    public bool IsReady => State == UpdateState.Ready;
    public bool CanCheck => !IsBusy;

    public string CurrentVersion => _engine?.CurrentVersion
        ?? (Assembly.GetEntryAssembly() ?? typeof(UpdateService).Assembly).GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0]
        ?? "?";

    partial void OnStateChanged(UpdateState value)
    {
        OnPropertyChanged(nameof(IsBusy)); OnPropertyChanged(nameof(IsReady)); OnPropertyChanged(nameof(CanCheck));
    }

    /// <summary>True when a repository is configured and the app is an installed copy.</summary>
    public bool IsEnabled => State != UpdateState.Disabled;

    /// <summary>Re-reads the repository URL (call after the setting changed) and rebuilds the engine.</summary>
    public void Refresh()
    {
        var repo = _settings.Current.UpdateRepoUrl?.Trim();
        if (string.IsNullOrEmpty(repo))
        {
            _engine = null; _engineRepo = null; _ready = null;
            Set(UpdateState.Disabled, "Updates are off. Enter the GitHub repository URL of the releases to turn them on.");
            return;
        }
        if (_engine is null || _engineRepo != repo)
        {
            try { _engine = _factory(repo); _engineRepo = repo; _ready = null; }
            catch (InvalidOperationException)
            {
                // Velopack has no locator: the app was not started through the installer's launcher (dev run, tests).
                _engine = null;
                Set(UpdateState.Disabled, "Updates only work in the installed version of ThreatPulse (this copy was not installed by the setup program).");
                return;
            }
            catch (Exception ex) { _engine = null; Set(UpdateState.Error, $"The update source is not valid: {ex.Message}"); return; }
        }
        if (!_engine.IsInstalled)
        {
            Set(UpdateState.Disabled, "Updates only work in the installed version of ThreatPulse (this copy was not installed by the setup program).");
            return;
        }
        if (State is UpdateState.Disabled or UpdateState.Error) Set(UpdateState.Idle, "Not checked yet.");
        OnPropertyChanged(nameof(CurrentVersion));
    }

    /// <summary>Background loop: first check after the initial delay, then every interval, only while auto-check is on.</summary>
    public async Task RunAutoCheckLoopAsync(CancellationToken ct)
    {
        try
        {
            await Task.Delay(_initialDelay, ct).ConfigureAwait(false);
            while (!ct.IsCancellationRequested)
            {
                // Everything touching state runs on the UI thread; the network awaits inside do not block it.
                if (_settings.Current.AutoCheckUpdates) await Dispatcher.UIThread.InvokeAsync(() => CheckAsync(manual: false, ct)).ConfigureAwait(false);
                await Task.Delay(_interval, ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) { /* shutting down */ }
    }

    /// <summary>Checks now; downloads in the background when something newer exists.</summary>
    public async Task CheckAsync(bool manual, CancellationToken ct = default)
    {
        if (!await _gate.WaitAsync(0, ct)) return;
        try
        {
            Refresh();
            // Disabled: the status text already explains why (no repository, or not an installed copy).
            if (_engine is null || State == UpdateState.Disabled) return;
            var engine = _engine;
            Set(UpdateState.Checking, "Checking for updates…");
            var pending = engine.PendingRestart; // downloaded earlier, waiting for a restart
            var offer = pending ?? await engine.CheckAsync(ct);
            if (offer is null)
            {
                Set(UpdateState.UpToDate, $"You are up to date (version {CurrentVersion}). Last checked {DateTime.Now:HH:mm}.");
                return;
            }
            if (pending is null)
            {
                Percent = 0; Set(UpdateState.Downloading, $"Downloading update {offer.Version}…");
                await engine.DownloadAsync(offer, p => Ui(() => { Percent = p; StatusText = $"Downloading update {offer.Version}… {p}%"; }), ct);
            }
            {
                _ready = offer; ReadyVersion = offer.Version;
                Set(UpdateState.Ready, $"Update {offer.Version} is ready. Restart ThreatPulse to install it.");
                if (manual || _announcedVersion != offer.Version)
                {
                    _announcedVersion = offer.Version;
                    _center.Post($"Update {offer.Version} ready – Restart to update", "ThreatPulse will close and reopen.",
                        lifetime: TimeSpan.FromMinutes(30), actionText: "Restart now", action: RestartToUpdate);
                }
            }
        }
        catch (OperationCanceledException) { Set(UpdateState.Idle, "Cancelled."); }
        catch (Exception ex)
        {
            Set(UpdateState.Error, $"Update check failed: {ex.Message}");
            if (manual) _center.Post("Update check failed", ex.Message);
        }
        finally { _gate.Release(); }
    }

    /// <summary>Applies the downloaded update and restarts the app.</summary>
    public void RestartToUpdate()
    {
        if (_ready is null || _engine is null) return;
        try { _engine.ApplyAndRestart(_ready); }
        catch (Exception ex) { Set(UpdateState.Error, $"Could not restart to update: {ex.Message}"); }
    }

    private void Set(UpdateState state, string text) { State = state; StatusText = text; }

    private static void Ui(Action a)
    {
        if (Dispatcher.UIThread.CheckAccess()) a(); else Dispatcher.UIThread.Post(a);
    }
}
