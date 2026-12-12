using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ThreatPulse.App.Services;
using ThreatPulse.Core.Ai;

namespace ThreatPulse.App.ViewModels;

/// <summary>
/// The Claude Code tile (Settings > Cloud AI): a real status line, install / copy command / sign in / test buttons and the usage disclaimer.
/// Detection (find claude, `claude --version`) is free and automatic; the signed-in check makes one real request and only runs on Test.
/// </summary>
public sealed partial class ClaudeCodeTileViewModel : ObservableObject
{
    public const string Disclaimer =
        "Uses your own Claude plan: every request counts toward your plan's usage limits. Recommended only for the Daily briefing and Ask AI — keep CVE and news summaries on the local model.";
    public const string RoutingWarning = "This can use a lot of your Claude usage: dozens of requests per refresh.";

    private readonly ClaudeCodeProbe _probe;
    private readonly ClaudeCodeInstaller _installer;
    private readonly IShell _shell;
    private CancellationTokenSource? _watch;

    public TimeSpan WatchInterval { get; set; } = TimeSpan.FromSeconds(5);
    public TimeSpan WatchDuration { get; set; } = TimeSpan.FromMinutes(5);

    public ClaudeCodeTileViewModel(ClaudeCodeProbe probe, ClaudeCodeInstaller installer, IShell shell)
    {
        _probe = probe; _installer = installer; _shell = shell;
        InstallCommand = new RelayCommand(Install);
        CopyCommandCommand = new AsyncRelayCommand(CopyCommandAsync);
        SignInCommand = new RelayCommand(SignIn);
        TestCommand = new AsyncRelayCommand(TestAsync);
        CheckAgainCommand = new AsyncRelayCommand(RefreshAsync);
    }

    public IRelayCommand InstallCommand { get; }
    public IAsyncRelayCommand CopyCommandCommand { get; }
    public IRelayCommand SignInCommand { get; }
    public IAsyncRelayCommand TestCommand { get; }
    public IAsyncRelayCommand CheckAgainCommand { get; }

    public string DisclaimerText => Disclaimer;
    public string InstallCommandText => ClaudeCodeInstaller.InstallCommand;

    [ObservableProperty] private ClaudeCodeStatus _status = new(ClaudeCodeState.NotInstalled, null, null);
    [ObservableProperty] private bool _isBusy;
    [ObservableProperty] private bool _isWatching;
    [ObservableProperty] private bool _signInChecked;
    [ObservableProperty] private string _busyText = "";
    [ObservableProperty] private string _actionMessage = "";

    public bool IsInstalled => Status.State != ClaudeCodeState.NotInstalled;
    public bool IsNotInstalled => !IsInstalled;
    public bool HasActionMessage => ActionMessage.Length > 0;

    /// <summary>"Not installed" / "Installed, not signed in" / "Ready (version x)".</summary>
    public string StatusLine
    {
        get
        {
            if (IsBusy) return BusyText;
            if (IsWatching && !IsInstalled) return "Not installed yet. Waiting for the installer to finish…";
            return Status.State switch
            {
                ClaudeCodeState.NotInstalled => "Not installed",
                ClaudeCodeState.NotSignedIn => "Installed, not signed in",
                ClaudeCodeState.Ready => Status.Version is { } v ? $"Ready (version {v})" : "Ready",
                _ => (Status.Version is { } iv ? $"Installed (version {iv})" : "Installed") + ", sign-in not checked yet",
            };
        }
    }

    /// <summary>Extra line under the status: why the check failed, or what Test does.</summary>
    public string DetailLine => Status.State switch
    {
        ClaudeCodeState.NotInstalled => Status.Message ?? "Install it with the button below, then press Sign in.",
        ClaudeCodeState.NotSignedIn => "Press Sign in and log in with your Claude account, then press Test.",
        ClaudeCodeState.Ready => "Signed in. Choose it for Daily briefing and Ask AI below.",
        _ => Status.Message ?? "Press Test to check that you are signed in. This sends one small request and counts toward your plan.",
    };

    /// <summary>Dot colour: ok, bad, busy, saved (installed, unverified) or off.</summary>
    public string StatusKind => IsBusy ? "busy" : Status.State switch
    {
        ClaudeCodeState.Ready => "ok",
        ClaudeCodeState.NotSignedIn => "bad",
        ClaudeCodeState.Installed => "saved",
        _ => "off",
    };

    partial void OnStatusChanged(ClaudeCodeStatus value) => RaiseAll();
    partial void OnIsBusyChanged(bool value) => RaiseAll();
    partial void OnIsWatchingChanged(bool value) => RaiseAll();
    partial void OnBusyTextChanged(string value) => RaiseAll();
    partial void OnActionMessageChanged(string value) => OnPropertyChanged(nameof(HasActionMessage));

    private void RaiseAll()
    {
        foreach (var n in new[] { nameof(IsInstalled), nameof(IsNotInstalled), nameof(StatusLine), nameof(DetailLine), nameof(StatusKind) })
            OnPropertyChanged(n);
    }

    private static void OnUi(Action a)
    {
        if (Avalonia.Threading.Dispatcher.UIThread.CheckAccess()) a(); else Avalonia.Threading.Dispatcher.UIThread.Post(a);
    }

    /// <summary>Free check: find the program and run `claude --version`. Keeps a known signed-in result if the program is unchanged.</summary>
    public async Task RefreshAsync()
    {
        if (IsBusy) return;
        IsBusy = true; BusyText = "Checking…";
        try
        {
            var s = await _probe.DetectAsync().ConfigureAwait(true);
            if (s.State == ClaudeCodeState.Installed && Status.Path == s.Path && Status.State is ClaudeCodeState.Ready or ClaudeCodeState.NotSignedIn)
                s = s with { State = Status.State };
            Status = s;
        }
        catch (Exception ex) { Status = new(ClaudeCodeState.NotInstalled, null, null, ex.Message); }
        finally { IsBusy = false; }
    }

    /// <summary>The only place that makes a billed request: the user pressed Test.</summary>
    public async Task TestAsync()
    {
        if (IsBusy) return;
        IsBusy = true; BusyText = "Testing… (one small request)";
        try
        {
            var s = await _probe.DetectAsync().ConfigureAwait(true);
            if (s.State != ClaudeCodeState.NotInstalled) s = await _probe.CheckSignedInAsync(s).ConfigureAwait(true);
            SignInChecked = true;
            Status = s;
        }
        catch (Exception ex) { Status = Status with { Message = ex.Message }; }
        finally { IsBusy = false; }
    }

    private void Install()
    {
        ActionMessage = "";
        var err = _installer.StartInstall();
        if (err is not null) { ActionMessage = err; return; }
        ActionMessage = "A PowerShell window opened. Let it finish; this page updates by itself.";
        _ = WatchForInstallAsync();
    }

    private async Task CopyCommandAsync()
    {
        await _shell.CopyTextAsync(ClaudeCodeInstaller.InstallCommand).ConfigureAwait(true);
        ActionMessage = "Copied. Paste it into PowerShell and press Enter.";
    }

    private void SignIn()
    {
        if (Status.Path is null) { ActionMessage = "Install Claude Code first."; return; }
        var err = _installer.StartSignIn(Status.Path);
        ActionMessage = err ?? "A PowerShell window opened. Follow the sign-in steps there, close it, then press Test.";
    }

    /// <summary>Re-checks every 5 s for 5 minutes after an install (free detection only).</summary>
    public async Task WatchForInstallAsync()
    {
        _watch?.Cancel();
        var cts = _watch = new CancellationTokenSource();
        OnUi(() => IsWatching = true);
        try
        {
            var found = await ClaudeCodeInstaller.WaitForInstallAsync(c => _probe.DetectAsync(c), WatchInterval, WatchDuration, cts.Token).ConfigureAwait(false);
            OnUi(() =>
            {
                if (found is not null) { Status = found; ActionMessage = "Claude Code is installed. Press Sign in next."; }
                else ActionMessage = "Claude Code was not found yet. Press Check again when the installer is done.";
            });
        }
        catch (OperationCanceledException) { }
        finally { OnUi(() => { if (ReferenceEquals(_watch, cts)) IsWatching = false; }); }
    }

    /// <summary>Screenshots and tests: show a state without running anything.</summary>
    public void ShowState(ClaudeCodeStatus status, string? message = null)
    {
        Status = status; ActionMessage = message ?? "";
    }
}

public sealed partial class CloudProviderViewModel
{
    public ClaudeCodeTileViewModel? ClaudeCode { get; private set; }
    public bool IsClaudeCode => Kind == AiProviderKind.ClaudeCode;
    /// <summary>The generic "Hint + Test" row and status line are replaced by the Claude Code tile.</summary>
    public bool ShowGenericHintRow => !NeedsKey && !IsClaudeCode;
    public bool ShowGenericStatus => !HasModelBox && !IsClaudeCode;

    internal void AttachClaudeCode(ClaudeCodeTileViewModel tile)
    {
        ClaudeCode = tile;
        void Sync() { StatusKind = tile.StatusKind; StatusText = tile.StatusLine; }
        tile.PropertyChanged += (_, e) => { if (e.PropertyName is nameof(ClaudeCodeTileViewModel.StatusLine) or nameof(ClaudeCodeTileViewModel.StatusKind)) Sync(); };
        OnPropertyChanged(nameof(ClaudeCode));
        Sync();
    }
}

public sealed partial class RoutingRowViewModel
{
    /// <summary>CVE and news summaries are bulk jobs: on Claude Code they would burn the user's plan.</summary>
    public bool ShowClaudeWarning => Selected?.Kind == AiProviderKind.ClaudeCode && Job is AiJob.CveSummary or AiJob.NewsSummary;
    public string ClaudeWarningText => ClaudeCodeTileViewModel.RoutingWarning;
}

public sealed partial class SettingsViewModel
{
    private ClaudeCodeTileViewModel? _claudeCodeTile;

    /// <summary>Test seams: replace before the Settings page is created (App tests).</summary>
    internal static ClaudeCodeProbe? ClaudeProbeOverride { get; set; }
    internal static ClaudeCodeInstaller? ClaudeInstallerOverride { get; set; }

    public ClaudeCodeTileViewModel? ClaudeCodeTile => _claudeCodeTile;

    private void AttachClaudeCodeTile(CloudProviderViewModel provider)
    {
        _claudeCodeTile = new ClaudeCodeTileViewModel(ClaudeProbeOverride ?? new ClaudeCodeProbe(), ClaudeInstallerOverride ?? new ClaudeCodeInstaller(), _shell);
        provider.AttachClaudeCode(_claudeCodeTile);
    }

    /// <summary>Free detection when the page opens (never the billed signed-in check).</summary>
    private Task RefreshClaudeCodeAsync() => _claudeCodeTile?.RefreshAsync() ?? Task.CompletedTask;
}
