using System.Collections.ObjectModel;
using Avalonia;
using Avalonia.Media;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Extensions.DependencyInjection;
using ThreatPulse.App.Services;
using ThreatPulse.Core.Data;

namespace ThreatPulse.App.ViewModels;

public enum NavPage { Feed, Exploited, Briefing, Settings }

public sealed record NavItem(NavPage Page, string Label, Geometry? Icon);

public sealed partial class MainWindowViewModel : ViewModelBase
{
    private readonly IServiceProvider _sp;
    private readonly ISyncService _sync;
    private readonly ICveRepository _cves;
    private readonly ModelDownloadService _dl;
    private readonly AppController _controller;
    private readonly DispatcherTimer _clock;
    private ViewModelBase? _beforeDetail;

    public MainWindowViewModel(IServiceProvider sp)
    {
        _sp = sp;
        _sync = sp.GetRequiredService<ISyncService>();
        _cves = sp.GetRequiredService<ICveRepository>();
        _dl = sp.GetRequiredService<ModelDownloadService>();
        _controller = sp.GetRequiredService<AppController>();
        Notifications = sp.GetRequiredService<NotificationCenter>();
        Inbox = sp.GetRequiredService<AlertInbox>();
        Inbox.Changed += () => { OnPropertyChanged(nameof(TrayTooltip)); };
        Feed = sp.GetRequiredService<LiveFeedViewModel>();
        Exploited = sp.GetRequiredService<ExploitedViewModel>();
        Briefing = sp.GetRequiredService<BriefingViewModel>();
        Settings = sp.GetRequiredService<SettingsViewModel>();

        NavItems =
        [
            new(NavPage.Feed, "Live feed", Icons.Get("IconFeed")),
            new(NavPage.Exploited, "Exploited now", Icons.Get("IconShield")),
            new(NavPage.Briefing, "Briefing", Icons.Get("IconDoc")),
            new(NavPage.Settings, "Settings", Icons.Get("IconSettings")),
        ];
        _selectedNav = NavItems[0];
        _current = Feed;

        _sync.StateChanged += (_, _) => Dispatcher.UIThread.Post(UpdateSync);
        _sync.DataChanged += (_, _) => Dispatcher.UIThread.Post(() => _ = UpdateUnreadAsync());
        _dl.Changed += (_, _) => Dispatcher.UIThread.Post(UpdateAi);
        _controller.OpenCveWithAlertRequested += (id, alertId) => ShowCve(id, alertId);
        _controller.BulkReadChanged += () => _ = UpdateUnreadAsync();
        _controller.RefreshRequested += () => _ = RefreshAsync();
        _controller.OpenSettingsRequested += () => NavigateTo(NavPage.Settings);
        _controller.ReadChanged += (_, _) => _ = UpdateUnreadAsync();
        _controller.PauseChanged += () => OnPropertyChanged(nameof(PausedText));

        // The "Synced 4 min ago" refresh timer only runs while the window is visible (see AppController.AnimationsEnabled).
        _clock = new DispatcherTimer { Interval = TimeSpan.FromSeconds(30) };
        _clock.Tick += (_, _) => OnPropertyChanged(nameof(SyncText));
        _controller.AnimationsEnabledChanged += _ => Dispatcher.UIThread.Post(ApplyAnimationGate);
        UpdateSync(); UpdateAi();
        ApplyAnimationGate();
    }

    /// <summary>Called by the window when it is shown/hidden/minimised.</summary>
    public void SetWindowVisible(bool visible) => _controller.SetWindowVisible(visible);

    /// <summary>Starts or stops everything that ticks in the UI: the clock timer and the sync spinner.</summary>
    private void ApplyAnimationGate()
    {
        var on = _controller.AnimationsEnabled;
        if (on && !_clock.IsEnabled) { _clock.Start(); OnPropertyChanged(nameof(SyncText)); }
        else if (!on && _clock.IsEnabled) _clock.Stop();
        SpinnerRunning = on && IsSyncing;
    }
    /// <summary>True while the clock timer ticks (for tests).</summary>
    public bool ClockRunning => _clock.IsEnabled;

    public NotificationCenter Notifications { get; }
    /// <summary>Alerts raised so far (bell badge + panel).</summary>
    public AlertInbox Inbox { get; }
    /// <summary>The window closes the bell flyout when this fires (after an entry was opened).</summary>
    public event Action? CloseAlertPanelRequested;

    [RelayCommand]
    private void OpenAlert(AlertEntry? entry)
    {
        if (entry is null) return;
        Inbox.MarkRead(entry);
        CloseAlertPanelRequested?.Invoke();
        if (entry.CveId is { } id) ShowCve(id, entry.AlertId);
        else NavigateTo(NavPage.Feed);
    }

    [RelayCommand]
    private void MarkAllAlertsRead() => Inbox.MarkAllRead();
    public LiveFeedViewModel Feed { get; }
    public ExploitedViewModel Exploited { get; }
    public BriefingViewModel Briefing { get; }
    public SettingsViewModel Settings { get; }
    public IReadOnlyList<NavItem> NavItems { get; }

    [ObservableProperty] private ViewModelBase _current;
    [ObservableProperty] private NavItem? _selectedNav;
    [ObservableProperty] private string _searchText = "";
    [ObservableProperty] private bool _isSyncing;
    [ObservableProperty] private string _aiStatus = "";
    [ObservableProperty] private string _aiStatusKind = "off";
    [ObservableProperty] private int _unreadCritical;
    /// <summary>The refresh arc spins only while syncing AND the window is visible and no game is running.</summary>
    [ObservableProperty] private bool _spinnerRunning;

    public string SyncText => IsSyncing ? (_sync.ProgressText ?? "Syncing…")
        : _sync.LastError is not null ? "Last sync failed"
        : _sync.LastSync is { } t ? $"Synced {Format.Relative(t)}" : "Not synced yet";
    public string VersionText { get; } = "v" + (typeof(MainWindowViewModel).Assembly
        .GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute), false)
        .OfType<System.Reflection.AssemblyInformationalVersionAttribute>().FirstOrDefault()?.InformationalVersion.Split('+')[0] ?? "?");
    public string RefreshLabel => IsSyncing ? "Syncing" : "Refresh";
    public bool IsDetail => Current is CveDetailViewModel;
    public string PausedText => _controller.AlertsPaused ? "Alerts paused" : "";
    public string TrayTooltip =>
        (Inbox.UnreadCount > 0 ? $"ThreatPulse - {Inbox.UnreadCount} unread alert{(Inbox.UnreadCount == 1 ? "" : "s")}" : "ThreatPulse - no unread alerts")
        + (UnreadCritical > 0 ? $" ({UnreadCritical} unread critical)" : "");

    partial void OnCurrentChanged(ViewModelBase? oldValue, ViewModelBase newValue)
    {
        OnPropertyChanged(nameof(IsDetail));
        if (oldValue is CveDetailViewModel left && !ReferenceEquals(left, newValue)) left.OnLeft(); // marks its recorded changes as seen
    }
    partial void OnIsSyncingChanged(bool value) { OnPropertyChanged(nameof(SyncText)); OnPropertyChanged(nameof(RefreshLabel)); SpinnerRunning = value && _controller.AnimationsEnabled; }
    partial void OnUnreadCriticalChanged(int value) => OnPropertyChanged(nameof(TrayTooltip));

    partial void OnSelectedNavChanged(NavItem? value)
    {
        if (value is not null) NavigateTo(value.Page);
    }

    partial void OnSearchTextChanged(string value)
    {
        Feed.Search = value;
        if (value.Length > 0 && SelectedNav?.Page != NavPage.Feed) NavigateTo(NavPage.Feed);
    }

    public override Task ActivateAsync() => Task.WhenAll(Feed.ActivateAsync(), UpdateUnreadAsync());

    public void NavigateTo(NavPage page)
    {
        ViewModelBase target = page switch
        {
            NavPage.Feed => Feed,
            NavPage.Exploited => Exploited,
            NavPage.Briefing => Briefing,
            _ => Settings,
        };
        var item = NavItems.First(n => n.Page == page);
        if (!ReferenceEquals(SelectedNav, item)) { SelectedNav = item; return; } // re-enters via OnSelectedNavChanged
        _beforeDetail = null;
        Current = target;
        _ = target.ActivateAsync();
    }

    public async void ShowCve(string cveId, string? alertId = null)
    {
        _controller.ShowWindow();
        if (Current is not CveDetailViewModel) _beforeDetail = Current;
        // The alert (if still in the inbox) tells the page which changes triggered it.
        var detail = ActivatorUtilities.CreateInstance<CveDetailViewModel>(_sp, cveId, (Action)Back, new CveOpenContext(Inbox.Find(alertId)?.Alert));
        Current = detail;
        try { await detail.ActivateAsync(); } catch (Exception) { /* detail shows its own not-found state */ }
    }

    public void Back()
    {
        if (Current is not CveDetailViewModel) return;
        Current = _beforeDetail ?? Feed;
        _beforeDetail = null;
        _ = Current.ActivateAsync();
    }

    [RelayCommand]
    public async Task RefreshAsync()
    {
        try { await _sync.RefreshAsync(); }
        catch (Exception ex) { Notifications.Post("Sync failed", ex.Message); }
    }

    [RelayCommand] private void ClearSearch() => SearchText = "";

    private void UpdateSync()
    {
        IsSyncing = _sync.IsSyncing;
        OnPropertyChanged(nameof(SyncText));
    }

    private void UpdateAi()
    {
        var (text, kind) = _dl.Status();
        AiStatus = text; AiStatusKind = kind;
    }

    public async Task UpdateUnreadAsync()
    {
        try { UnreadCritical = await _cves.CountUnreadCriticalAsync(); } catch (Exception) { }
    }
}
