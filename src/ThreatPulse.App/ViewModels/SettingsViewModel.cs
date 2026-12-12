using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ThreatPulse.App.Services;
using ThreatPulse.Core;
using ThreatPulse.Core.Ai;
using ThreatPulse.Core.Data;
using ThreatPulse.Core.Feeds;
using ThreatPulse.Core.LocalAi;
using ThreatPulse.Core.Models;

namespace ThreatPulse.App.ViewModels;

public sealed record IntOption(int Value, string Label) { public override string ToString() => Label; }
public sealed record ProviderOption(AiProviderKind Kind, string Label) { public override string ToString() => Label; }

public sealed partial class ModelTierViewModel : ObservableObject
{
    private readonly ModelDownloadService _dl;
    private readonly HardwareInfo _hw;
    private readonly IModelCatalog _catalog;
    private readonly Action _changed;

    public ModelTierViewModel(ModelInfo info, ModelDownloadService dl, HardwareInfo hw, IModelCatalog catalog, bool recommended, Action changed)
    {
        Info = info; _dl = dl; _hw = hw; _catalog = catalog; IsRecommended = recommended; _changed = changed;
        DownloadCommand = new RelayCommand(() => { _dl.Start(Info); });
        CancelCommand = new RelayCommand(_dl.Cancel);
        UseCommand = new RelayCommand(() => { _dl.SetActive(Info); _changed(); });
        DeleteCommand = new RelayCommand(() => { _dl.Delete(Info); _changed(); });
    }

    public ModelInfo Info { get; }
    public bool IsRecommended { get; }
    public string Name => Info.DisplayName;
    public string SizeText => Format.Bytes(Info.SizeBytes);
    public string Description => Info.Tier switch
    {
        ModelTier.Basic => "Fastest. Runs on almost any PC; good for short summaries.",
        ModelTier.Standard => "Balanced quality and speed for everyday use.",
        ModelTier.High => "Noticeably better analysis and briefings. Best with a graphics card.",
        _ => "Best local quality. Needs a high-end graphics card.",
    };
    /// <summary>Mirrors ModelCatalog.CanRun: Basic = RAM; Standard = RAM or GPU; High/Max = GPU memory.</summary>
    public string Requirement
    {
        get
        {
            var ram = Format.Gb(Info.MinRamBytes);
            var vram = Format.Gb(Info.MinVramBytes);
            return Info.Tier switch
            {
                ModelTier.Basic => $"Needs {ram} RAM",
                ModelTier.Standard => $"Needs {ram} RAM or a graphics card with {vram}",
                _ => $"Needs a graphics card with {vram} or more",
            };
        }
    }
    public bool CanRun => _catalog.CanRun(Info, _hw);
    public bool IsInstalled => _dl.Store.IsInstalled(Info);
    public bool IsActive => _dl.Store.ActiveModel?.Id == Info.Id;
    public bool IsDownloading => _dl.Current?.Id == Info.Id;
    public bool CanDownload => !IsInstalled && !IsDownloading;
    public bool CanUse => IsInstalled && !IsActive;
    public double Percent => IsDownloading ? _dl.Fraction * 100 : 0;
    public string ProgressText => IsDownloading
        ? $"{_dl.Percent}%  ·  {Format.Bytes((long)(_dl.Fraction * Info.SizeBytes))} of {SizeText}" + (_dl.BytesPerSecond > 0 ? $"  ·  {Format.Bytes((long)_dl.BytesPerSecond)}/s" : "")
        : "";
    public bool DownloadEnabled => _dl.Current is null;
    public IRelayCommand DownloadCommand { get; }
    public IRelayCommand CancelCommand { get; }
    public IRelayCommand UseCommand { get; }
    public IRelayCommand DeleteCommand { get; }

    public void Refresh()
    {
        foreach (var p in new[] { nameof(IsInstalled), nameof(IsActive), nameof(IsDownloading), nameof(CanDownload), nameof(CanUse),
                     nameof(Percent), nameof(ProgressText), nameof(DownloadEnabled) })
            OnPropertyChanged(p);
    }
}

public sealed partial class RoutingRowViewModel : ObservableObject
{
    private readonly Action<AiJob, AiProviderKind> _set;
    public RoutingRowViewModel(AiJob job, string label, IReadOnlyList<ProviderOption> options, AiProviderKind current, Action<AiJob, AiProviderKind> set)
    {
        Job = job; Label = label; Options = options; _set = set;
        _selected = options.FirstOrDefault(o => o.Kind == current) ?? options[0];
    }
    public AiJob Job { get; }
    public string Label { get; }
    public IReadOnlyList<ProviderOption> Options { get; }
    [ObservableProperty] private ProviderOption _selected;
    partial void OnSelectedChanged(ProviderOption value) { if (value is not null) _set(Job, value.Kind); }
}

public sealed partial class FeedToggleViewModel : ObservableObject
{
    private readonly Action<string, bool> _changed;
    public FeedToggleViewModel(FeedSource feed, bool enabled, Action<string, bool> changed)
    {
        Name = feed.Name; Url = feed.Url; _enabled = enabled; _changed = changed;
    }
    public string Name { get; }
    public string Url { get; }
    [ObservableProperty] private bool _enabled;
    partial void OnEnabledChanged(bool value) => _changed(Name, value);
}

public sealed class WatchChipViewModel
{
    public WatchChipViewModel(WatchItem item, Func<WatchChipViewModel, Task> remove)
    {
        Item = item;
        RemoveCommand = new AsyncRelayCommand(() => remove(this));
    }
    public WatchItem Item { get; }
    public string Label => Item.Value;
    public string KindText => Item.Kind.ToString().ToLowerInvariant();
    public IRelayCommand RemoveCommand { get; }
}

public sealed partial class SettingsViewModel : ViewModelBase
{
    private readonly SettingsService _settings;
    private readonly ISecretStore _secrets;
    private readonly IModelCatalog _catalog;
    private readonly IHardwareProbe _probe;
    private readonly ISummarizerRouter _router;
    private readonly ModelDownloadService _dl;
    private readonly IWatchlistRepository _watch;
    private readonly IStartupRegistration _startup;
    private readonly NotificationCenter _center;
    private bool _loading = true;

    private readonly INotifier _notifier;
    [ObservableProperty] private string _testNotificationText = "";

    [RelayCommand]
    private void SendTestNotification()
    {
        _notifier.ShowTest(new Alert(AlertKind.BigNews, "ThreatPulse test notification",
            "Notifications are working. Alerts for your watchlist will look like this."));
        TestNotificationText = OperatingSystem.IsWindows()
            ? "Sent. If no Windows notification appeared, check Settings > System > Notifications and Focus assist."
            : "Sent to the in-app notification area.";
    }

    public SettingsViewModel(SettingsService settings, ISecretStore secrets, IModelCatalog catalog, IHardwareProbe probe,
        ISummarizerRouter router, ModelDownloadService dl, IWatchlistRepository watch, IStartupRegistration startup, NotificationCenter center, INotifier notifier)
    {
        _notifier = notifier;
        _settings = settings; _secrets = secrets; _catalog = catalog; _probe = probe; _router = router;
        _dl = dl; _watch = watch; _startup = startup; _center = center;

        Hardware = _probe.Probe(_dl.Store.ModelsDirectory);
        HardwareText = DescribeHardware(Hardware);
        var rec = _catalog.Recommended(Hardware);
        foreach (var m in _catalog.All) Models.Add(new ModelTierViewModel(m, _dl, Hardware, _catalog, rec?.Id == m.Id, RefreshModels));
        _dl.Changed += (_, _) => Avalonia.Threading.Dispatcher.UIThread.Post(RefreshModels);

        var s = _settings.Current;
        ClaudeApiKey = _secrets.Get(SecretNames.ClaudeApiKey) ?? "";
        NvdApiKey = _secrets.Get(SecretNames.NvdApiKey) ?? "";
        UseClaudeCode = s.AiRouting.Values.Any(v => v == AiProviderKind.ClaudeCode);
        BuildRouting();
        PauseAiOnBattery = s.PauseAiOnBattery;
        RefreshOptions = [new(5, "Every 5 minutes"), new(15, "Every 15 minutes"), new(30, "Every 30 minutes"), new(60, "Every hour"), new(180, "Every 3 hours")];
        _refresh = RefreshOptions.FirstOrDefault(o => o.Value == s.RefreshMinutes) ?? RefreshOptions[1];
        BackfillOptions = [new(1, "1 day"), new(3, "3 days"), new(7, "7 days"), new(14, "14 days"), new(30, "30 days")];
        _backfill = BackfillOptions.FirstOrDefault(o => o.Value == s.BackfillDays) ?? BackfillOptions[2];
        foreach (var f in DefaultFeeds.News) Feeds.Add(new FeedToggleViewModel(f, !s.DisabledFeeds.Contains(f.Name), OnFeedToggled));
        _quietStart = s.QuietStart.ToTimeSpan(); _quietEnd = s.QuietEnd.ToTimeSpan(); _briefingTime = s.BriefingTime.ToTimeSpan();
        _startWithWindows = _startup.IsSupported ? _startup.IsEnabled() : s.StartWithWindows;
        _themeIndex = Array.IndexOf(ThemeOptions, s.Theme) is var i and >= 0 ? i : 0;
        _loading = false;
    }

    public HardwareInfo Hardware { get; }
    public string HardwareText { get; }
    public ObservableCollection<ModelTierViewModel> Models { get; } = [];
    public ObservableCollection<RoutingRowViewModel> Routing { get; } = [];
    public ObservableCollection<FeedToggleViewModel> Feeds { get; } = [];
    public ObservableCollection<WatchChipViewModel> Watchlist { get; } = [];
    public IReadOnlyList<IntOption> RefreshOptions { get; }
    public IReadOnlyList<IntOption> BackfillOptions { get; }
    public string[] ThemeOptions { get; } = ["System", "Light", "Dark"];
    public string[] WatchKinds { get; } = ["Vendor", "Product", "Keyword"];
    public bool StartupSupported => _startup.IsSupported;
    public bool IsDownloadActive => _dl.IsDownloading;
    public string? DownloadError => _dl.Error;
    public bool HasDownloadError => !string.IsNullOrEmpty(_dl.Error);

    [ObservableProperty] private string _claudeApiKey = "";
    [ObservableProperty] private bool _useClaudeCode;
    [ObservableProperty] private bool _pauseAiOnBattery;
    [ObservableProperty] private string? _testResult;
    [ObservableProperty] private bool _isTesting;
    [ObservableProperty] private string _nvdApiKey = "";
    [ObservableProperty] private IntOption _refresh;
    [ObservableProperty] private IntOption _backfill;
    [ObservableProperty] private TimeSpan? _quietStart;
    [ObservableProperty] private TimeSpan? _quietEnd;
    [ObservableProperty] private TimeSpan? _briefingTime;
    [ObservableProperty] private bool _startWithWindows;
    [ObservableProperty] private int _themeIndex;
    [ObservableProperty] private int _newWatchKind;
    [ObservableProperty] private string _newWatchValue = "";

    private void RefreshModels()
    {
        foreach (var m in Models) m.Refresh();
        OnPropertyChanged(nameof(IsDownloadActive));
        OnPropertyChanged(nameof(DownloadError));
        OnPropertyChanged(nameof(HasDownloadError));
    }

    public override async Task ActivateAsync()
    {
        RefreshModels();
        await LoadWatchlistAsync();
    }

    private static string DescribeHardware(HardwareInfo hw)
    {
        var gpu = hw.Gpus.Count == 0 ? "no dedicated GPU"
            : hw.BestVramBytes > 0 ? $"{hw.Gpus.OrderByDescending(g => g.DedicatedVramBytes).First().Name} {Format.Gb(hw.BestVramBytes)}"
            : hw.Gpus[0].Name;
        return $"{Format.Gb(hw.TotalRamBytes)} RAM · {gpu}";
    }

    // ---- Persist helpers -------------------------------------------------
    private void Persist() { if (!_loading) _settings.Save(); }

    partial void OnPauseAiOnBatteryChanged(bool value) { _settings.Current.PauseAiOnBattery = value; Persist(); }
    partial void OnRefreshChanged(IntOption value) { if (value is null) return; _settings.Current.RefreshMinutes = value.Value; Persist(); }
    partial void OnBackfillChanged(IntOption value) { if (value is null) return; _settings.Current.BackfillDays = value.Value; Persist(); }
    partial void OnQuietStartChanged(TimeSpan? value) { if (value is { } v) { _settings.Current.QuietStart = TimeOnly.FromTimeSpan(v); Persist(); } }
    partial void OnQuietEndChanged(TimeSpan? value) { if (value is { } v) { _settings.Current.QuietEnd = TimeOnly.FromTimeSpan(v); Persist(); } }
    partial void OnBriefingTimeChanged(TimeSpan? value) { if (value is { } v) { _settings.Current.BriefingTime = TimeOnly.FromTimeSpan(v); Persist(); } }
    partial void OnStartWithWindowsChanged(bool value)
    {
        _settings.Current.StartWithWindows = value;
        if (!_loading) _startup.SetEnabled(value);
        Persist();
    }
    partial void OnThemeIndexChanged(int value)
    {
        if (value < 0) return;
        _settings.Current.Theme = ThemeOptions[value];
        Persist();
        if (!_loading) _settings.ApplyTheme();
    }
    partial void OnUseClaudeCodeChanged(bool value)
    {
        if (!value)
            foreach (var j in _settings.Current.AiRouting.Where(kv => kv.Value == AiProviderKind.ClaudeCode).Select(kv => kv.Key).ToList())
                _settings.Current.AiRouting[j] = AiProviderKind.Local;
        if (!_loading) { Persist(); BuildRouting(); }
    }

    private void OnFeedToggled(string name, bool enabled)
    {
        var d = _settings.Current.DisabledFeeds;
        d.Remove(name);
        if (!enabled) d.Add(name);
        Persist();
    }

    private void BuildRouting()
    {
        var options = new List<ProviderOption> { new(AiProviderKind.Local, "Local model"), new(AiProviderKind.ClaudeApi, "Claude API") };
        if (UseClaudeCode) options.Add(new(AiProviderKind.ClaudeCode, "Claude Code"));
        Routing.Clear();
        (AiJob, string)[] jobs = [(AiJob.CveSummary, "CVE summaries"), (AiJob.NewsSummary, "News summaries"), (AiJob.Briefing, "Daily briefing"), (AiJob.Ask, "Ask AI")];
        foreach (var (job, label) in jobs)
        {
            var cur = _settings.Current.AiRouting.GetValueOrDefault(job, AiProviderKind.Local);
            Routing.Add(new RoutingRowViewModel(job, label, options, cur, (j, k) =>
            {
                _settings.Current.AiRouting[j] = k; Persist();
            }));
        }
    }

    // ---- Commands --------------------------------------------------------
    [RelayCommand]
    private void SaveClaudeKey()
    {
        _secrets.Set(SecretNames.ClaudeApiKey, string.IsNullOrWhiteSpace(ClaudeApiKey) ? null : ClaudeApiKey.Trim());
        _center.Post("Claude API key saved", "Stored in Windows Credential Manager.");
    }

    [RelayCommand]
    private void SaveNvdKey()
    {
        _secrets.Set(SecretNames.NvdApiKey, string.IsNullOrWhiteSpace(NvdApiKey) ? null : NvdApiKey.Trim());
        _center.Post("NVD API key saved", "Syncs will use the faster rate limit.");
    }

    [RelayCommand]
    private async Task TestConnectionAsync()
    {
        IsTesting = true; TestResult = null;
        try
        {
            _secrets.Set(SecretNames.ClaudeApiKey, string.IsNullOrWhiteSpace(ClaudeApiKey) ? null : ClaudeApiKey.Trim());
            var s = _router.For(AiJob.Ask);
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var ok = await s.IsAvailableAsync(cts.Token);
            TestResult = ok ? $"Connected: {s.DisplayName} is available." : $"{s.DisplayName} is not available. Check the key or installation.";
        }
        catch (Exception ex) { TestResult = $"Test failed: {ex.Message}"; }
        finally { IsTesting = false; }
    }

    private async Task LoadWatchlistAsync()
    {
        var items = await _watch.GetAllAsync();
        Watchlist.Clear();
        foreach (var w in items) Watchlist.Add(new WatchChipViewModel(w, RemoveWatchAsync));
    }

    private async Task RemoveWatchAsync(WatchChipViewModel chip)
    {
        await _watch.RemoveAsync(chip.Item.Id);
        Watchlist.Remove(chip);
    }

    [RelayCommand]
    private async Task AddWatchAsync()
    {
        var v = NewWatchValue.Trim();
        if (v.Length == 0) return;
        await _watch.AddAsync((WatchKind)NewWatchKind, v);
        NewWatchValue = "";
        await LoadWatchlistAsync();
    }
}
