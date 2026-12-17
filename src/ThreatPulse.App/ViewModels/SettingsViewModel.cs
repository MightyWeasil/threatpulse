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
public sealed record VendorSuggestion(string Name, int Count)
{
    public string Display => $"{Name} · {Count:N0} CVEs";
    public override string ToString() => Name;
}

/// <summary>One row of "Cloud AI (optional)": key, model, status, test.</summary>
public sealed partial class CloudProviderViewModel : ObservableObject
{
    private readonly ISecretStore _secrets;
    private readonly AppSettings _settings;
    private readonly Action _persist;
    private readonly Func<AiProviderKind, Task<(bool Ok, string Message)>> _test;
    private readonly IShell _shell;
    private readonly NotificationCenter _center;
    private readonly string _secretName;

    public CloudProviderViewModel(AiProviderKind kind, string name, string description, string defaultModel, string? keyUrl, bool needsKey,
        ISecretStore secrets, AppSettings settings, Action persist, Func<AiProviderKind, Task<(bool Ok, string Message)>> test, IShell shell, NotificationCenter center)
    {
        Kind = kind; Name = name; Description = description; DefaultModel = defaultModel; KeyUrl = keyUrl; NeedsKey = needsKey;
        _secrets = secrets; _settings = settings; _persist = persist; _test = test; _shell = shell; _center = center;
        _secretName = kind == AiProviderKind.ClaudeApi ? SecretNames.ClaudeApiKey : SecretNames.ProviderKey(kind);
        _apiKey = needsKey ? _secrets.Get(_secretName) ?? "" : "";
        _model = settings.CloudModels.GetValueOrDefault(kind) ?? "";
        _hasSavedKey = !string.IsNullOrWhiteSpace(_apiKey);
        SaveCommand = new RelayCommand(Save);
        TestCommand = new AsyncRelayCommand(TestAsync);
        GetKeyCommand = new RelayCommand(async () => { if (KeyUrl is not null) await _shell.OpenUrlAsync(KeyUrl); });
        UpdateStatus();
    }

    public AiProviderKind Kind { get; }
    public string Name { get; }
    public string Description { get; }
    public string DefaultModel { get; }
    public string? KeyUrl { get; }
    public bool NeedsKey { get; }
    public bool HasModelBox => Kind != AiProviderKind.ClaudeCode;
    public bool HasKeyLink => KeyUrl is not null;
    public string KeyLinkText => NeedsKey ? "Get a key" : "How to install";
    public string KeyPlaceholder => Kind == AiProviderKind.ClaudeApi ? "sk-ant-..." : "API key";
    public string Hint => NeedsKey ? "API key" : "Uses the claude program installed on this PC and your own Claude login.";

    [ObservableProperty] private string _apiKey = "";
    [ObservableProperty] private string _model = "";
    [ObservableProperty] private bool _hasSavedKey;
    [ObservableProperty] private bool _isTesting;
    [ObservableProperty] private string _statusKind = "off";
    [ObservableProperty] private string _statusText = "";
    private bool? _lastTestOk;
    private string? _lastTestMessage;

    public IRelayCommand SaveCommand { get; }
    public IAsyncRelayCommand TestCommand { get; }
    public IRelayCommand GetKeyCommand { get; }

    partial void OnModelChanged(string value)
    {
        var v = value.Trim();
        if (v.Length == 0) _settings.CloudModels.Remove(Kind); else _settings.CloudModels[Kind] = v;
        if (Kind == AiProviderKind.ClaudeApi && v.Length > 0) _settings.ClaudeSummaryModel = v;
        _persist();
    }

    private void Save()
    {
        if (!NeedsKey) return;
        var key = string.IsNullOrWhiteSpace(ApiKey) ? null : ApiKey.Trim();
        _secrets.Set(_secretName, key);
        HasSavedKey = key is not null;
        _lastTestOk = null; _lastTestMessage = null;
        UpdateStatus();
        _center.Post(key is null ? $"{Name} key removed" : $"{Name} key saved", "Stored in Windows Credential Manager.");
    }

    private async Task TestAsync()
    {
        if (ClaudeCode is not null) { await ClaudeCode.TestAsync(); return; } // the only billed check: runs on this button only
        if (NeedsKey && !string.IsNullOrWhiteSpace(ApiKey) && ApiKey.Trim() != _secrets.Get(_secretName)) Save();
        if (NeedsKey && !HasSavedKey) { _lastTestOk = false; _lastTestMessage = "Enter an API key first."; UpdateStatus(); return; }
        IsTesting = true; StatusKind = "busy"; StatusText = "Testing…";
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var (ok, message) = await _test(Kind).WaitAsync(cts.Token);
            _lastTestOk = ok; _lastTestMessage = message;
        }
        catch (Exception ex) { _lastTestOk = false; _lastTestMessage = ex is OperationCanceledException ? "The test timed out." : ex.Message; }
        finally { IsTesting = false; UpdateStatus(); }
    }

    private void UpdateStatus()
    {
        if (ClaudeCode is not null) return;
        if (_lastTestOk is { } ok) { StatusKind = ok ? "ok" : "bad"; StatusText = _lastTestMessage ?? (ok ? "Connected" : "Failed"); return; }
        if (NeedsKey) { StatusKind = HasSavedKey ? "saved" : "off"; StatusText = HasSavedKey ? "Key saved. Press Test to check it." : "No key yet."; }
        else { StatusKind = "off"; StatusText = "Press Test to check that Claude Code is installed and signed in."; }
    }
}

public sealed partial class ModelTierViewModel : ObservableObject
{
    private readonly ModelDownloadService _dl;
    private readonly HardwareInfo _hw;
    private readonly IModelCatalog _catalog;
    private readonly Action _changed;
    private readonly Func<bool> _bundledInUse;

    public ModelTierViewModel(ModelInfo info, ModelDownloadService dl, HardwareInfo hw, IModelCatalog catalog, bool recommended, Action changed,
        Func<bool> bundledInUse, Action useBundled)
    {
        Info = info; _dl = dl; _hw = hw; _catalog = catalog; IsRecommended = recommended; _changed = changed; _bundledInUse = bundledInUse;
        DownloadCommand = new RelayCommand(() => { _dl.Start(Info); });
        CancelCommand = new RelayCommand(_dl.Cancel);
        UseCommand = new RelayCommand(() => { _dl.SetActive(Info); useBundled(); _changed(); });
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
    /// <summary>The bundled model in use (not when "Use my own" is active).</summary>
    public bool IsActive => _bundledInUse() && _dl.Store.ActiveModel?.Id == Info.Id;
    public string TierTip => Glossary.Get("Glossary.Tier." + Info.Tier);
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
    partial void OnSelectedChanged(ProviderOption value) { if (value is not null) _set(Job, value.Kind); OnPropertyChanged(nameof(ShowClaudeWarning)); }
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
    private readonly ICveRepository _cves;
    private readonly AiHooks _hooks;
    private readonly IFilePicker _picker;
    private readonly IShell _shell;
    private bool _loading = true;
    private bool _syncingChips;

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
        ISummarizerRouter router, ModelDownloadService dl, IWatchlistRepository watch, IStartupRegistration startup, NotificationCenter center, INotifier notifier,
        ICveRepository cves, AiHooks hooks, IFilePicker picker, IShell shell, UpdateService updates, IServiceProvider? services = null)
    {
        _notifier = notifier; _cves = cves; _hooks = hooks; _picker = picker; _shell = shell; Updates = updates;
        _settings = settings; _secrets = secrets; _catalog = catalog; _probe = probe; _router = router;
        _dl = dl; _watch = watch; _startup = startup; _center = center;

        Hardware = _probe.Probe(_dl.Store.ModelsDirectory);
        HardwareText = DescribeHardware(Hardware);
        var rec = _catalog.Recommended(Hardware);
        foreach (var m in _catalog.All)
            Models.Add(new ModelTierViewModel(m, _dl, Hardware, _catalog, rec?.Id == m.Id, RefreshModels,
                () => _settings.Current.LocalEngineMode == LocalEngineMode.Bundled, UseBundled));
        _dl.Changed += (_, _) => Avalonia.Threading.Dispatcher.UIThread.Post(RefreshModels);

        var s = _settings.Current;
        NvdApiKey = _secrets.Get(SecretNames.NvdApiKey) ?? "";
        BuildProviders();
        BuildRouting();
        PauseAiOnBattery = s.PauseAiOnBattery;
        _pauseAiWhileGaming = s.PauseAiWhileGaming;
        _useGpuForLocalAi = s.UseGpuForLocalAi;
        IdleUnloadOptions = [new(1, "1 minute"), new(2, "2 minutes (default)"), new(5, "5 minutes"), new(10, "10 minutes")];
        _idleUnload = IdleUnloadOptions.OrderBy(o => Math.Abs(o.Value - s.EngineIdleUnloadMinutes)).First();
        foreach (var v in VendorCatalog.Common) { var p = new VendorPickViewModel(v); p.PropertyChanged += OnVendorChipChanged; CommonVendors.Add(p); }
        _ownModeIndex = s.LocalEngineMode switch { LocalEngineMode.OwnLlamaCpp => 1, LocalEngineMode.ExternalUrl => 2, _ => 0 };
        _ollamaUrl = string.IsNullOrWhiteSpace(s.OllamaUrl) ? "http://127.0.0.1:11434" : s.OllamaUrl;
        _selectedOllamaModel = s.OllamaModel;
        if (!string.IsNullOrWhiteSpace(s.OllamaModel)) OllamaModels.Add(s.OllamaModel);
        _ownLlamaServerPath = s.OwnLlamaServerPath ?? ""; _ownModelPath = s.OwnModelPath ?? "";
        _externalUrl = s.ExternalUrl ?? ""; _externalModel = s.ExternalModel ?? "";
        _externalApiKey = _secrets.Get(SecretNames.ExternalLocalApiKey) ?? "";
        _updateRepoUrl = s.UpdateRepoUrl ?? ""; _autoCheckUpdates = s.AutoCheckUpdates;
        Updates.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName is nameof(UpdateService.StatusText) or nameof(UpdateService.State) or nameof(UpdateService.IsBusy)
                or nameof(UpdateService.IsReady) or nameof(UpdateService.CanCheck) or nameof(UpdateService.CurrentVersion))
                Avalonia.Threading.Dispatcher.UIThread.Post(() => { OnPropertyChanged(nameof(UpdateStatusText)); OnPropertyChanged(nameof(CanCheckUpdates)); OnPropertyChanged(nameof(IsUpdateReady)); OnPropertyChanged(nameof(VersionText)); });
        };
        RefreshOptions = [new(5, "Every 5 minutes"), new(15, "Every 15 minutes"), new(30, "Every 30 minutes"), new(60, "Every hour"), new(180, "Every 3 hours")];
        _refresh = RefreshOptions.FirstOrDefault(o => o.Value == s.RefreshMinutes) ?? RefreshOptions[1];
        BackfillOptions = [new(1, "1 day"), new(3, "3 days"), new(7, "7 days"), new(14, "14 days"), new(30, "30 days")];
        _backfill = BackfillOptions.FirstOrDefault(o => o.Value == s.BackfillDays) ?? BackfillOptions[2];
        foreach (var f in DefaultFeeds.News) Feeds.Add(new FeedToggleViewModel(f, !s.DisabledFeeds.Contains(f.Name), OnFeedToggled));
        _quietStart = s.QuietStart.ToTimeSpan(); _quietEnd = s.QuietEnd.ToTimeSpan(); _briefingTime = s.BriefingTime.ToTimeSpan();
        _startWithWindows = _startup.IsSupported ? _startup.IsEnabled() : s.StartWithWindows;
        _themeIndex = Array.IndexOf(ThemeOptions, s.Theme) is var i and >= 0 ? i : 0;
        InitFeedsAndEmail(services);
        InitModelFolder(services);
        InitReportBug(services);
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

    public ObservableCollection<CloudProviderViewModel> Providers { get; } = [];
    public ObservableCollection<VendorPickViewModel> CommonVendors { get; } = [];
    public IReadOnlyList<IntOption> IdleUnloadOptions { get; }
    public UpdateService Updates { get; }

    [ObservableProperty] private bool _pauseAiOnBattery;
    [ObservableProperty] private bool _pauseAiWhileGaming;
    [ObservableProperty] private bool _useGpuForLocalAi;
    [ObservableProperty] private IntOption _idleUnload;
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
    [ObservableProperty] private IReadOnlyList<VendorSuggestion> _vendorSuggestions = [];
    private IReadOnlyList<VendorSuggestion> _allSuggestions = [];

    private void RefreshModels()
    {
        foreach (var m in Models) m.Refresh();
        if (!_dl.IsDownloading) RefreshModelFolder();
        OnPropertyChanged(nameof(IsDownloadActive));
        OnPropertyChanged(nameof(DownloadError));
        OnPropertyChanged(nameof(HasDownloadError));
    }

    public override async Task ActivateAsync()
    {
        RefreshModels();
        _ = RefreshClaudeCodeAsync();
        await LoadWatchlistAsync();
        await LoadSuggestionsAsync();
    }

    private async Task LoadSuggestionsAsync()
    {
        try
        {
            var top = await _cves.GetTopVendorsAsync(200);
            _allSuggestions = top.Where(v => !string.IsNullOrWhiteSpace(v.Vendor))
                .Select(v => new VendorSuggestion(Format.TitleCase(v.Vendor), v.Count)).ToList();
            VendorSuggestions = NewWatchKind == 0 ? _allSuggestions : [];
        }
        catch (Exception) { /* suggestions are a convenience only */ }
    }

    partial void OnNewWatchKindChanged(int value) => VendorSuggestions = value == 0 ? _allSuggestions : [];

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
    partial void OnPauseAiWhileGamingChanged(bool value) { _settings.Current.PauseAiWhileGaming = value; Persist(); }
    partial void OnUseGpuForLocalAiChanged(bool value) { _settings.Current.UseGpuForLocalAi = value; Persist(); }
    partial void OnIdleUnloadChanged(IntOption value) { if (value is null) return; _settings.Current.EngineIdleUnloadMinutes = value.Value; Persist(); }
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
    private void OnFeedToggled(string name, bool enabled)
    {
        var d = _settings.Current.DisabledFeeds;
        d.Remove(name);
        if (!enabled) d.Add(name);
        Persist();
    }

    private void BuildProviders()
    {
        void Add(AiProviderKind k, string name, string desc, string model, string? url, bool needsKey = true) =>
            Providers.Add(new CloudProviderViewModel(k, name, desc, model, url, needsKey, _secrets, _settings.Current, Persist, _hooks.TestProvider, _shell, _center));
        Add(AiProviderKind.ClaudeCode, "Claude Code (installed CLI)", "Runs your installed Claude Code on your own login.", "", "https://claude.com/product/claude-code", needsKey: false);
        AttachClaudeCodeTile(Providers[0]);
        Add(AiProviderKind.ClaudeApi, "Claude (API key)", "Anthropic's Claude through your API key.", "claude-haiku-5-5", "https://platform.claude.com/settings/keys");
        // OpenAI-compatible providers: names, default models and key pages from the verified catalog in Core.
        var blurbs = new Dictionary<AiProviderKind, string>
        {
            [AiProviderKind.OpenAI] = "GPT models through your OpenAI API key.",
            [AiProviderKind.DeepSeek] = "Low-cost models through your DeepSeek API key.",
            [AiProviderKind.Gemini] = "Gemini models through a Google AI Studio key.",
            [AiProviderKind.Mistral] = "Mistral models through your Mistral API key.",
            [AiProviderKind.OpenRouter] = "Many models behind one OpenRouter key.",
        };
        foreach (var p in CloudProviderCatalog.All)
            Add(p.Kind, p.DisplayName, blurbs.GetValueOrDefault(p.Kind, ""), p.DefaultModel, p.KeyPageUrl);
    }

    private void BuildRouting()
    {
        // Local plus every cloud provider; a failing provider falls back to the local model.
        var options = new List<ProviderOption> { new(AiProviderKind.Local, "Local model") };
        options.AddRange(Providers.Select(p => new ProviderOption(p.Kind, p.Name.Replace(" (API key)", "").Replace(" (installed CLI)", ""))));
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
    private void SaveNvdKey()
    {
        _secrets.Set(SecretNames.NvdApiKey, string.IsNullOrWhiteSpace(NvdApiKey) ? null : NvdApiKey.Trim());
        _center.Post("NVD API key saved", "Syncs will use the faster rate limit.");
    }

    private async Task LoadWatchlistAsync()
    {
        var items = await _watch.GetAllAsync();
        Watchlist.Clear();
        foreach (var w in items) Watchlist.Add(new WatchChipViewModel(w, RemoveWatchAsync));
        SyncChips();
    }

    /// <summary>Marks the common-vendor chips that are on the watchlist (without adding or removing anything).</summary>
    private void SyncChips()
    {
        _syncingChips = true;
        foreach (var c in CommonVendors)
            c.IsSelected = Watchlist.Any(w => w.Item.Kind == WatchKind.Vendor && w.Item.Value.Equals(c.Name, StringComparison.OrdinalIgnoreCase));
        _syncingChips = false;
    }

    private async void OnVendorChipChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (_syncingChips || e.PropertyName != nameof(VendorPickViewModel.IsSelected) || sender is not VendorPickViewModel chip) return;
        try
        {
            if (chip.IsSelected) await _watch.AddAsync(WatchKind.Vendor, chip.Name);
            else foreach (var w in Watchlist.Where(w => w.Item.Kind == WatchKind.Vendor && w.Item.Value.Equals(chip.Name, StringComparison.OrdinalIgnoreCase)).ToList())
                await _watch.RemoveAsync(w.Item.Id);
            await LoadWatchlistAsync();
        }
        catch (Exception ex) { _center.Post("Watchlist not updated", ex.Message); }
    }

    private async Task RemoveWatchAsync(WatchChipViewModel chip)
    {
        await _watch.RemoveAsync(chip.Item.Id);
        Watchlist.Remove(chip);
        SyncChips();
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

    // ---- "Use my own" local AI ---------------------------------------------
    public string[] OwnModes { get; } = ["Ollama", "My own llama.cpp", "Other local server"];
    public ObservableCollection<string> OllamaModels { get; } = [];

    [ObservableProperty] private int _ownModeIndex;
    [ObservableProperty] private string _ollamaUrl = "";
    [ObservableProperty] private string? _selectedOllamaModel;
    [ObservableProperty] private string _ollamaStatus = "";
    [ObservableProperty] private bool _isDetecting;
    [ObservableProperty] private string _ownLlamaServerPath = "";
    [ObservableProperty] private string _ownModelPath = "";
    [ObservableProperty] private string _externalUrl = "";
    [ObservableProperty] private string _externalModel = "";
    [ObservableProperty] private string _externalApiKey = "";
    [ObservableProperty] private string _ownStatus = "";

    public bool IsOllamaMode => OwnModeIndex == 0;
    public bool IsOwnLlamaMode => OwnModeIndex == 1;
    public bool IsExternalMode => OwnModeIndex == 2;
    public bool OwnInUse => _settings.Current.LocalEngineMode != LocalEngineMode.Bundled;
    public string OwnInUseText => _settings.Current.LocalEngineMode switch
    {
        LocalEngineMode.Ollama => $"In use: Ollama{ModelSuffix(_settings.Current.OllamaModel)}",
        LocalEngineMode.OwnLlamaCpp => $"In use: my own llama.cpp{ModelSuffix(string.IsNullOrEmpty(_settings.Current.OwnModelPath) ? null : Path.GetFileName(_settings.Current.OwnModelPath))}",
        LocalEngineMode.ExternalUrl => $"In use: local server{ModelSuffix(_settings.Current.ExternalModel)}",
        _ => "",
    };
    private static string ModelSuffix(string? m) => string.IsNullOrWhiteSpace(m) ? "" : $" · {m}";

    partial void OnOwnModeIndexChanged(int value)
    {
        OnPropertyChanged(nameof(IsOllamaMode)); OnPropertyChanged(nameof(IsOwnLlamaMode)); OnPropertyChanged(nameof(IsExternalMode));
        OwnStatus = "";
    }
    partial void OnOllamaUrlChanged(string value) { _settings.Current.OllamaUrl = value.Trim(); Persist(); }
    partial void OnSelectedOllamaModelChanged(string? value) { if (!_loading && value is not null) { _settings.Current.OllamaModel = value; Persist(); } }
    partial void OnOwnLlamaServerPathChanged(string value) { _settings.Current.OwnLlamaServerPath = string.IsNullOrWhiteSpace(value) ? null : value.Trim(); Persist(); }
    partial void OnOwnModelPathChanged(string value) { _settings.Current.OwnModelPath = string.IsNullOrWhiteSpace(value) ? null : value.Trim(); Persist(); }
    partial void OnExternalUrlChanged(string value) { _settings.Current.ExternalUrl = string.IsNullOrWhiteSpace(value) ? null : value.Trim(); Persist(); }
    partial void OnExternalModelChanged(string value) { _settings.Current.ExternalModel = string.IsNullOrWhiteSpace(value) ? null : value.Trim(); Persist(); }
    partial void OnExternalApiKeyChanged(string value)
    {
        if (_loading) return;
        _secrets.Set(SecretNames.ExternalLocalApiKey, string.IsNullOrWhiteSpace(value) ? null : value.Trim());
    }

    private void UseBundled()
    {
        if (_settings.Current.LocalEngineMode == LocalEngineMode.Bundled) return;
        _settings.Current.LocalEngineMode = LocalEngineMode.Bundled;
        Persist(); RefreshModels();
    }

    /// <summary>Asks Ollama for its installed models (GET /api/tags through the injected hook).</summary>
    [RelayCommand]
    private async Task DetectOllamaAsync()
    {
        IsDetecting = true; OllamaStatus = "Looking for Ollama…";
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var names = await _hooks.ListOllamaModels(OllamaUrl.Trim()).WaitAsync(cts.Token);
            var keep = SelectedOllamaModel ?? _settings.Current.OllamaModel;
            OllamaModels.Clear();
            foreach (var n in names) OllamaModels.Add(n);
            SelectedOllamaModel = keep is not null && names.Contains(keep) ? keep : names.FirstOrDefault();
            OllamaStatus = names.Count == 0 ? "Ollama is running but has no models yet. Run: ollama pull llama3.2"
                : $"Found Ollama with {names.Count} model{(names.Count == 1 ? "" : "s")}.";
        }
        catch (Exception ex)
        {
            OllamaStatus = ex is OperationCanceledException ? "Ollama did not answer in time." : $"Could not reach Ollama at {OllamaUrl.Trim()}. Is it running? ({ex.Message})";
        }
        finally { IsDetecting = false; }
    }

    [RelayCommand]
    private async Task BrowseLlamaServerAsync()
    {
        var f = await _picker.PickFileAsync("Choose llama-server", "llama-server", "llama-server.exe", "llama-server");
        if (f is not null) OwnLlamaServerPath = f;
    }

    [RelayCommand]
    private async Task BrowseModelAsync()
    {
        var f = await _picker.PickFileAsync("Choose a GGUF model", "GGUF model", "*.gguf");
        if (f is not null) OwnModelPath = f;
    }

    /// <summary>Makes the chosen "my own" setup the local AI (AppSettings.LocalEngineMode).</summary>
    [RelayCommand]
    private void UseOwn()
    {
        var s = _settings.Current;
        LocalEngineMode mode;
        switch (OwnModeIndex)
        {
            case 0:
                if (string.IsNullOrWhiteSpace(SelectedOllamaModel)) { OwnStatus = "Press Detect and choose a model first."; return; }
                s.OllamaUrl = OllamaUrl.Trim(); s.OllamaModel = SelectedOllamaModel; mode = LocalEngineMode.Ollama; break;
            case 1:
                if (string.IsNullOrWhiteSpace(OwnLlamaServerPath) || string.IsNullOrWhiteSpace(OwnModelPath)) { OwnStatus = "Choose both llama-server and a .gguf model file first."; return; }
                mode = LocalEngineMode.OwnLlamaCpp; break;
            default:
                if (string.IsNullOrWhiteSpace(ExternalUrl)) { OwnStatus = "Enter the server address first."; return; }
                _secrets.Set(SecretNames.ExternalLocalApiKey, string.IsNullOrWhiteSpace(ExternalApiKey) ? null : ExternalApiKey.Trim());
                mode = LocalEngineMode.ExternalUrl; break;
        }
        s.LocalEngineMode = mode;
        _settings.Save();
        // LocalEngineSwitch applies the new mode on the next request (ApplyModeAsync stops the old engine).
        OwnStatus = "Done. ThreatPulse will use this for summaries.";
        RefreshModels();
        OnPropertyChanged(nameof(OwnInUse)); OnPropertyChanged(nameof(OwnInUseText));
        _center.Post("Using your own local AI", OwnInUseText.Replace("In use: ", ""));
    }

    // ---- Updates --------------------------------------------------------------
    [ObservableProperty] private string _updateRepoUrl = "";
    [ObservableProperty] private bool _autoCheckUpdates;
    public string VersionText => $"Version {Updates.CurrentVersion}";
    public string UpdateStatusText => Updates.StatusText;
    public bool CanCheckUpdates => Updates.CanCheck && Updates.IsEnabled;
    public bool IsUpdateReady => Updates.IsReady;

    partial void OnUpdateRepoUrlChanged(string value)
    {
        _settings.Current.UpdateRepoUrl = string.IsNullOrWhiteSpace(value) ? null : value.Trim();
        Persist();
        if (!_loading) { Updates.Refresh(); OnPropertyChanged(nameof(UpdateStatusText)); OnPropertyChanged(nameof(CanCheckUpdates)); }
    }
    partial void OnAutoCheckUpdatesChanged(bool value) { _settings.Current.AutoCheckUpdates = value; Persist(); }

    [RelayCommand]
    private async Task CheckUpdatesAsync()
    {
        await Updates.CheckAsync(manual: true);
        OnPropertyChanged(nameof(UpdateStatusText)); OnPropertyChanged(nameof(CanCheckUpdates)); OnPropertyChanged(nameof(IsUpdateReady));
    }

    [RelayCommand] private void RestartToUpdate() => Updates.RestartToUpdate();
}
