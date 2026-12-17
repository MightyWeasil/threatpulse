using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ThreatPulse.App.Services;
using ThreatPulse.Core;
using ThreatPulse.Core.Data;
using ThreatPulse.Core.Models;

namespace ThreatPulse.App.ViewModels;

/// <summary>
/// The Live feed. CVEs and news are two independent panes (own paging, scrolling and "new items" state).
/// "All" shows both stacked (CVEs on top, news below, resizable); "CVEs" or "News" shows one pane full height.
/// Severity / exploited filters apply to CVEs only; vendor, search and date range apply to both.
/// </summary>
/// <summary>One checkbox in the severity flyout.</summary>
public sealed partial class SeverityOptionViewModel : ObservableObject
{
    public SeverityOptionViewModel(Severity severity)
    {
        Severity = severity;
        Label = severity == Severity.None ? "Not scored" : severity.ToString();
        Brush = Format.SeverityBrush(severity);
        Tip = Format.SeverityTip(severity);
    }
    public Severity Severity { get; }
    public string Label { get; }
    public Avalonia.Media.IBrush Brush { get; }
    public string Tip { get; }
    [ObservableProperty] private bool _isChecked = true;
}

public sealed partial class LiveFeedViewModel : ViewModelBase
{
    private readonly ICveRepository _cves;
    private readonly INewsRepository _news;
    private readonly AppController _controller;
    private readonly IShell _shell;
    private readonly ISyncService _syncSvc;
    private readonly AlertInbox? _inbox;
    private readonly NotificationCenter? _center;
    private CancellationTokenSource? _debounce;
    private bool _initialized;
    private readonly AppSettings _appSettings;
    private readonly SettingsService _settingsStore;

    private static readonly FeedSort[] SortValues = [FeedSort.Newest, FeedSort.Oldest, FeedSort.Severity, FeedSort.Epss, FeedSort.RecentlyUpdated];
    public string[] SortOptions { get; } = ["Newest first", "Oldest first", "Most severe", "Highest EPSS", "Recently updated"];
    [ObservableProperty] private int _sortIndex;
    public FeedSort Sort => SortValues[Math.Clamp(SortIndex, 0, SortValues.Length - 1)];
    /// <summary>News only supports Newest/Oldest; other CVE sorts fall back to newest for the news pane.</summary>
    public bool HasNewsSortNote => Sort is not (FeedSort.Newest or FeedSort.Oldest);
    public bool ShowNewsNoteOnly => HasNewsSortNote && !IsSplit;
    public string NewsSortNote => "Sort applies to CVEs only; news is newest first.";
    partial void OnSortIndexChanged(int value)
    {
        OnPropertyChanged(nameof(HasNewsSortNote)); OnPropertyChanged(nameof(ShowNewsNoteOnly));
        if (_appSettings.FeedSort != Sort) { _appSettings.FeedSort = Sort; _settingsStore.Save(); }
        Schedule(cves: true, news: true);
    }

    public LiveFeedViewModel(ICveRepository cves, INewsRepository news, AppController controller, IShell shell, ISyncService sync, AppSettings settings, SettingsService settingsStore, AlertInbox? inbox = null, NotificationCenter? center = null)
    {
        _inbox = inbox; _center = center;
        _showHidden = settings.ShowHidden;
        if (inbox is not null) inbox.Changed += () => Avalonia.Threading.Dispatcher.UIThread.Post(RefreshAlertMarkers);
        _appSettings = settings; _settingsStore = settingsStore;
        _sortIndex = Math.Max(0, Array.FindIndex(SortValues, v => v == settings.FeedSort));
        _cves = cves; _news = news; _controller = controller; _shell = shell; _syncSvc = sync;
        SeverityChoices = new[] { Severity.Critical, Severity.High, Severity.Medium, Severity.Low, Severity.None }
            .Select(v => new SeverityOptionViewModel(v)).ToList();
        foreach (var o in SeverityChoices) o.PropertyChanged += OnSeverityChoiceChanged;
        CvePane = new FeedPane("CVEs", FetchCvesAsync, () => EmptyTextFor("CVEs match these filters."));
        NewsPane = new FeedPane("News", FetchNewsAsync, () => EmptyTextFor("news stories in this date range."));
        _controller.ReadChanged += OnReadChanged;
        _controller.ChangesSeen += OnChangesSeen;
        CvePane.MarkAllAction = MarkAllCvesAsync;
        NewsPane.MarkAllAction = MarkAllNewsAsync;
        _controller.SummaryChanged += _ => OnDataChanged();
        sync.DataChanged += (_, _) => OnDataChanged();
        sync.StateChanged += (_, _) => { CvePane.RaiseEmptyText(); NewsPane.RaiseEmptyText(); };
    }

    public FeedPane CvePane { get; }
    public FeedPane NewsPane { get; }

    public string[] TypeOptions { get; } = ["All", "CVEs", "News"];
    /// <summary>Checkboxes of the severity flyout, most severe first.</summary>
    public IReadOnlyList<SeverityOptionViewModel> SeverityChoices { get; }
    public string[] RangeOptions { get; } = ["24 h", "7 days", "30 days"];

    [ObservableProperty] private int _typeIndex;
    /// <summary>The "Any" checkbox: ticked while every severity (incl. not scored) is ticked.</summary>
    [ObservableProperty] private bool _anySeverity = true;
    [ObservableProperty] private string _severityButtonText = "Severity: Any";
    private bool _severityBusy;
    [ObservableProperty] private bool _exploitedOnly;
    [ObservableProperty] private string _vendor = "";
    [ObservableProperty] private int _rangeIndex = 1;
    [ObservableProperty, NotifyPropertyChangedFor(nameof(IsDateWindowActive))] private string _search = "";
    /// <summary>The 24 h / 7 days / 30 days buttons apply unless a search is running (search covers all dates).</summary>
    public bool IsDateWindowActive => string.IsNullOrWhiteSpace(Search);
    /// <summary>The "Show hidden" checkbox (remembered in settings): hidden CVEs and news appear with a "Hidden" tag so they can be unhidden.</summary>
    [ObservableProperty] private bool _showHidden;
    partial void OnShowHiddenChanged(bool value)
    {
        if (_appSettings.ShowHidden != value) { _appSettings.ShowHidden = value; _settingsStore.Save(); }
        Schedule(cves: true, news: true);
    }

    public bool ShowCves => TypeIndex != 2;
    public bool ShowNews => TypeIndex != 1;
    public bool IsSplit => TypeIndex == 0;
    /// <summary>CVE-only filters are greyed out when only news is shown.</summary>
    public bool CveFiltersEnabled => ShowCves;
    public string CountText => TypeIndex switch
    {
        1 => CvePane.CountText,
        2 => NewsPane.CountText,
        _ => "",
    };

    partial void OnTypeIndexChanged(int value)
    {
        OnPropertyChanged(nameof(ShowCves)); OnPropertyChanged(nameof(ShowNews));
        OnPropertyChanged(nameof(IsSplit)); OnPropertyChanged(nameof(ShowNewsNoteOnly)); OnPropertyChanged(nameof(CveFiltersEnabled)); OnPropertyChanged(nameof(CountText));
        // Load a pane the first time it becomes visible.
        if (_initialized)
        {
            if (ShowCves && !CvePane.Loaded) _ = CvePane.ReloadAsync();
            if (ShowNews && !NewsPane.Loaded) _ = NewsPane.ReloadAsync();
        }
    }
    partial void OnAnySeverityChanged(bool value)
    {
        if (_severityBusy) return;
        // "Any" means everything is ticked; unticking it on its own would leave nothing meaningful, so it stays ticked.
        if (!value && SeverityChoices.All(o => o.IsChecked)) { AnySeverity = true; return; }
        if (value) SelectSeverities(SeverityChoices.Select(o => o.Severity));
    }

    private void OnSeverityChoiceChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (_severityBusy || e.PropertyName != nameof(SeverityOptionViewModel.IsChecked)) return;
        var changed = (SeverityOptionViewModel)sender!;
        // At least one band must stay ticked: ignore the click that would clear the last one.
        if (SeverityChoices.All(o => !o.IsChecked)) { _severityBusy = true; changed.IsChecked = true; _severityBusy = false; return; }
        UpdateSeveritySummary();
        Schedule(cves: true, news: false);
    }

    /// <summary>Ticks exactly these severities (null/empty = all).</summary>
    public void SelectSeverities(IEnumerable<Severity> severities)
    {
        var set = severities.ToHashSet();
        if (set.Count == 0) set = SeverityChoices.Select(o => o.Severity).ToHashSet();
        _severityBusy = true;
        foreach (var o in SeverityChoices) o.IsChecked = set.Contains(o.Severity);
        _severityBusy = false;
        UpdateSeveritySummary();
        Schedule(cves: true, news: false);
    }

    /// <summary>null = every severity (no filter), otherwise the ticked set.</summary>
    public IReadOnlySet<Severity>? SelectedSeverities =>
        SeverityChoices.All(o => o.IsChecked) ? null : SeverityChoices.Where(o => o.IsChecked).Select(o => o.Severity).ToHashSet();

    private void UpdateSeveritySummary()
    {
        var ticked = SeverityChoices.Where(o => o.IsChecked).OrderBy(o => o.Severity == Severity.None ? -1 : (int)o.Severity).ToList();
        var all = ticked.Count == SeverityChoices.Count;
        _severityBusy = true;
        AnySeverity = all;
        _severityBusy = false;
        SeverityButtonText = all ? "Severity: Any"
            : ticked.Count <= 3 ? "Severity: " + string.Join(", ", ticked.Select(o => o.Label))
            : $"Severity: {ticked.Count} of {SeverityChoices.Count}";
    }
    partial void OnExploitedOnlyChanged(bool value) => Schedule(cves: true, news: false);
    partial void OnVendorChanged(string value) => Schedule(true, true, 250);
    partial void OnRangeIndexChanged(int value) => Schedule(true, true);
    partial void OnSearchChanged(string value) => Schedule(true, true, 250);

    public override async Task ActivateAsync()
    {
        if (!_initialized)
        {
            _initialized = true;
            CvePane.CountChanged += (_, _) => OnPropertyChanged(nameof(CountText));
            NewsPane.CountChanged += (_, _) => OnPropertyChanged(nameof(CountText));
            await ReloadVisibleAsync();
        }
        else { CvePane.RefreshTimes(); NewsPane.RefreshTimes(); }
    }

    [RelayCommand]
    public Task RefreshListAsync() => ReloadVisibleAsync();

    private Task ReloadVisibleAsync() => Task.WhenAll(
        ShowCves ? CvePane.ReloadAsync() : CvePane.MarkStale(),
        ShowNews ? NewsPane.ReloadAsync() : NewsPane.MarkStale());

    private void OnDataChanged()
    {
        if (!_initialized) return;
        CvePane.OnDataChanged(ShowCves);
        NewsPane.OnDataChanged(ShowNews);
    }

    private async void Schedule(bool cves, bool news, int delayMs = 0)
    {
        if (!_initialized) return;
        _debounce?.Cancel();
        var cts = _debounce = new CancellationTokenSource();
        try
        {
            if (delayMs > 0) await Task.Delay(delayMs, cts.Token);
            await Task.WhenAll(
                cves ? (ShowCves ? CvePane.ReloadAsync() : CvePane.MarkStale()) : Task.CompletedTask,
                news ? (ShowNews ? NewsPane.ReloadAsync() : NewsPane.MarkStale()) : Task.CompletedTask);
        }
        catch (OperationCanceledException) { }
    }

    private string EmptyTextFor(string what) => _syncSvc.IsSyncing && _syncSvc.LastSync is null
        ? "Fetching the latest CVEs and news. The first sync takes a few minutes; items appear as they are saved."
        : $"No {what}";

    private FeedQuery BuildQuery(bool cves, int offset, int limit)
    {
        var since = DateTimeOffset.Now - RangeIndex switch { 0 => TimeSpan.FromHours(24), 1 => TimeSpan.FromDays(7), _ => TimeSpan.FromDays(30) };
        return new FeedQuery(
            IncludeCves: cves, IncludeNews: !cves,
            Severities: cves ? SelectedSeverities : null,
            ExploitedOnly: cves && ExploitedOnly,
            Vendor: string.IsNullOrWhiteSpace(Vendor) ? null : Vendor.Trim(),
            Search: string.IsNullOrWhiteSpace(Search) ? null : Search.Trim(),
            // A search looks through every date: you usually search for something you can't see in the window.
            Since: string.IsNullOrWhiteSpace(Search) ? since : null,
            Limit: limit, Offset: offset, Sort: Sort, IncludeHidden: ShowHidden);
    }

    private async Task<IReadOnlyList<FeedItemViewModel>> FetchCvesAsync(int offset, int limit, CancellationToken ct)
    {
        var rows = await _cves.QueryAsync(BuildQuery(true, offset, limit), ct);
        IReadOnlyDictionary<string, CveChange> unseen = new Dictionary<string, CveChange>();
        try { if (rows.Count > 0) unseen = await _cves.GetUnseenChangesAsync(rows.Select(r => r.CveId), ct); }
        catch (Exception ex) when (ex is not OperationCanceledException) { /* tags are optional */ }
        return rows.Select(c => (FeedItemViewModel)MakeCveItem(c, unseen)).ToList();
    }

    private CveItemViewModel MakeCveItem(CveRecord c, IReadOnlyDictionary<string, CveChange> unseen)
    {
        CveItemViewModel? item = null;
        item = new CveItemViewModel(c)
        {
            // Opening from the feed while an alert for this CVE is unread shows that alert's changes too.
            OpenCommand = new RelayCommand(() => _controller.OpenCve(c.CveId, _inbox?.Items.FirstOrDefault(i => i.IsUnread && string.Equals(i.CveId, c.CveId, StringComparison.OrdinalIgnoreCase))?.AlertId)),
            ToggleReadCommand = new AsyncRelayCommand(() => ToggleCveReadAsync(item!)),
            ToggleHideCommand = new AsyncRelayCommand(() => ToggleCveHiddenAsync(item!)),
            CopyIdCommand = new AsyncRelayCommand(async () => { await _shell.CopyTextAsync(c.CveId); _center?.Post("Copied", $"{c.CveId} copied to the clipboard."); }),
            OpenNvdCommand = new AsyncRelayCommand(() => _shell.OpenUrlAsync($"https://nvd.nist.gov/vuln/detail/{c.CveId}")),
            HasAlertMarker = _inbox?.HasUnreadFor(c.CveId) == true,
        };
        if (unseen.TryGetValue(c.CveId, out var ch)) item.UpdatedReason = ChangeFormat.ShortReason(ch);
        return item;
    }

    private async Task<IReadOnlyList<FeedItemViewModel>> FetchNewsAsync(int offset, int limit, CancellationToken ct)
    {
        var rows = await _news.QueryAsync(BuildQuery(false, offset, limit), ct);
        return rows.Select(n => (FeedItemViewModel)MakeNewsItem(n)).ToList();
    }

    private NewsEntryViewModel MakeNewsItem(NewsItem n)
    {
        NewsEntryViewModel? item = null;
        Func<Task> openArticle = async () =>
        {
            await _shell.OpenUrlAsync(n.Url);
            if (!n.IsRead) { n.IsRead = true; await _news.MarkReadAsync(n.Id, true); }
            foreach (var i in NewsPane.Items.OfType<NewsEntryViewModel>().Where(x => x.News == n)) i.IsUnread = false;
        };
        item = new NewsEntryViewModel(n, _controller.OpenCve)
        {
            OpenCommand = new AsyncRelayCommand(openArticle),
            ToggleReadCommand = new AsyncRelayCommand(async () =>
            {
                var read = item!.IsUnread;
                await _news.MarkReadAsync(n.Id, read);
                n.IsRead = read; item.IsUnread = !read;
            }),
            ToggleHideCommand = new AsyncRelayCommand(() => ToggleNewsHiddenAsync(item!)),
        };
        return item;
    }

    // ---- Mark as read / Hide (context menu) ----

    /// <summary>Toggles a CVE card between read (greyed out, stays in the list) and unread.</summary>
    public async Task ToggleCveReadAsync(CveItemViewModel item)
    {
        var read = item.IsUnread;
        await _cves.MarkReadAsync(item.CveId, read);
        item.Cve.IsRead = read;
        _controller.NotifyReadChanged(item.CveId, read); // updates every card of this CVE and the tray count
        item.IsUnread = !read;
    }

    /// <summary>Hides (card disappears, with an Undo notification) or, when "Show hidden" is on, unhides a CVE.</summary>
    public async Task ToggleCveHiddenAsync(CveItemViewModel item)
    {
        var hide = !item.IsHidden;
        await _cves.SetHiddenAsync(item.CveId, hide);
        item.Cve.IsHidden = hide;
        _controller.NotifyBulkReadChanged();
        if (hide && !ShowHidden)
        {
            var index = CvePane.Remove(item);
            _center?.Post($"Hidden {item.CveId}", "", lifetime: TimeSpan.FromSeconds(8), actionText: "Undo", action: async () =>
            {
                await _cves.SetHiddenAsync(item.CveId, false);
                item.Cve.IsHidden = false; item.IsHidden = false;
                CvePane.Insert(index, item);
                _controller.NotifyBulkReadChanged();
            });
        }
        else item.IsHidden = hide;
    }

    public async Task ToggleNewsHiddenAsync(NewsEntryViewModel item)
    {
        var hide = !item.IsHidden;
        await _news.SetHiddenAsync(item.News.Id, hide);
        item.News.IsHidden = hide;
        if (hide && !ShowHidden)
        {
            var index = NewsPane.Remove(item);
            _center?.Post("Hidden news story", item.Title, lifetime: TimeSpan.FromSeconds(8), actionText: "Undo", action: async () =>
            {
                await _news.SetHiddenAsync(item.News.Id, false);
                item.News.IsHidden = false; item.IsHidden = false;
                NewsPane.Insert(index, item);
            });
        }
        else item.IsHidden = hide;
    }

    private async Task MarkAllCvesAsync()
    {
        var n = await _cves.MarkAllReadAsync(BuildQuery(true, 0, int.MaxValue));
        foreach (var i in CvePane.Items.OfType<CveItemViewModel>()) { i.Cve.IsRead = true; i.IsUnread = false; }
        _controller.NotifyBulkReadChanged();
        _center?.Post("Marked as read", n == 1 ? "1 CVE marked as read." : $"{n} CVEs marked as read.");
    }

    private async Task MarkAllNewsAsync()
    {
        var n = await _news.MarkAllReadAsync(BuildQuery(false, 0, int.MaxValue));
        foreach (var i in NewsPane.Items.OfType<NewsEntryViewModel>()) { i.News.IsRead = true; i.IsUnread = false; }
        _center?.Post("Marked as read", n == 1 ? "1 news story marked as read." : $"{n} news stories marked as read.");
    }

    private void OnChangesSeen(string cveId)
    {
        foreach (var i in CvePane.Items.OfType<CveItemViewModel>().Where(c => c.CveId.Equals(cveId, StringComparison.OrdinalIgnoreCase)))
            i.UpdatedReason = null;
    }

    private void RefreshAlertMarkers()
    {
        if (_inbox is null) return;
        foreach (var i in CvePane.Items.OfType<CveItemViewModel>()) i.HasAlertMarker = _inbox.HasUnreadFor(i.CveId);
    }

    private void OnReadChanged(string cveId, bool read)
    {
        foreach (var i in CvePane.Items.OfType<CveItemViewModel>().Where(c => c.CveId.Equals(cveId, StringComparison.OrdinalIgnoreCase)))
        {
            i.Cve.IsRead = read;
            i.IsUnread = !read;
        }
    }
}

/// <summary>One independently paged, scrolled list in the Live feed.</summary>
public sealed partial class FeedPane : ObservableObject
{
    private const int PageSize = 40;
    private readonly Func<int, int, CancellationToken, Task<IReadOnlyList<FeedItemViewModel>>> _fetch;
    private readonly Func<string> _emptyText;
    private CancellationTokenSource? _cts;
    private bool _loadingMore;

    public FeedPane(string title, Func<int, int, CancellationToken, Task<IReadOnlyList<FeedItemViewModel>>> fetch, Func<string> emptyText)
    {
        Title = title; _fetch = fetch; _emptyText = emptyText;
    }

    public string Title { get; }
    public ObservableCollection<FeedItemViewModel> Items { get; } = [];
    /// <summary>True once loaded with the current filters; false when filters changed while hidden.</summary>
    public bool Loaded { get; private set; }
    /// <summary>Set by the view: true while this list is scrolled to the top.</summary>
    public bool AtTop { get; set; } = true;

    [ObservableProperty] private bool _isLoading;
    [ObservableProperty] private bool _hasMore;
    [ObservableProperty] private bool _newItemsAvailable;

    public event EventHandler? CountChanged;
    public bool IsEmpty => !IsLoading && Items.Count == 0;
    public string EmptyText => _emptyText();
    public string CountText => Items.Count == 0 ? "" : HasMore ? $"{Items.Count}+" : $"{Items.Count}";
    public string Header => Items.Count == 0 ? Title : $"{Title} · {CountText}";

    public void RaiseEmptyText() => OnPropertyChanged(nameof(EmptyText));
    public void RefreshTimes() { foreach (var i in Items) i.RefreshTime(); }
    public Task MarkStale() { Loaded = false; return Task.CompletedTask; }

    public void OnDataChanged(bool visible)
    {
        if (!visible) { Loaded = false; return; }
        if (AtTop || Items.Count == 0) _ = ReloadAsync(); else NewItemsAvailable = true;
    }

    [RelayCommand]
    public async Task ReloadAsync()
    {
        _cts?.Cancel();
        var cts = _cts = new CancellationTokenSource();
        IsLoading = true;
        NewItemsAvailable = false;
        try
        {
            var batch = await _fetch(0, PageSize + 1, cts.Token);
            cts.Token.ThrowIfCancellationRequested();
            Items.Clear();
            foreach (var b in batch.Take(PageSize)) Items.Add(b);
            HasMore = batch.Count > PageSize;
            Loaded = true;
        }
        catch (OperationCanceledException) { }
        finally
        {
            if (!cts.IsCancellationRequested) IsLoading = false;
            Changed();
        }
    }

    [RelayCommand]
    public async Task LoadMoreAsync()
    {
        if (_loadingMore || !HasMore || IsLoading) return;
        _loadingMore = true;
        try
        {
            var batch = await _fetch(Items.Count, PageSize + 1, _cts?.Token ?? CancellationToken.None);
            foreach (var b in batch.Take(PageSize)) Items.Add(b);
            HasMore = batch.Count > PageSize;
        }
        catch (OperationCanceledException) { }
        finally { _loadingMore = false; Changed(); }
    }

    /// <summary>Set by the Live feed: marks everything matching the current filters as read.</summary>
    public Func<Task>? MarkAllAction { get; set; }
    [ObservableProperty] private bool _confirmingMarkAll;
    public string MarkAllPrompt => HasMore ? $"Mark all {Title} that match the filters as read?" : $"Mark all {Items.Count} {Title} as read?";
    /// <summary>Asks first when more than 50 items would change (or when more pages exist), otherwise marks straight away.</summary>
    [RelayCommand]
    private async Task MarkAllRead()
    {
        if (Items.Count == 0) return;
        if (Items.Count > 50 || HasMore) { OnPropertyChanged(nameof(MarkAllPrompt)); ConfirmingMarkAll = true; return; }
        await ConfirmMarkAll();
    }
    [RelayCommand]
    private async Task ConfirmMarkAll()
    {
        ConfirmingMarkAll = false;
        if (MarkAllAction is not null) await MarkAllAction();
    }
    [RelayCommand] private void CancelMarkAll() => ConfirmingMarkAll = false;

    /// <summary>Removes an item (hidden or dismissed) and returns the index it had, for Undo.</summary>
    public int Remove(FeedItemViewModel item)
    {
        var i = Items.IndexOf(item);
        if (i >= 0) Items.RemoveAt(i);
        Changed();
        return Math.Max(0, i);
    }
    public void Insert(int index, FeedItemViewModel item)
    {
        Items.Insert(Math.Clamp(index, 0, Items.Count), item);
        Changed();
    }

    private void Changed()
    {
        OnPropertyChanged(nameof(IsEmpty)); OnPropertyChanged(nameof(CountText)); OnPropertyChanged(nameof(Header));
        CountChanged?.Invoke(this, EventArgs.Empty);
    }

    partial void OnIsLoadingChanged(bool value) => OnPropertyChanged(nameof(IsEmpty));
}
