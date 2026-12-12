using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ThreatPulse.App.Services;
using ThreatPulse.Core.Data;
using ThreatPulse.Core.Models;

namespace ThreatPulse.App.ViewModels;

/// <summary>
/// The Live feed. CVEs and news are two independent panes (own paging, scrolling and "new items" state).
/// "All" shows both stacked (CVEs on top, news below, resizable); "CVEs" or "News" shows one pane full height.
/// Severity / exploited filters apply to CVEs only; vendor, search and date range apply to both.
/// </summary>
public sealed partial class LiveFeedViewModel : ViewModelBase
{
    private readonly ICveRepository _cves;
    private readonly INewsRepository _news;
    private readonly AppController _controller;
    private readonly IShell _shell;
    private readonly ISyncService _syncSvc;
    private CancellationTokenSource? _debounce;
    private bool _initialized;

    public LiveFeedViewModel(ICveRepository cves, INewsRepository news, AppController controller, IShell shell, ISyncService sync)
    {
        _cves = cves; _news = news; _controller = controller; _shell = shell; _syncSvc = sync;
        CvePane = new FeedPane("CVEs", FetchCvesAsync, () => EmptyTextFor("CVEs match these filters."));
        NewsPane = new FeedPane("News", FetchNewsAsync, () => EmptyTextFor("news stories in this date range."));
        _controller.ReadChanged += OnReadChanged;
        sync.DataChanged += (_, _) => OnDataChanged();
        sync.StateChanged += (_, _) => { CvePane.RaiseEmptyText(); NewsPane.RaiseEmptyText(); };
    }

    public FeedPane CvePane { get; }
    public FeedPane NewsPane { get; }

    public string[] TypeOptions { get; } = ["All", "CVEs", "News"];
    public string[] SeverityOptions { get; } = ["Any severity", "Low and up", "Medium and up", "High and up", "Critical only"];
    public string[] RangeOptions { get; } = ["24 h", "7 days", "30 days"];

    [ObservableProperty] private int _typeIndex;
    [ObservableProperty] private int _minSeverityIndex;
    [ObservableProperty] private bool _exploitedOnly;
    [ObservableProperty] private string _vendor = "";
    [ObservableProperty] private int _rangeIndex = 1;
    [ObservableProperty] private string _search = "";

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
        OnPropertyChanged(nameof(IsSplit)); OnPropertyChanged(nameof(CveFiltersEnabled)); OnPropertyChanged(nameof(CountText));
        // Load a pane the first time it becomes visible.
        if (_initialized)
        {
            if (ShowCves && !CvePane.Loaded) _ = CvePane.ReloadAsync();
            if (ShowNews && !NewsPane.Loaded) _ = NewsPane.ReloadAsync();
        }
    }
    partial void OnMinSeverityIndexChanged(int value) => Schedule(cves: true, news: false);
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
            MinSeverity: cves ? (Severity)MinSeverityIndex : Severity.None,
            ExploitedOnly: cves && ExploitedOnly,
            Vendor: string.IsNullOrWhiteSpace(Vendor) ? null : Vendor.Trim(),
            Search: string.IsNullOrWhiteSpace(Search) ? null : Search.Trim(),
            Since: since, Limit: limit, Offset: offset);
    }

    private async Task<IReadOnlyList<FeedItemViewModel>> FetchCvesAsync(int offset, int limit, CancellationToken ct)
    {
        var rows = await _cves.QueryAsync(BuildQuery(true, offset, limit), ct);
        return rows.Select(c => (FeedItemViewModel)new CveItemViewModel(c) { OpenCommand = new RelayCommand(() => _controller.OpenCve(c.CveId)) }).ToList();
    }

    private async Task<IReadOnlyList<FeedItemViewModel>> FetchNewsAsync(int offset, int limit, CancellationToken ct)
    {
        var rows = await _news.QueryAsync(BuildQuery(false, offset, limit), ct);
        return rows.Select(n => (FeedItemViewModel)new NewsEntryViewModel(n, _controller.OpenCve)
        {
            OpenCommand = new RelayCommand(async () =>
            {
                await _shell.OpenUrlAsync(n.Url);
                if (!n.IsRead) { n.IsRead = true; await _news.MarkReadAsync(n.Id, true); }
                foreach (var i in NewsPane.Items.OfType<NewsEntryViewModel>().Where(x => x.News == n)) i.IsUnread = false;
            }),
        }).ToList();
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

    private void Changed()
    {
        OnPropertyChanged(nameof(IsEmpty)); OnPropertyChanged(nameof(CountText)); OnPropertyChanged(nameof(Header));
        CountChanged?.Invoke(this, EventArgs.Empty);
    }

    partial void OnIsLoadingChanged(bool value) => OnPropertyChanged(nameof(IsEmpty));
}
