using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ThreatPulse.App.Services;
using ThreatPulse.Core.Data;
using ThreatPulse.Core.Models;

namespace ThreatPulse.App.ViewModels;

public sealed partial class LiveFeedViewModel : ViewModelBase
{
    private const int PageSize = 40;
    private readonly ICveRepository _cves;
    private readonly INewsRepository _news;
    private readonly AppController _controller;
    private readonly IShell _shell;
    private CancellationTokenSource? _cts;
    private int _cveOffset, _newsOffset;
    private bool _loadingMore;
    private bool _initialized;

    public LiveFeedViewModel(ICveRepository cves, INewsRepository news, AppController controller, IShell shell, ISyncService sync)
    {
        _cves = cves; _news = news; _controller = controller; _shell = shell;
        _controller.ReadChanged += OnReadChanged;
        sync.DataChanged += (_, _) => OnDataChanged();
        sync.StateChanged += (_, _) => OnPropertyChanged(nameof(EmptyText));
        _syncSvc = sync;
    }

    public ObservableCollection<FeedItemViewModel> Items { get; } = [];
    public string[] TypeOptions { get; } = ["All", "CVEs", "News"];
    public string[] SeverityOptions { get; } = ["Any severity", "Low and up", "Medium and up", "High and up", "Critical only"];
    public string[] RangeOptions { get; } = ["24 h", "7 days", "30 days"];

    [ObservableProperty] private int _typeIndex;
    [ObservableProperty] private int _minSeverityIndex;
    [ObservableProperty] private bool _exploitedOnly;
    [ObservableProperty] private string _vendor = "";
    [ObservableProperty] private int _rangeIndex = 1;
    [ObservableProperty] private string _search = "";
    [ObservableProperty] private bool _isLoading;
    [ObservableProperty] private bool _hasMore;
    [ObservableProperty] private bool _newItemsAvailable;

    /// <summary>Set by the view: true while the list is scrolled to the top.</summary>
    public bool AtTop { get; set; } = true;

    public bool IsEmpty => !IsLoading && Items.Count == 0;
    private readonly ISyncService _syncSvc;
    public string EmptyText => _syncSvc.IsSyncing && _syncSvc.LastSync is null
        ? "Fetching the latest CVEs and news. The first sync takes a few minutes; items appear when it finishes."
        : "No items match these filters.";
    public string CountText => Items.Count == 0 ? "" : HasMore ? $"{Items.Count}+ items" : $"{Items.Count} items";

    partial void OnTypeIndexChanged(int value) => ScheduleReload();
    partial void OnMinSeverityIndexChanged(int value) => ScheduleReload();
    partial void OnExploitedOnlyChanged(bool value) => ScheduleReload();
    partial void OnVendorChanged(string value) => ScheduleReload(250);
    partial void OnRangeIndexChanged(int value) => ScheduleReload();
    partial void OnSearchChanged(string value) => ScheduleReload(250);

    public override async Task ActivateAsync()
    {
        if (!_initialized) { _initialized = true; await ReloadAsync(); }
        else foreach (var i in Items) i.RefreshTime();
    }

    private void OnDataChanged()
    {
        if (!_initialized) return;
        if (AtTop) _ = ReloadAsync(); else NewItemsAvailable = true;
    }

    private void OnReadChanged(string cveId, bool read)
    {
        foreach (var i in Items.OfType<CveItemViewModel>().Where(c => c.CveId.Equals(cveId, StringComparison.OrdinalIgnoreCase)))
        {
            i.Cve.IsRead = read;
            i.IsUnread = !read;
        }
    }

    private async void ScheduleReload(int delayMs = 0)
    {
        if (!_initialized) return;
        _cts?.Cancel();
        var cts = _cts = new CancellationTokenSource();
        try
        {
            if (delayMs > 0) await Task.Delay(delayMs, cts.Token);
            await ReloadAsync(cts);
        }
        catch (OperationCanceledException) { }
    }

    [RelayCommand]
    public Task RefreshListAsync() => ReloadAsync();

    public async Task ReloadAsync(CancellationTokenSource? cts = null)
    {
        if (cts is null)
        {
            _cts?.Cancel();
            cts = _cts = new CancellationTokenSource();
        }
        var ct = cts.Token;
        IsLoading = true;
        NewItemsAvailable = false;
        try
        {
            var (batch, cveTaken, newsTaken, more) = await FetchAsync(0, 0, ct);
            ct.ThrowIfCancellationRequested();
            Items.Clear();
            foreach (var b in batch) Items.Add(b);
            _cveOffset = cveTaken; _newsOffset = newsTaken; HasMore = more;
        }
        catch (OperationCanceledException) { }
        finally
        {
            if (!ct.IsCancellationRequested) IsLoading = false;
            OnPropertyChanged(nameof(IsEmpty)); OnPropertyChanged(nameof(CountText));
        }
    }

    [RelayCommand]
    public async Task LoadMoreAsync()
    {
        if (_loadingMore || !HasMore || IsLoading) return;
        _loadingMore = true;
        try
        {
            var ct = _cts?.Token ?? CancellationToken.None;
            var (batch, cveTaken, newsTaken, more) = await FetchAsync(_cveOffset, _newsOffset, ct);
            foreach (var b in batch) Items.Add(b);
            _cveOffset += cveTaken; _newsOffset += newsTaken; HasMore = more;
        }
        catch (OperationCanceledException) { }
        finally
        {
            _loadingMore = false;
            OnPropertyChanged(nameof(CountText));
        }
    }

    private FeedQuery BuildQuery(bool cves, bool news, int offset)
    {
        var since = DateTimeOffset.Now - RangeIndex switch { 0 => TimeSpan.FromHours(24), 1 => TimeSpan.FromDays(7), _ => TimeSpan.FromDays(30) };
        return new FeedQuery(
            IncludeCves: cves, IncludeNews: news,
            MinSeverity: (Severity)MinSeverityIndex, ExploitedOnly: ExploitedOnly,
            Vendor: string.IsNullOrWhiteSpace(Vendor) ? null : Vendor.Trim(),
            Search: string.IsNullOrWhiteSpace(Search) ? null : Search.Trim(),
            Since: since, Limit: PageSize, Offset: offset);
    }

    private async Task<(List<FeedItemViewModel> Batch, int CveTaken, int NewsTaken, bool More)> FetchAsync(int cveOffset, int newsOffset, CancellationToken ct)
    {
        var wantCves = TypeIndex != 2;
        var wantNews = TypeIndex != 1 && !ExploitedOnly && MinSeverityIndex == 0;
        var cveTask = wantCves ? _cves.QueryAsync(BuildQuery(true, false, cveOffset), ct) : Task.FromResult<IReadOnlyList<CveRecord>>([]);
        var newsTask = wantNews ? _news.QueryAsync(BuildQuery(false, true, newsOffset), ct) : Task.FromResult<IReadOnlyList<NewsItem>>([]);
        await Task.WhenAll(cveTask, newsTask);
        var entries = cveTask.Result.Select(c => new FeedEntry(c.Published, c, null))
            .Concat(newsTask.Result.Select(n => new FeedEntry(n.Published, null, n)))
            .OrderByDescending(e => e.When).ToList();
        var page = entries.Take(PageSize).ToList();
        var more = entries.Count > PageSize || cveTask.Result.Count == PageSize || newsTask.Result.Count == PageSize;
        return (page.Select(ToViewModel).ToList(), page.Count(e => e.IsCve), page.Count(e => !e.IsCve), more);
    }

    private FeedItemViewModel ToViewModel(FeedEntry e)
    {
        if (e.Cve is { } c)
            return new CveItemViewModel(c) { OpenCommand = new RelayCommand(() => _controller.OpenCve(c.CveId)) };
        var n = e.News!;
        return new NewsEntryViewModel(n, _controller.OpenCve)
        {
            OpenCommand = new RelayCommand(async () =>
            {
                await _shell.OpenUrlAsync(n.Url);
                if (!n.IsRead) { n.IsRead = true; await _news.MarkReadAsync(n.Id, true); }
                foreach (var i in Items.OfType<NewsEntryViewModel>().Where(x => x.News == n)) i.IsUnread = false;
            }),
        };
    }
}
