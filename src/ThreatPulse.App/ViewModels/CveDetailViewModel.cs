using System.Collections.ObjectModel;
using Avalonia.Media;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ThreatPulse.App.Services;
using ThreatPulse.Core.Ai;
using ThreatPulse.Core.Data;
using ThreatPulse.Core.Models;

namespace ThreatPulse.App.ViewModels;

public sealed record ReferenceLink(string Url, string Display, IRelayCommand OpenCommand);
public sealed record RelatedNewsRow(NewsItem Item, string Relative, IRelayCommand OpenCommand);

public sealed class FixRowViewModel
{
    public FixRowViewModel(FixedVersion f, IShell shell)
    {
        Product = Format.FixProduct(f);
        FixedIn = string.IsNullOrWhiteSpace(f.FixedIn) ? "-" : f.FixedIn!;
        Kb = f.Kb;
        HasKb = Format.KbUrl(f.Kb) is not null;
        KbUrl = Format.KbUrl(f.Kb);
        Note = f.Note ?? "";
        HasNote = !string.IsNullOrWhiteSpace(f.Note);
        var url = KbUrl;
        OpenKbCommand = new RelayCommand(async () => { if (url is not null) await shell.OpenUrlAsync(url); });
    }
    public string Product { get; }
    public string FixedIn { get; }
    public string? Kb { get; }
    public bool HasKb { get; }
    public string? KbUrl { get; }
    public string Note { get; }
    public bool HasNote { get; }
    public IRelayCommand OpenKbCommand { get; }
}

public sealed partial class VendorChipViewModel(string name, string? watchedNote, IRelayCommand command)
{
    public string Name { get; } = name;
    public string Tooltip { get; } = watchedNote ?? $"Add {name} to your watchlist";
    public IRelayCommand Command { get; } = command;
}

public sealed partial class CveDetailViewModel : ViewModelBase
{
    private readonly string _cveId;
    private readonly ICveRepository _cves;
    private readonly INewsRepository _news;
    private readonly IWatchlistRepository _watch;
    private readonly ISummarizerRouter _router;
    private readonly IShell _shell;
    private readonly NotificationCenter _center;
    private readonly AppController _controller;
    private readonly Action _back;
    private CancellationTokenSource? _askCts;
    private CancellationTokenSource? _sumCts;

    public CveDetailViewModel(string cveId, Action back, ICveRepository cves, INewsRepository news, IWatchlistRepository watch,
        ISummarizerRouter router, IShell shell, NotificationCenter center, AppController controller)
    {
        _cveId = cveId; _back = back; _cves = cves; _news = news; _watch = watch;
        _router = router; _shell = shell; _center = center; _controller = controller;
    }

    /// <summary>"Using: Ollama · qwen-uncensored-iq2": the backend that Summarise now will use.</summary>
    public string UsingText
    {
        get
        {
            try { return "Using: " + _router.For(AiJob.CveSummary).BackendLabel; }
            catch (Exception) { return ""; }
        }
    }
    public bool HasUsingText => UsingText.Length > 0;

    [ObservableProperty] private string? _summaryErrorDetails;
    public bool HasSummaryErrorDetails => !string.IsNullOrEmpty(SummaryErrorDetails);
    partial void OnSummaryErrorDetailsChanged(string? value) => OnPropertyChanged(nameof(HasSummaryErrorDetails));

    [RelayCommand]
    private async Task CopySummaryErrorDetailsAsync()
    {
        if (string.IsNullOrEmpty(SummaryErrorDetails)) return;
        await _shell.CopyTextAsync(SummaryErrorDetails);
        _center.Post("Details copied", "Paste them into a bug report or the support chat.");
    }

    [ObservableProperty] private CveRecord? _cve;
    [ObservableProperty] private bool _isLoading = true;
    [ObservableProperty] private bool _notFound;
    [ObservableProperty] private bool _isPinned;
    [ObservableProperty] private bool _isRead;
    [ObservableProperty] private string _question = "";
    [ObservableProperty] private string? _answer;
    [ObservableProperty] private string? _answerBy;
    [ObservableProperty] private string? _askError;
    [ObservableProperty] private bool _isAsking;
    [ObservableProperty] private bool _isSummarizing;
    [ObservableProperty] private bool _spinnerRunning;
    [ObservableProperty] private string? _summaryError;

    public string CveId => _cveId;
    public ObservableCollection<ReferenceLink> References { get; } = [];
    public ObservableCollection<RelatedNewsRow> RelatedNews { get; } = [];
    public ObservableCollection<VendorChipViewModel> Vendors { get; } = [];
    public ObservableCollection<FixRowViewModel> FixRows { get; } = [];
    public IReadOnlyList<string> Products { get; private set; } = [];

    public string SeverityTip => Format.SeverityTip(Cve?.Severity ?? Severity.None);
    public bool HasFix => HasRecommendedAction || FixRows.Count > 0;
    public bool HasRecommendedAction => !string.IsNullOrWhiteSpace(Cve?.RecommendedAction);
    public string RecommendedAction => Cve?.RecommendedAction ?? "";
    public bool IsAiAction => Cve is not null && Format.IsAiAction(Cve);
    public bool HasFixRows => FixRows.Count > 0;
    public string FixSourceText => Format.ActionSourceText(Cve?.RecommendedActionSource) is { Length: > 0 } t ? $"Source: {t}." : "";
    public bool HasFixSource => FixSourceText.Length > 0;
    /// <summary>No summary yet and one is not coming on its own (Medium/Low/older).</summary>
    public bool IsOriginalDescription => Cve is not null && !HasSummary && !Format.IsAutoSummarized(Cve);
    public bool IsSummaryPending => Cve is not null && !HasSummary && Format.IsAutoSummarized(Cve);
    public bool CanSummarize => Cve is not null && !HasSummary && !IsSummarizing;
    public string SummaryHeading => HasSummary ? SummaryByText : "AI summary";
    public string NoSummaryText => IsSummaryPending
        ? "Summary pending. The AI has not processed this CVE yet; it is queued."
        : "Original description only. Medium, Low and older CVEs are not summarised automatically.";
    public string SummarizeButtonText => IsSummarizing ? "Summarising…" : "Summarise now";
    public string SeverityText => Cve is null ? "" : Format.SeverityLabel(Cve);
    public IBrush SeverityBrush => Format.SeverityBrush(Cve?.Severity ?? Severity.None);
    public bool InKev => Cve?.InKev ?? false;
    public bool HasEpss => Cve?.Epss is not null;
    public string EpssText => Cve?.Epss is { } e ? $"EPSS {Format.Epss(e)}  ·  top {Math.Max(1, (1 - (Cve.EpssPercentile ?? 0)) * 100):0.#}%" : "";
    public string Heading => Cve?.Title ?? Cve?.CveId ?? _cveId;
    public bool HasTitle => !string.IsNullOrWhiteSpace(Cve?.Title);
    public string PublishedText => Cve is null ? "" : Format.Exact(Cve.Published);
    public string ModifiedText => Cve is null ? "" : $"Modified {Format.Relative(Cve.LastModified)}";
    public string Description => Cve?.Description ?? "";
    public bool HasSummary => !string.IsNullOrWhiteSpace(Cve?.Summary);
    public string SummaryText => Cve?.Summary ?? "";
    public string SummaryByText => string.IsNullOrWhiteSpace(Cve?.SummaryModel) ? "AI summary" : $"AI summary · {Cve!.SummaryModel}";
    public string CvssVector => Cve?.CvssVector ?? "Not available";
    public string CvssText => Cve?.CvssScore is { } s ? $"{s:0.0}" : "-";
    public string Cwe => Cve?.Cwe ?? "-";
    public string KevText => Cve is { InKev: true } c
        ? $"Added to the CISA KEV catalog on {Format.ShortDate(c.KevDateAdded)}. Federal due date: {Format.ShortDate(c.KevDueDate)}." + (c.KevRansomwareUse ? " Known to be used in ransomware campaigns." : "")
        : "";
    public string KevAction => Cve?.KevRequiredAction ?? "";
    public bool HasKevAction => !string.IsNullOrWhiteSpace(Cve?.KevRequiredAction);
    public string PinText => IsPinned ? "Unpin" : "Pin";
    public string ReadText => IsRead ? "Mark unread" : "Mark read";
    public string WatchVendorText => Vendors.Count > 0 ? $"Watch {Vendors[0].Name}" : "Watch vendor";
    public bool HasVendors => Vendors.Count > 0;
    public bool HasRelated => RelatedNews.Count > 0;
    public bool HasReferences => References.Count > 0;
    public bool HasAnswer => !string.IsNullOrWhiteSpace(Answer);

    partial void OnIsPinnedChanged(bool value) => OnPropertyChanged(nameof(PinText));
    partial void OnIsReadChanged(bool value) => OnPropertyChanged(nameof(ReadText));
    partial void OnAnswerChanged(string? value) => OnPropertyChanged(nameof(HasAnswer));
    partial void OnIsSummarizingChanged(bool value)
    {
        OnPropertyChanged(nameof(CanSummarize)); OnPropertyChanged(nameof(SummarizeButtonText));
        // Only follow the "animations enabled" signal while the spinner is on screen.
        if (value) { SpinnerRunning = _controller.AnimationsEnabled; _controller.AnimationsEnabledChanged += OnAnimations; }
        else { _controller.AnimationsEnabledChanged -= OnAnimations; SpinnerRunning = false; }
    }
    private void OnAnimations(bool enabled) => Avalonia.Threading.Dispatcher.UIThread.Post(() => SpinnerRunning = IsSummarizing && enabled);

    public override async Task ActivateAsync()
    {
        IsLoading = true;
        try
        {
            var c = await _cves.GetAsync(_cveId);
            if (c is null) { NotFound = true; return; }
            Cve = c;
            IsPinned = c.IsPinned;
            References.Clear();
            foreach (var u in c.References.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct().Take(20))
            {
                var url = u;
                References.Add(new ReferenceLink(url, Pretty(url), new RelayCommand(async () => await _shell.OpenUrlAsync(url))));
            }
            Vendors.Clear();
            foreach (var v in Format.Names(c.Vendors)) Vendors.Add(new VendorChipViewModel(v, null, new RelayCommand(async () => await WatchAsync(v))));
            Products = Format.Names(c.Products);
            FixRows.Clear();
            foreach (var f in c.FixedVersions) FixRows.Add(new FixRowViewModel(f, _shell));
            RelatedNews.Clear();
            foreach (var n in await _news.GetForCveAsync(c.CveId))
            {
                var item = n;
                RelatedNews.Add(new RelatedNewsRow(item, $"{item.Source} · {Format.Relative(item.Published)}", new RelayCommand(async () => await _shell.OpenUrlAsync(item.Url))));
            }
            NotFound = false;
            if (!c.IsRead) { await SetReadAsync(true); } else IsRead = true;
        }
        finally
        {
            IsLoading = false;
            foreach (var p in new[] { "SeverityText", "SeverityBrush", "InKev", "HasEpss", "EpssText", "Heading", "HasTitle", "PublishedText", "ModifiedText",
                "Description", "HasSummary", "SummaryText", "SummaryByText", "CvssVector", "CvssText", "Cwe", "KevText", "KevAction", "HasKevAction",
                "WatchVendorText", "HasVendors", "HasRelated", "HasReferences", "Products", "SeverityTip", "HasFix", "HasRecommendedAction",
                "RecommendedAction", "IsAiAction", "HasFixRows", "FixSourceText", "HasFixSource", "IsOriginalDescription", "IsSummaryPending",
                "CanSummarize", "SummaryHeading", "NoSummaryText" })
                OnPropertyChanged(p);
        }
    }

    private static string Pretty(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u)) return url;
        var path = u.AbsolutePath.TrimEnd('/');
        var s = u.Host + (path.Length > 1 ? path : "");
        return s.Length > 90 ? s[..89] + "…" : s;
    }

    private async Task SetReadAsync(bool read)
    {
        await _cves.MarkReadAsync(_cveId, read);
        if (Cve is not null) Cve.IsRead = read;
        IsRead = read;
        _controller.NotifyReadChanged(_cveId, read);
    }

    [RelayCommand] private void Back() { _sumCts?.Cancel(); _back(); }

    /// <summary>Runs the CVE summary job now (for CVEs the background worker skips) and stores the result.</summary>
    [RelayCommand]
    private async Task SummarizeNowAsync()
    {
        if (Cve is null || IsSummarizing || HasSummary) return;
        var cve = Cve;
        _sumCts?.Cancel();
        var cts = _sumCts = new CancellationTokenSource(TimeSpan.FromMinutes(5));
        IsSummarizing = true; SummaryError = null; SummaryErrorDetails = null; OnPropertyChanged(nameof(UsingText));
        try
        {
            var r = await _router.RunAsync(AiJob.CveSummary, s => s.SummarizeCveAsync(cve, cts.Token), cts.Token);
            await _cves.SetSummaryAsync(cve.CveId, r.Summary, r.Model, cts.Token);
            cve.Summary = r.Summary; cve.SummaryModel = r.Model;
            foreach (var p in new[] { "HasSummary", "SummaryText", "SummaryByText", "SummaryHeading", "IsOriginalDescription", "IsSummaryPending", "CanSummarize", "NoSummaryText" })
                OnPropertyChanged(p);
            _controller.NotifySummaryChanged(cve.CveId);
        }
        catch (OperationCanceledException) { SummaryError = "The summary was cancelled or timed out."; }
        catch (Exception ex)
        {
            SummaryError = $"Could not summarise: {ex.Message}";
            SummaryErrorDetails = AiCallException.DetailsOf(ex);
        }
        finally { IsSummarizing = false; }
    }
    [RelayCommand] private Task ToggleReadAsync() => SetReadAsync(!IsRead);

    [RelayCommand]
    private async Task TogglePinAsync()
    {
        IsPinned = !IsPinned;
        await _cves.SetPinnedAsync(_cveId, IsPinned);
        if (Cve is not null) Cve.IsPinned = IsPinned;
        _center.Post(IsPinned ? "Pinned" : "Unpinned", _cveId);
    }

    [RelayCommand]
    private async Task CopyIdAsync()
    {
        await _shell.CopyTextAsync(_cveId);
        _center.Post("Copied", $"{_cveId} copied to the clipboard.");
    }

    [RelayCommand] private Task OpenNvdAsync() => _shell.OpenUrlAsync($"https://nvd.nist.gov/vuln/detail/{_cveId}");

    [RelayCommand]
    private async Task WatchPrimaryVendorAsync()
    {
        if (Vendors.Count > 0) await WatchAsync(Vendors[0].Name);
    }

    private async Task WatchAsync(string vendor)
    {
        await _watch.AddAsync(WatchKind.Vendor, vendor);
        _center.Post("Watchlist updated", $"{vendor} added to your watchlist.");
    }

    [RelayCommand]
    private async Task AskAsync()
    {
        var q = Question.Trim();
        if (q.Length == 0 || Cve is null || IsAsking) return;
        _askCts?.Cancel();
        var cts = _askCts = new CancellationTokenSource(TimeSpan.FromMinutes(3));
        IsAsking = true; AskError = null; Answer = null;
        try
        {
            var related = RelatedNews.Select(r => r.Item).ToList();
            var cve = Cve;
            AnswerBy = _router.For(AiJob.Ask).DisplayName;
            Answer = await _router.RunAsync(AiJob.Ask, s => s.AskAsync(cve, related, q, cts.Token), cts.Token);
        }
        catch (OperationCanceledException) { AskError = "The request timed out or was cancelled."; }
        catch (Exception ex) { AskError = $"Could not get an answer: {ex.Message}"; }
        finally { IsAsking = false; }
    }

    [RelayCommand]
    private void UseSuggestion(string? text)
    {
        if (text is null) return;
        Question = text;
        _ = AskAsync();
    }
}
