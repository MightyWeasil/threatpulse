using Avalonia.Media;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ThreatPulse.Core.Models;

namespace ThreatPulse.App.ViewModels;

public abstract partial class FeedItemViewModel : ObservableObject
{
    protected FeedItemViewModel(DateTimeOffset when) => When = when;
    public DateTimeOffset When { get; }
    public string RelativeTime => Format.Relative(When);
    public string ExactTime => Format.Exact(When);
    public abstract bool IsCve { get; }
    public IRelayCommand? OpenCommand { get; init; }
    public void RefreshTime() => OnPropertyChanged(nameof(RelativeTime));
}

public sealed partial class CveItemViewModel : FeedItemViewModel
{
    public CveItemViewModel(CveRecord cve) : base(cve.Published)
    {
        Cve = cve;
        _isUnread = !cve.IsRead;
    }

    public CveRecord Cve { get; }
    public override bool IsCve => true;
    [ObservableProperty] private bool _isUnread;
    /// <summary>An alert for this CVE is unread: the card gets a coloured left marker until the CVE is opened.</summary>
    [ObservableProperty] private bool _hasAlertMarker;

    public string CveId => Cve.CveId;
    public string SeverityText => Format.SeverityLabel(Cve);
    public IBrush SeverityBrush => Format.SeverityBrush(Cve.Severity);
    public bool InKev => Cve.InKev;
    public bool HasEpss => Cve.Epss is not null;
    public string EpssText => $"EPSS {Format.Epss(Cve.Epss)}";
    public string VendorProduct => Format.VendorProduct(Cve);
    public string? Title => Cve.Title;
    public bool HasTitle => !string.IsNullOrWhiteSpace(Cve.Title);
    public string SeverityTip => Format.SeverityTip(Cve.Severity);
    public bool HasSummary => !string.IsNullOrWhiteSpace(Cve.Summary);
    /// <summary>No summary and the background worker will write one (High/Critical or exploited).</summary>
    public bool SummaryPending => !HasSummary && Format.IsAutoSummarized(Cve);
    /// <summary>No summary and none is queued (Medium/Low/older): the card shows the original CVE description.</summary>
    public bool IsOriginalDescription => !HasSummary && !SummaryPending;
    public string Body => HasSummary ? Cve.Summary! : Cve.Description;
    public bool IsPinned => Cve.IsPinned;
    public bool HasRecommendedAction => Format.ShowsRecommendedAction(Cve);
    public string RecommendedAction => Cve.RecommendedAction ?? "";
    public bool IsAiAction => Format.IsAiAction(Cve);
    public string ActionTooltip => Cve.RecommendedAction is null ? "" :
        Cve.RecommendedAction + (Format.ActionSourceText(Cve.RecommendedActionSource) is { Length: > 0 } src ? $"\nSource: {src}." : "");
}

public sealed partial class NewsEntryViewModel : FeedItemViewModel
{
    public NewsEntryViewModel(NewsItem news, Action<string> openCve) : base(news.Published)
    {
        News = news;
        _isUnread = !news.IsRead;
        Tags = news.Tags.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        OpenCveCommand = new RelayCommand<string>(id => { if (id is not null) openCve(id); });
    }

    public NewsItem News { get; }
    public override bool IsCve => false;
    [ObservableProperty] private bool _isUnread;
    public string Source => News.Source;
    public string Title => News.Title;
    public string Body => string.IsNullOrWhiteSpace(News.Summary) ? News.Snippet : News.Summary!;
    public bool SummaryPending => string.IsNullOrWhiteSpace(News.Summary);
    public IReadOnlyList<string> Tags { get; }
    public IReadOnlyList<string> LinkedCves => News.LinkedCves;
    public bool HasTags => Tags.Count > 0;
    public bool HasTagsOrCves => HasTags || HasLinkedCves;
    public bool HasLinkedCves => News.LinkedCves.Count > 0;
    public IRelayCommand<string> OpenCveCommand { get; }
}
