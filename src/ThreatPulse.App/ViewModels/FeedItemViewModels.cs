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

    public string CveId => Cve.CveId;
    public string SeverityText => Format.SeverityLabel(Cve);
    public IBrush SeverityBrush => Format.SeverityBrush(Cve.Severity);
    public bool InKev => Cve.InKev;
    public bool HasEpss => Cve.Epss is not null;
    public string EpssText => $"EPSS {Format.Epss(Cve.Epss)}";
    public string VendorProduct => Format.VendorProduct(Cve);
    public string? Title => Cve.Title;
    public bool HasTitle => !string.IsNullOrWhiteSpace(Cve.Title);
    public bool SummaryPending => string.IsNullOrWhiteSpace(Cve.Summary);
    public string Body => SummaryPending ? Cve.Description : Cve.Summary!;
    public bool IsPinned => Cve.IsPinned;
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
