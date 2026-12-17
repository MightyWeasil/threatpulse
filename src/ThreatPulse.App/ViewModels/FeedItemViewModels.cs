using Avalonia.Media;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ThreatPulse.Core.Models;

namespace ThreatPulse.App.ViewModels;

public abstract partial class FeedItemViewModel : ObservableObject
{
    protected FeedItemViewModel(DateTimeOffset when) => When = when;
    public DateTimeOffset When { get; }
    public virtual string RelativeTime => Format.Relative(When);
    public virtual string ExactTime => Format.Exact(When);
    public abstract bool IsCve { get; }
    public IRelayCommand? OpenCommand { get; init; }

    // ---- Right-click / Menu key actions (wired by the Live feed) ----
    public IRelayCommand? ToggleReadCommand { get; init; }
    public IRelayCommand? ToggleHideCommand { get; init; }
    public IRelayCommand? CopyIdCommand { get; init; }
    public IRelayCommand? OpenNvdCommand { get; init; }

    /// <summary>True until the item is read. Read cards stay in the list but are greyed out.</summary>
    [ObservableProperty, NotifyPropertyChangedFor(nameof(CardOpacity), nameof(ReadMenuText), nameof(IsRead))] private bool _isUnread;
    /// <summary>Hidden items only show while "Show hidden" is ticked, with a "Hidden" tag and reduced opacity.</summary>
    [ObservableProperty, NotifyPropertyChangedFor(nameof(CardOpacity), nameof(HideMenuText))] private bool _isHidden;
    public bool IsRead => !IsUnread;
    public double CardOpacity => IsHidden ? 0.5 : IsUnread ? 1.0 : 0.55;
    public string ReadMenuText => IsUnread ? "Mark as read" : "Mark as unread";
    public string HideMenuText => IsHidden ? "Unhide" : "Hide";
    public void RefreshTime() => OnPropertyChanged(nameof(RelativeTime));
}

public sealed partial class CveItemViewModel : FeedItemViewModel
{
    public CveItemViewModel(CveRecord cve) : base(cve.Published)
    {
        Cve = cve;
        IsUnread = !cve.IsRead;
        IsHidden = cve.IsHidden;
        PropertyChanged += (_, e) => { if (e.PropertyName == nameof(IsUnread)) OnPropertyChanged(nameof(ShowAlertMarker)); };
    }

    public CveRecord Cve { get; }
    public override bool IsCve => true;

    /// <summary>The day CISA added an older CVE to KEV, when that is later than its publication.</summary>
    private DateTimeOffset? KevAddedLater =>
        Cve.KevDateAdded is { } d && d > DateOnly.FromDateTime(Cve.Published.UtcDateTime)
            ? new DateTimeOffset(d.ToDateTime(TimeOnly.MinValue), TimeSpan.Zero) : null;

    public override string RelativeTime => KevAddedLater is { } k
        ? $"Added to KEV {k.ToString("d MMM", System.Globalization.CultureInfo.CurrentCulture)}"
        : base.RelativeTime;

    public override string ExactTime => KevAddedLater is { } k
        ? $"Added to CISA KEV {k:d MMM yyyy}. Published {Format.Exact(When)}."
        : base.ExactTime;
    /// <summary>An alert for this CVE is unread: the card gets a coloured left marker until the CVE is opened.</summary>
    [ObservableProperty, NotifyPropertyChangedFor(nameof(ShowAlertMarker))] private bool _hasAlertMarker;
    /// <summary>Marked-as-read cards have no alert marker.</summary>
    public bool ShowAlertMarker => HasAlertMarker && IsUnread;

    /// <summary>Short reason this CVE changed since the user last opened it ("now exploited"); null when nothing is unseen.</summary>
    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasUpdate), nameof(UpdatedText))] private string? _updatedReason;
    public bool HasUpdate => !string.IsNullOrEmpty(UpdatedReason);
    public string UpdatedText => HasUpdate ? $"Updated · {UpdatedReason}" : "";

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
        IsUnread = !news.IsRead;
        IsHidden = news.IsHidden;
        Tags = news.Tags.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        OpenCveCommand = new RelayCommand<string>(id => { if (id is not null) openCve(id); });
    }

    public NewsItem News { get; }
    public override bool IsCve => false;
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
