using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Extensions.DependencyInjection;
using ThreatPulse.Core;
using ThreatPulse.Core.Feeds;

namespace ThreatPulse.App.ViewModels;

/// <summary>One user-added feed in Settings > Data: enable toggle, delete with inline confirmation.</summary>
public sealed partial class CustomFeedViewModel : ObservableObject
{
    private readonly Action<string, bool> _enabledChanged;
    private readonly Action<CustomFeedViewModel> _delete;

    public CustomFeedViewModel(CustomFeed feed, bool enabled, Action<string, bool> enabledChanged, Action<CustomFeedViewModel> delete)
    {
        Feed = feed; _enabled = enabled; _enabledChanged = enabledChanged; _delete = delete;
    }

    public CustomFeed Feed { get; }
    public string Name => Feed.Name;
    public string Url => Feed.Url;
    [ObservableProperty] private bool _enabled;
    [ObservableProperty] private bool _isConfirmingDelete;
    partial void OnEnabledChanged(bool value) => _enabledChanged(Name, value);

    [RelayCommand] private void AskDelete() => IsConfirmingDelete = true;
    [RelayCommand] private void CancelDelete() => IsConfirmingDelete = false;
    [RelayCommand] private void ConfirmDelete() => _delete(this);
}

/// <summary>Custom news feeds (Settings > Data).</summary>
public sealed partial class SettingsViewModel
{
    private IFeedValidator? _feedValidator;

    public ObservableCollection<CustomFeedViewModel> CustomFeeds { get; } = [];
    public bool HasCustomFeeds => CustomFeeds.Count > 0;

    [ObservableProperty, NotifyCanExecuteChangedFor(nameof(AddFeedCommand))] private string _newFeedUrl = "";
    [ObservableProperty, NotifyCanExecuteChangedFor(nameof(AddFeedCommand))] private bool _isCheckingFeed;
    [ObservableProperty] private string _feedMessage = "";
    [ObservableProperty] private bool _feedMessageIsError;
    public bool HasFeedMessage => !string.IsNullOrEmpty(FeedMessage);
    partial void OnFeedMessageChanged(string value) => OnPropertyChanged(nameof(HasFeedMessage));

    private void InitFeeds(IServiceProvider? sp)
    {
        _feedValidator = sp?.GetService<IFeedValidator>();
        var s = _settings.Current;
        foreach (var f in s.CustomFeeds)
            CustomFeeds.Add(new CustomFeedViewModel(f, !s.DisabledFeeds.Contains(f.Name, StringComparer.OrdinalIgnoreCase), OnFeedToggled, RemoveCustomFeed));
    }

    private bool CanAddFeed() => !IsCheckingFeed && !string.IsNullOrWhiteSpace(NewFeedUrl);

    [RelayCommand(CanExecute = nameof(CanAddFeed))]
    private async Task AddFeedAsync()
    {
        if (_feedValidator is null) { SetFeedMessage("Feed checking is not available.", true); return; }
        var input = NewFeedUrl.Trim();
        if (IsKnownUrl(input)) { SetFeedMessage("That feed is already in your list.", true); return; }
        IsCheckingFeed = true;
        SetFeedMessage("Checking the feed…", false);
        try
        {
            var r = await _feedValidator.ValidateAsync(input);
            if (!r.Ok) { SetFeedMessage(r.Error ?? "That address is not an RSS/Atom feed.", true); return; }
            if (IsKnownUrl(r.Url!)) { SetFeedMessage("That feed is already in your list.", true); return; }
            var name = UniqueFeedName(string.IsNullOrWhiteSpace(r.Name) ? new Uri(r.Url!).Host : r.Name!);
            var feed = new CustomFeed { Name = name, Url = r.Url! };
            _settings.Current.CustomFeeds.Add(feed);
            CustomFeeds.Add(new CustomFeedViewModel(feed, true, OnFeedToggled, RemoveCustomFeed));
            OnPropertyChanged(nameof(HasCustomFeeds));
            Persist();
            NewFeedUrl = "";
            SetFeedMessage($"Added {name} ({r.ItemCount} items). Its stories appear after the next refresh.", false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            SetFeedMessage("Could not check the feed: " + ex.Message, true);
        }
        finally { IsCheckingFeed = false; }
    }

    private void RemoveCustomFeed(CustomFeedViewModel vm)
    {
        var s = _settings.Current;
        s.CustomFeeds.RemoveAll(f => ReferenceEquals(f, vm.Feed));
        s.DisabledFeeds.RemoveAll(n => n.Equals(vm.Name, StringComparison.OrdinalIgnoreCase));
        CustomFeeds.Remove(vm);
        OnPropertyChanged(nameof(HasCustomFeeds));
        Persist();
        SetFeedMessage($"Removed {vm.Name}.", false);
    }

    private void SetFeedMessage(string text, bool error) { FeedMessageIsError = error; FeedMessage = text; }

    private static string Canon(string url) => url.Trim().TrimEnd('/').Replace("https://", "", StringComparison.OrdinalIgnoreCase).Replace("http://", "", StringComparison.OrdinalIgnoreCase).ToLowerInvariant();

    private bool IsKnownUrl(string url)
    {
        var c = Canon(url);
        return DefaultFeeds.News.Any(f => Canon(f.Url) == c) || _settings.Current.CustomFeeds.Any(f => Canon(f.Url) == c);
    }

    private string UniqueFeedName(string name)
    {
        name = name.Trim();
        bool Taken(string n) => DefaultFeeds.News.Any(f => f.Name.Equals(n, StringComparison.OrdinalIgnoreCase))
            || _settings.Current.CustomFeeds.Any(f => f.Name.Equals(n, StringComparison.OrdinalIgnoreCase));
        if (!Taken(name)) return name;
        for (var i = 2; ; i++) if (!Taken($"{name} ({i})")) return $"{name} ({i})";
    }
}
