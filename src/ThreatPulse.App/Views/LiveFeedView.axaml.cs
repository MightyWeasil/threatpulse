using Avalonia.Controls;
using ThreatPulse.App.ViewModels;

namespace ThreatPulse.App.Views;

public partial class LiveFeedView : UserControl
{
    public LiveFeedView()
    {
        InitializeComponent();
        FeedList.AddHandler(ScrollViewer.ScrollChangedEvent, OnScrollChanged);
    }

    private void OnScrollChanged(object? sender, ScrollChangedEventArgs e)
    {
        if (DataContext is not LiveFeedViewModel vm || e.Source is not ScrollViewer sv) return;
        vm.AtTop = sv.Offset.Y < 8;
        if (sv.Extent.Height - (sv.Offset.Y + sv.Viewport.Height) < 700 && vm.LoadMoreCommand.CanExecute(null))
            vm.LoadMoreCommand.Execute(null);
    }
}
