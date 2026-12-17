using System.ComponentModel;
using Avalonia.Controls;
using Avalonia.Input;
using ThreatPulse.App.ViewModels;

namespace ThreatPulse.App.Views;

public partial class LiveFeedView : UserControl
{
    // Split ratio (CVE share of the height) survives switching between All / CVEs / News.
    private double _cveShare = 0.5;
    private LiveFeedViewModel? _vm;

    public LiveFeedView()
    {
        InitializeComponent();
        CveList.AddHandler(ScrollViewer.ScrollChangedEvent, (_, e) => OnScroll(e, _vm?.CvePane));
        NewsList.AddHandler(ScrollViewer.ScrollChangedEvent, (_, e) => OnScroll(e, _vm?.NewsPane));
        PaneSplitter.DragCompleted += (_, _) => RememberRatio();
        // Menu key / Shift+F10 opens the card's context menu (keyboard users have no right mouse button).
        AddHandler(KeyDownEvent, (_, e) => ContextMenuKeys.Handle(e), Avalonia.Interactivity.RoutingStrategies.Tunnel);
    }

    protected override void OnDataContextChanged(EventArgs e)
    {
        base.OnDataContextChanged(e);
        if (_vm is not null) _vm.PropertyChanged -= OnVmChanged;
        _vm = DataContext as LiveFeedViewModel;
        if (_vm is not null) _vm.PropertyChanged += OnVmChanged;
        ApplyLayout();
    }

    private void OnVmChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(LiveFeedViewModel.TypeIndex)) ApplyLayout();
    }

    private void RememberRatio()
    {
        var top = Panes.RowDefinitions[0].ActualHeight;
        var bottom = Panes.RowDefinitions[2].ActualHeight;
        if (top + bottom > 0) _cveShare = Math.Clamp(top / (top + bottom), 0.15, 0.85);
    }

    private void ApplyLayout()
    {
        if (_vm is null) return;
        var rows = Panes.RowDefinitions;
        if (_vm.IsSplit)
        {
            rows[0].Height = new GridLength(_cveShare, GridUnitType.Star);
            rows[2].Height = new GridLength(1 - _cveShare, GridUnitType.Star);
            rows[0].MinHeight = rows[2].MinHeight = 120;
        }
        else
        {
            if (rows[0].ActualHeight + rows[2].ActualHeight > 0 && rows[0].Height.IsStar && rows[2].Height.IsStar
                && rows[0].Height.Value > 0 && rows[2].Height.Value > 0) RememberRatio();
            rows[0].MinHeight = rows[2].MinHeight = 0;
            rows[0].Height = _vm.ShowCves ? new GridLength(1, GridUnitType.Star) : new GridLength(0);
            rows[2].Height = _vm.ShowNews ? new GridLength(1, GridUnitType.Star) : new GridLength(0);
        }
    }

    private static void OnScroll(ScrollChangedEventArgs e, FeedPane? pane)
    {
        if (pane is null || e.Source is not ScrollViewer sv) return;
        pane.AtTop = sv.Offset.Y < 8;
        if (sv.Extent.Height - (sv.Offset.Y + sv.Viewport.Height) < 700 && pane.LoadMoreCommand.CanExecute(null))
            pane.LoadMoreCommand.Execute(null);
    }
}
