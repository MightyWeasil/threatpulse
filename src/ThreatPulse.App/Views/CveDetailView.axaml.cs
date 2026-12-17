using Avalonia;
using Avalonia.Controls;
using Avalonia.Threading;
using Avalonia.VisualTree;
using ThreatPulse.App.ViewModels;

namespace ThreatPulse.App.Views;

public partial class CveDetailView : UserControl
{
    private CveDetailViewModel? _vm;

    public CveDetailView() => InitializeComponent();

    protected override void OnDataContextChanged(EventArgs e)
    {
        base.OnDataContextChanged(e);
        if (_vm is not null) _vm.ScrollRequested -= OnScrollRequested;
        _vm = DataContext as CveDetailViewModel;
        if (_vm is not null)
        {
            _vm.ScrollRequested += OnScrollRequested;
            if (_vm.ScrollTarget is { } t && !_vm.IsLoading && t != "KevBanner") OnScrollRequested(t);
        }
    }

    /// <summary>Scrolls the named block ("FixCard", "HistoryCard", "IdBlock" ...) near the top of the page once layout is done.</summary>
    private void OnScrollRequested(string name)
    {
        Dispatcher.UIThread.Post(() =>
        {
            var target = name == "IdBlock"
                ? (_vm?.InKev == true ? IdBlockKev : IdBlockPlain)
                : this.FindControl<Control>(name);
            if (target is null || Scroller.Content is not Visual content) return;
            Scroller.UpdateLayout();
            var p = target.TranslatePoint(default, content);
            if (p is null) return;
            Scroller.Offset = new Vector(0, Math.Max(0, p.Value.Y - 96));
        }, DispatcherPriority.Loaded);
    }
}
