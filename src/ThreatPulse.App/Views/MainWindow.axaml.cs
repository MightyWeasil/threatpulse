using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.VisualTree;
using ThreatPulse.App.Services;
using ThreatPulse.App.ViewModels;

namespace ThreatPulse.App.Views;

public partial class MainWindow : Window
{
    private WindowPlacement? _placement;

    /// <summary>When true, closing the window really closes it (app exit) instead of hiding to tray.</summary>
    public bool AllowClose { get; set; }
    public event EventHandler? HiddenToTray;

    public MainWindow()
    {
        InitializeComponent();
        NavList.AddHandler(PointerReleasedEvent, OnNavPointerReleased, handledEventsToo: true);
    }

    public void UsePlacement(WindowPlacement placement)
    {
        _placement = placement;
        placement.Restore(this);
    }

    private void OnNavPointerReleased(object? sender, PointerReleasedEventArgs e)
    {
        // Clicking the already-selected item (e.g. while a CVE detail is open) should still navigate.
        if (DataContext is MainWindowViewModel vm && (e.Source as Visual)?.FindAncestorOfType<ListBoxItem>()?.DataContext is NavItem item)
            vm.NavigateTo(item.Page);
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == IsVisibleProperty || change.Property == WindowStateProperty) ReportVisibility();
    }

    private MainWindowViewModel? _vm;

    protected override void OnDataContextChanged(EventArgs e)
    {
        base.OnDataContextChanged(e);
        if (_vm is not null) _vm.CloseAlertPanelRequested -= CloseAlertPanel;
        _vm = DataContext as MainWindowViewModel;
        if (_vm is not null) _vm.CloseAlertPanelRequested += CloseAlertPanel;
        ReportVisibility();
    }

    private void CloseAlertPanel() => BellButton.Flyout?.Hide();

    /// <summary>Opens the notification panel (tests, shortcuts).</summary>
    public void ShowAlertPanel() => BellButton.Flyout?.ShowAt(BellButton);

    /// <summary>Tells the app whether anyone can see this window (shown and not minimised); animations and UI timers follow it.</summary>
    private void ReportVisibility() =>
        (DataContext as MainWindowViewModel)?.SetWindowVisible(IsVisible && WindowState != WindowState.Minimized);

    protected override void OnClosing(WindowClosingEventArgs e)
    {
        _placement?.Save(this);
        if (!AllowClose && e.CloseReason is WindowCloseReason.WindowClosing)
        {
            e.Cancel = true;
            Hide();
            HiddenToTray?.Invoke(this, EventArgs.Empty);
        }
        base.OnClosing(e);
    }
}
