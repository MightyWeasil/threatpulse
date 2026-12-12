using System.Collections.ObjectModel;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ThreatPulse.Core.Models;

namespace ThreatPulse.App.Services;

public sealed partial class InAppNotification : ObservableObject
{
    public InAppNotification(string title, string body, string? cveId, bool isAlert, Action<InAppNotification> dismiss, Action<string>? open)
    {
        Title = title; Body = body; CveId = cveId; IsAlert = isAlert;
        DismissCommand = new RelayCommand(() => dismiss(this));
        OpenCommand = new RelayCommand(() => { if (cveId is not null) open?.Invoke(cveId); dismiss(this); });
    }
    public string Title { get; }
    public string Body { get; }
    public string? CveId { get; }
    public bool IsAlert { get; }
    public bool HasBody => !string.IsNullOrWhiteSpace(Body);
    public IRelayCommand DismissCommand { get; }
    public IRelayCommand OpenCommand { get; }
}

/// <summary>In-app notification area (overlay at top-right of the main window).</summary>
public sealed class NotificationCenter
{
    private readonly AppController _controller;
    public NotificationCenter(AppController controller) => _controller = controller;

    public ObservableCollection<InAppNotification> Items { get; } = [];

    public void Post(string title, string body = "", string? cveId = null, bool isAlert = false, TimeSpan? lifetime = null)
    {
        void Do()
        {
            var n = new InAppNotification(title, body, cveId, isAlert, x => Items.Remove(x), _controller.OpenCve);
            Items.Add(n);
            while (Items.Count > 4) Items.RemoveAt(0);
            var timer = new DispatcherTimer { Interval = lifetime ?? TimeSpan.FromSeconds(isAlert ? 10 : 4) };
            timer.Tick += (_, _) => { timer.Stop(); Items.Remove(n); };
            timer.Start();
        }
        if (Dispatcher.UIThread.CheckAccess()) Do(); else Dispatcher.UIThread.Post(Do);
    }

    public void Post(Alert alert) => Post(alert.Title, alert.Body, alert.CveId, isAlert: true);
}

/// <summary>Fans an alert out to the in-app area and (when the window is not in front) the OS toast.</summary>
public sealed class CompositeNotifier : INotifier
{
    private readonly NotificationCenter _center;
    private readonly AppController _controller;
    private readonly IShell _shell;
    private readonly INotifier? _os;

    public CompositeNotifier(NotificationCenter center, AppController controller, IShell shell, INotifier? os)
    {
        _center = center; _controller = controller; _shell = shell; _os = os;
    }

    public void Show(Alert alert)
    {
        if (_controller.AlertsPaused) return;
        _center.Post(alert);
        if (_os is not null && !_shell.IsMainWindowActive)
        {
            try { _os.Show(alert); } catch (Exception) { /* toast failures must never crash the app */ }
        }
    }

    public void ShowTest(Alert alert)
    {
        _center.Post(alert);
        if (_os is null) return;
        try { _os.Show(alert); } catch (Exception) { }
    }
}
