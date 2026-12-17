using System.Collections.ObjectModel;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ThreatPulse.Core.Models;

namespace ThreatPulse.App.Services;

public sealed partial class InAppNotification : ObservableObject
{
    public InAppNotification(string title, string body, string? cveId, bool isAlert, Action<InAppNotification> dismiss, Action<string, string?>? open,
        TimeSpan lifetime, string? actionText = null, Action? action = null, string? alertId = null)
    {
        Title = title; Body = body; CveId = cveId; AlertId = alertId; IsAlert = isAlert; Lifetime = lifetime;
        ActionText = actionText;
        DismissCommand = new RelayCommand(() => dismiss(this));
        OpenCommand = new RelayCommand(() => { if (cveId is not null) open?.Invoke(cveId, alertId); dismiss(this); });
        ActionCommand = new RelayCommand(() => { action?.Invoke(); dismiss(this); });
    }
    public string Title { get; }
    public string Body { get; }
    public string? CveId { get; }
    /// <summary>The alert that raised this notification (opens the CVE page with its changes highlighted).</summary>
    public string? AlertId { get; }
    public bool IsAlert { get; }
    public TimeSpan Lifetime { get; }
    /// <summary>When it disappears; null until the notification has been on screen (the clock only runs while the window is visible).</summary>
    public DateTime? ExpiresAt { get; set; }
    public string? ActionText { get; }
    public bool HasAction => !string.IsNullOrEmpty(ActionText);
    public bool HasBody => !string.IsNullOrWhiteSpace(Body);
    public IRelayCommand DismissCommand { get; }
    public IRelayCommand OpenCommand { get; }
    public IRelayCommand ActionCommand { get; }
}

/// <summary>
/// In-app notification area (overlay at top-right of the main window).
/// One shared 1 s expiry timer runs only while the window is visible and there is something to expire,
/// so a hidden or minimised window (or a game in front) has no UI timer running at all.
/// </summary>
public sealed class NotificationCenter
{
    private readonly AppController _controller;
    private readonly DispatcherTimer _expiry = new() { Interval = TimeSpan.FromSeconds(1) };

    public NotificationCenter(AppController controller)
    {
        _controller = controller;
        _expiry.Tick += (_, _) => Sweep();
        _controller.AnimationsEnabledChanged += _ => Dispatcher.UIThread.Post(Update);
    }

    public ObservableCollection<InAppNotification> Items { get; } = [];
    /// <summary>True while the expiry timer is ticking (for tests).</summary>
    public bool TimerRunning => _expiry.IsEnabled;

    public void Post(string title, string body = "", string? cveId = null, bool isAlert = false, TimeSpan? lifetime = null,
        string? actionText = null, Action? action = null, string? alertId = null)
    {
        void Do()
        {
            var n = new InAppNotification(title, body, cveId, isAlert, Remove, _controller.OpenCve,
                lifetime ?? TimeSpan.FromSeconds(isAlert ? 10 : 4), actionText, action, alertId);
            Items.Add(n);
            while (Items.Count > 4) Items.RemoveAt(0);
            Update();
        }
        if (Dispatcher.UIThread.CheckAccess()) Do(); else Dispatcher.UIThread.Post(Do);
    }

    public void Post(Alert alert) => Post(alert.Title, BodyOf(alert), alert.CveId, isAlert: true, alertId: alert.Id);

    /// <summary>Body text: the alert body, or the first change line when the body is empty.</summary>
    private static string BodyOf(Alert a) => !string.IsNullOrWhiteSpace(a.Body) || a.Changes.Count == 0 ? a.Body : ThreatPulse.App.ViewModels.ChangeFormat.Line(a.Changes[0]);

    private void Remove(InAppNotification n) { Items.Remove(n); Update(); }

    /// <summary>Starts/stops the timer and starts the clock of notifications that were waiting for the window.</summary>
    private void Update()
    {
        var visible = _controller.AnimationsEnabled; // window shown, not minimised, not gaming
        if (visible)
            foreach (var n in Items) n.ExpiresAt ??= DateTime.UtcNow + n.Lifetime;
        else
            foreach (var n in Items) n.ExpiresAt = null; // clock pauses while nobody can see it
        var want = visible && Items.Count > 0;
        if (want && !_expiry.IsEnabled) _expiry.Start();
        else if (!want && _expiry.IsEnabled) _expiry.Stop();
    }

    private void Sweep()
    {
        var now = DateTime.UtcNow;
        foreach (var n in Items.Where(n => n.ExpiresAt is { } t && t <= now).ToList()) Items.Remove(n);
        Update();
    }
}

/// <summary>
/// Fans an alert out to the in-app area and (when the window is not in front) the OS toast.
/// While gaming (isGaming() true) OS toasts are queued, not shown; when gaming ends one summary toast
/// ("3 alerts while you were busy") replaces them. Call <see cref="FlushIfIdle"/> when the gaming flag drops
/// (AppController.GamingChanged does this automatically).
/// </summary>
public sealed class CompositeNotifier : INotifier
{
    private readonly NotificationCenter _center;
    private readonly AppController _controller;
    private readonly IShell _shell;
    private readonly INotifier? _os;
    private readonly Func<bool> _isGaming;
    private readonly List<Alert> _held = [];
    private readonly AlertInbox? _inbox;
    private readonly AlertSound? _sound;

    public CompositeNotifier(NotificationCenter center, AppController controller, IShell shell, INotifier? os, Func<bool>? isGaming = null,
        AlertInbox? inbox = null, AlertSound? sound = null)
    {
        _inbox = inbox; _sound = sound;
        _center = center; _controller = controller; _shell = shell; _os = os; _isGaming = isGaming ?? (() => false);
        _controller.GamingChanged += gaming => { if (!gaming) FlushIfIdle(); };
    }

    /// <summary>Alerts waiting for the game to end.</summary>
    public int HeldCount { get { lock (_held) return _held.Count; } }

    public void Show(Alert alert)
    {
        _inbox?.Add(alert); // the bell keeps a record even while alerts are paused (no toast, no sound)
        if (_controller.AlertsPaused) return;
        _center.Post(alert);
        PlaySound();
        if (_os is null || _shell.IsMainWindowActive) return;
        if (_isGaming()) { lock (_held) _held.Add(alert); return; }
        FlushIfIdle();
        Send(alert);
    }

    /// <summary>Shows what was held back (one toast per alert if single, otherwise one summary) once gaming is over.</summary>
    public void FlushIfIdle()
    {
        if (_isGaming()) return;
        List<Alert> batch;
        lock (_held) { batch = [.. _held]; _held.Clear(); }
        if (batch.Count == 0 || _os is null) return;
        if (batch.Count == 1) { Send(batch[0]); return; }
        var cve = batch.Select(a => a.CveId).Distinct().Count() == 1 ? batch[0].CveId : null;
        Send(new Alert(AlertKind.BigNews, $"{batch.Count} alerts while you were busy",
            string.Join("; ", batch.Take(3).Select(a => a.Title)) + (batch.Count > 3 ? "…" : ""), cve));
    }

    /// <summary>Shows a plain information toast: no bell entry and no sound (e.g. "still running in the tray").</summary>
    public void ShowInfo(Alert alert)
    {
        if (_controller.AlertsPaused) return;
        _center.Post(alert);
        if (_os is null || _shell.IsMainWindowActive || _isGaming()) return;
        Send(alert);
    }

    private void PlaySound()
    {
        try { _sound?.PlayForAlert(); } catch (Exception) { /* a missing sound device must never break alerts */ }
    }

    private void Send(Alert alert)
    {
        try { _os?.Show(alert); } catch (Exception) { /* toast failures must never crash the app */ }
    }

    public void ShowTest(Alert alert)
    {
        _center.Post(alert);
        if (_os is null) return;
        try { _os.Show(alert); } catch (Exception) { }
    }
}
