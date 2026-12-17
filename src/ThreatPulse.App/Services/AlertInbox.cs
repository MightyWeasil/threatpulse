using System.Collections.ObjectModel;
using System.Text.Json;
using System.Text.Json.Serialization;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using ThreatPulse.App.ViewModels;
using ThreatPulse.Core.Models;

namespace ThreatPulse.App.Services;

/// <summary>One line in the notification panel.</summary>
public sealed partial class AlertEntry : ObservableObject
{
    public AlertEntry(Alert alert, DateTimeOffset when, bool isRead = false)
    {
        Alert = alert; When = when; _isRead = isRead;
    }
    public Alert Alert { get; }
    public DateTimeOffset When { get; }
    public string Title => Alert.Title;
    public string Body => Alert.Body;
    public string? CveId => Alert.CveId;
    public AlertKind Kind => Alert.Kind;
    public bool HasBody => !string.IsNullOrWhiteSpace(Alert.Body);
    public string AlertId => Alert.Id;
    /// <summary>First recorded change, as one line ("Severity raised: 7.5 → 9.8"); empty for alerts without changes.</summary>
    public string ChangeLine => Alert.Changes.Count > 0 ? ChangeFormat.Line(Alert.Changes[0]) : "";
    public bool HasChangeLine => ChangeLine.Length > 0;
    public string MoreChangesText => Alert.Changes.Count > 1 ? $"and {Alert.Changes.Count - 1} more change{(Alert.Changes.Count == 2 ? "" : "s")}" : "";
    public bool HasMoreChanges => MoreChangesText.Length > 0;
    public string RelativeTime => Format.Relative(When);
    [ObservableProperty, NotifyPropertyChangedFor(nameof(IsUnread))] private bool _isRead;
    public bool IsUnread => !IsRead;
}

/// <summary>
/// The alerts the app has raised (newest first, last <see cref="Max"/>), with read state. Drives the bell badge, the notification panel,
/// the left marker on Live feed cards and the tray tooltip. Persisted to a small JSON file so it survives restarts.
/// </summary>
public sealed partial class AlertInbox : ObservableObject
{
    public const int Max = 50;
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
    private readonly string? _path;
    private readonly TimeProvider _time;

    public AlertInbox(string? filePath = null, AppController? controller = null, TimeProvider? time = null)
    {
        _path = filePath; _time = time ?? TimeProvider.System;
        Load();
        if (controller is not null)
        {
            // Opening a CVE (from a toast, the feed, the panel...) clears its alert marker.
            controller.OpenCveRequested += MarkCveRead;
        }
    }


    public ObservableCollection<AlertEntry> Items { get; } = [];
    public int UnreadCount => Items.Count(i => i.IsUnread);
    public bool HasUnread => UnreadCount > 0;
    public bool IsEmpty => Items.Count == 0;
    public string BadgeText => UnreadCount > 99 ? "99+" : UnreadCount.ToString();
    /// <summary>Raised whenever entries or read states change (feed markers, tray tooltip).</summary>
    public event Action? Changed;

    public AlertEntry Add(Alert alert)
    {
        var e = new AlertEntry(alert, _time.GetLocalNow());
        void Do()
        {
            Items.Insert(0, e);
            while (Items.Count > Max) Items.RemoveAt(Items.Count - 1);
            Touch();
        }
        if (Dispatcher.UIThread.CheckAccess()) Do(); else Dispatcher.UIThread.Post(Do);
        return e;
    }

    /// <summary>The inbox entry for an alert id (null if it has scrolled out of the last <see cref="Max"/>).</summary>
    public AlertEntry? Find(string? alertId) =>
        alertId is null ? null : Items.FirstOrDefault(i => i.Alert.Id == alertId);

    public bool HasUnreadFor(string cveId) =>
        Items.Any(i => i.IsUnread && i.CveId is not null && i.CveId.Equals(cveId, StringComparison.OrdinalIgnoreCase));

    public void MarkRead(AlertEntry e) { if (!e.IsRead) { e.IsRead = true; Touch(); } }

    public void MarkAllRead()
    {
        var any = false;
        foreach (var i in Items.Where(i => i.IsUnread)) { i.IsRead = true; any = true; }
        if (any) Touch();
    }

    public void MarkCveRead(string cveId)
    {
        var any = false;
        foreach (var i in Items.Where(i => i.IsUnread && i.CveId is not null && i.CveId.Equals(cveId, StringComparison.OrdinalIgnoreCase)))
        { i.IsRead = true; any = true; }
        if (any) Touch();
    }

    private void Touch()
    {
        OnPropertyChanged(nameof(UnreadCount)); OnPropertyChanged(nameof(HasUnread)); OnPropertyChanged(nameof(IsEmpty)); OnPropertyChanged(nameof(BadgeText));
        Save();
        Changed?.Invoke();
    }

    private sealed record Stored(DateTimeOffset When, AlertKind Kind, string Title, string Body, string? CveId, long? NewsId, bool IsRead, string? Id = null, List<CveChange>? Changes = null);

    private void Load()
    {
        if (_path is null || !File.Exists(_path)) return;
        try
        {
            var list = JsonSerializer.Deserialize<List<Stored>>(File.ReadAllText(_path), Json) ?? [];
            foreach (var s in list.Take(Max))
                {
                var a = new Alert(s.Kind, s.Title, s.Body, s.CveId, s.NewsId) { Changes = s.Changes ?? [] };
                if (!string.IsNullOrEmpty(s.Id)) a = a with { Id = s.Id };
                Items.Add(new AlertEntry(a, s.When, s.IsRead));
            }
        }
        catch (Exception ex) when (ex is JsonException or IOException) { /* corrupt or locked: start empty */ }
    }

    private void Save()
    {
        if (_path is null) return;
        try
        {
            var data = Items.Take(Max).Select(i => new Stored(i.When, i.Kind, i.Title, i.Body, i.CveId, i.Alert.NewsId, i.IsRead, i.Alert.Id, i.Alert.Changes.ToList())).ToList();
            var tmp = _path + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(data, Json));
            File.Move(tmp, _path, overwrite: true);
        }
        catch (IOException) { /* losing the history is not worth an error */ }
        catch (UnauthorizedAccessException) { }
    }
}
