#if WINDOWS
using Microsoft.Toolkit.Uwp.Notifications;
using ThreatPulse.Core.Models;

namespace ThreatPulse.App.Services;

/// <summary>
/// Windows 10/11 toast notifications for an unpackaged desktop app, via ToastNotificationManagerCompat
/// (it registers the COM activator + AUMID on first use, no installer/shortcut required).
/// Clicking a toast carries "cve=CVE-xxxx" in the activation arguments, which opens the CVE.
/// </summary>
public sealed class WindowsToastNotifier : INotifier
{
    public WindowsToastNotifier(AppController controller)
    {
        ToastNotificationManagerCompat.OnActivated += e =>
        {
            var args = ToastArguments.Parse(e.Argument);
            if (args.TryGetValue("cve", out var id) && !string.IsNullOrWhiteSpace(id)) controller.OpenCve(id, args.TryGetValue("alert", out var aid) && !string.IsNullOrWhiteSpace(aid) ? aid : null);
            else controller.ShowWindow();
        };
    }

    public void Show(Alert alert)
    {
        var b = new ToastContentBuilder()
            .AddText(alert.Title)
            .AddArgument("kind", alert.Kind.ToString());
        if (!string.IsNullOrWhiteSpace(alert.Body)) b.AddText(alert.Body);
        if (alert.CveId is not null) b.AddArgument("cve", alert.CveId);
        b.AddArgument("alert", alert.Id);
        b.Show(t => { t.Tag = alert.CveId is { Length: > 0 } c ? c : Guid.NewGuid().ToString("N")[..12]; });
    }
}
#endif
