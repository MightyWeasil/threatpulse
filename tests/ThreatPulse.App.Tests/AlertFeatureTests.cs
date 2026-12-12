using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Headless.XUnit;
using Avalonia.Styling;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Microsoft.Extensions.DependencyInjection;
using System.Text.Json;
using ThreatPulse.App.DesignData;
using ThreatPulse.App.Services;
using ThreatPulse.App.ViewModels;
using ThreatPulse.App.Views;
using ThreatPulse.Core;
using ThreatPulse.Core.Alerts;
using ThreatPulse.Core.Models;
using Xunit;

namespace ThreatPulse.App.Tests;

internal sealed class RecordingPlayer : ISoundPlayer
{
    public int Plays;
    public bool Play() { Plays++; return true; }
}

internal sealed class ManualClock(DateTimeOffset start) : TimeProvider
{
    public DateTimeOffset Now { get; set; } = start;
    public override DateTimeOffset GetUtcNow() => Now.ToUniversalTime();
    public override TimeZoneInfo LocalTimeZone => TimeZoneInfo.Utc;
}

public class AlertFeatureTests
{
    private static string Temp() => Path.Combine(Path.GetTempPath(), "tp-ui-" + Guid.NewGuid().ToString("N"));

    private static ServiceProvider Build(AppSettings? s = null, AppHostOptions? o = null, string? root = null) =>
        AppHost.Build(new AppPaths(root ?? Temp()), s ?? new AppSettings { FirstRunComplete = true },
            o ?? new AppHostOptions { EnableOsToasts = false, UseDesignData = true });

    private static async Task WaitAsync(Func<bool> cond, int ms = 4000)
    {
        var until = DateTime.UtcNow.AddMilliseconds(ms);
        while (!cond() && DateTime.UtcNow < until) { Dispatcher.UIThread.RunJobs(); await Task.Delay(20); }
        Dispatcher.UIThread.RunJobs();
    }

    private static Alert A(string id, AlertKind k = AlertKind.ExploitedWatchlist) => new(k, $"Alert {id}", "body", id);

    // ---------- inbox ----------

    [AvaloniaFact]
    public void Inbox_counts_unread_marks_read_and_keeps_last_50()
    {
        var inbox = new AlertInbox();
        for (var i = 0; i < 60; i++) inbox.Add(A($"CVE-2026-{i}"));
        Assert.Equal(50, inbox.Items.Count);
        Assert.Equal(50, inbox.UnreadCount);
        Assert.Equal("CVE-2026-59", inbox.Items[0].CveId);   // newest first
        Assert.True(inbox.HasUnreadFor("cve-2026-59"));
        inbox.MarkCveRead("CVE-2026-59");
        Assert.False(inbox.HasUnreadFor("CVE-2026-59"));
        Assert.Equal(49, inbox.UnreadCount);
        var changes = 0; inbox.Changed += () => changes++;
        inbox.MarkAllRead();
        Assert.Equal(0, inbox.UnreadCount); Assert.False(inbox.HasUnread);
        Assert.Equal(1, changes);
    }

    [AvaloniaFact]
    public void Inbox_persists_to_json_and_reloads_with_read_state()
    {
        var file = Path.Combine(Temp(), "alerts.json"); Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        var a = new AlertInbox(file);
        a.Add(A("CVE-1")); a.Add(A("CVE-2", AlertKind.CriticalWatchlist));
        a.MarkCveRead("CVE-1");
        var b = new AlertInbox(file);
        Assert.Equal(2, b.Items.Count);
        Assert.Equal(1, b.UnreadCount);
        Assert.Equal(AlertKind.CriticalWatchlist, b.Items[0].Kind);
        Assert.True(b.Items.First(i => i.CveId == "CVE-1").IsRead);
        File.WriteAllText(file, "{ not json");
        Assert.Empty(new AlertInbox(file).Items);          // corrupt file: start empty, no crash
    }

    [AvaloniaFact]
    public void Opening_a_cve_clears_its_unread_alerts()
    {
        var c = new AppController();
        var inbox = new AlertInbox(null, c);
        inbox.Add(A("CVE-9")); inbox.Add(A("CVE-8"));
        c.OpenCve("CVE-9");
        Dispatcher.UIThread.RunJobs();
        Assert.False(inbox.HasUnreadFor("CVE-9"));
        Assert.True(inbox.HasUnreadFor("CVE-8"));
    }

    // ---------- sound ----------

    private static AlertSound Sound(AppSettings s, RecordingPlayer p, ManualClock t, Func<bool>? gaming = null) =>
        new(() => s, gaming ?? (() => false), p, t);

    [Fact]
    public void Sound_respects_setting_gaming_quiet_hours_and_rate()
    {
        var s = new AppSettings { PlayAlertSound = true }; // quiet 22:00-06:00
        var p = new RecordingPlayer();
        var t = new ManualClock(new DateTimeOffset(2026, 12, 1, 12, 0, 0, TimeSpan.Zero));
        var gaming = false;
        var snd = Sound(s, p, t, () => gaming);

        Assert.Equal(SoundDecision.Played, snd.PlayForAlert());
        Assert.Equal(SoundDecision.TooSoon, snd.PlayForAlert());       // a burst gives one chime
        t.Now += TimeSpan.FromSeconds(3);
        gaming = true;
        Assert.Equal(SoundDecision.Gaming, snd.PlayForAlert());
        gaming = false;
        s.PlayAlertSound = false;
        Assert.Equal(SoundDecision.Off, snd.PlayForAlert());
        s.PlayAlertSound = true;
        t.Now = new DateTimeOffset(2026, 12, 1, 23, 30, 0, TimeSpan.Zero);
        Assert.Equal(SoundDecision.QuietHours, snd.PlayForAlert());
        Assert.Equal(1, p.Plays);

        s.PlayAlertSound = false; gaming = true;
        Assert.True(snd.PlayTest());                                    // the test button always plays
        Assert.Equal(2, p.Plays);
    }

    // ---------- notifier wiring ----------

    private sealed class NoShell : IShell
    {
        public Task OpenUrlAsync(string url) => Task.CompletedTask;
        public Task CopyTextAsync(string text) => Task.CompletedTask;
        public void ShowMainWindow() { }
        public bool IsMainWindowActive => true;
    }

    [AvaloniaFact]
    public void Composite_notifier_feeds_inbox_and_sound_but_not_for_info_or_paused_sound()
    {
        var c = new AppController();
        var center = new NotificationCenter(c);
        var inbox = new AlertInbox(null, c);
        var p = new RecordingPlayer();
        var t = new ManualClock(new DateTimeOffset(2026, 12, 1, 12, 0, 0, TimeSpan.Zero));
        var n = new CompositeNotifier(center, c, new NoShell(), null, null, inbox, Sound(new AppSettings(), p, t));

        n.Show(A("CVE-1"));
        Assert.Equal(1, inbox.UnreadCount); Assert.Equal(1, p.Plays); Assert.Single(center.Items);
        n.ShowInfo(new Alert(AlertKind.DailyBriefing, "Still running", ""));
        Assert.Equal(1, inbox.UnreadCount); Assert.Equal(1, p.Plays);
        n.ShowTest(A("CVE-T"));
        Assert.Equal(1, inbox.UnreadCount);

        t.Now += TimeSpan.FromSeconds(5);
        c.PauseAlerts(TimeSpan.FromHours(1));
        n.Show(A("CVE-2"));
        Assert.Equal(2, inbox.UnreadCount);       // recorded on the bell
        Assert.Equal(1, p.Plays);                 // but silent and no toast while paused
        Assert.Equal(3, center.Items.Count);      // toast list: CVE-1, the test toast and CVE-2
    }

    [AvaloniaFact]
    public async Task Alert_shows_badge_marker_tooltip_and_panel_opens_cve()
    {
        var player = new RecordingPlayer();
        await using var sp = Build(new AppSettings { FirstRunComplete = true, QuietStart = new TimeOnly(3, 0), QuietEnd = new TimeOnly(3, 0) }, // no quiet hours
            new AppHostOptions { EnableOsToasts = false, UseDesignData = true, SoundPlayer = player });
        var vm = sp.GetRequiredService<MainWindowViewModel>();
        var win = new MainWindow { DataContext = vm, Width = 1280, Height = 800 };
        win.AllowClose = true; win.Show();
        await vm.ActivateAsync();
        await WaitAsync(() => vm.Feed.CvePane.Items.Count > 0);
        var cve = ((CveItemViewModel)vm.Feed.CvePane.Items[0]).CveId;

        Assert.Contains("no unread alerts", vm.TrayTooltip);
        sp.GetRequiredService<INotifier>().Show(new Alert(AlertKind.ExploitedWatchlist, $"Actively exploited: {cve}", "matches", cve));
        Dispatcher.UIThread.RunJobs();
        Assert.Equal(1, vm.Inbox.UnreadCount);
        Assert.Equal("1", vm.Inbox.BadgeText);
        Assert.Contains("1 unread alert", vm.TrayTooltip);
        Assert.Equal(1, player.Plays);
        Assert.True(((CveItemViewModel)vm.Feed.CvePane.Items.First(i => ((CveItemViewModel)i).CveId == cve)).HasAlertMarker);

        win.ShowAlertPanel();
        Dispatcher.UIThread.RunJobs();
        vm.OpenAlertCommand.Execute(vm.Inbox.Items[0]);
        await WaitAsync(() => vm.Current is CveDetailViewModel);
        Assert.IsType<CveDetailViewModel>(vm.Current);
        Assert.Equal(0, vm.Inbox.UnreadCount);
        Assert.False(((CveItemViewModel)vm.Feed.CvePane.Items.First(i => ((CveItemViewModel)i).CveId == cve)).HasAlertMarker);
        win.Close();
    }

    // ---------- custom feeds + email settings ----------

    [AvaloniaFact]
    public async Task Custom_feeds_add_validate_reject_duplicates_toggle_and_delete()
    {
        var root = Temp();
        var settings = new AppSettings { FirstRunComplete = true };
        await using var sp = Build(settings, root: root);
        var vm = sp.GetRequiredService<SettingsViewModel>();

        vm.NewFeedUrl = "https://bad.example/nothing";
        await vm.AddFeedCommand.ExecuteAsync(null);
        Assert.True(vm.FeedMessageIsError); Assert.Empty(vm.CustomFeeds); Assert.Empty(settings.CustomFeeds);

        vm.NewFeedUrl = "https://blog.example.org/feed";
        await vm.AddFeedCommand.ExecuteAsync(null);
        var f = Assert.Single(vm.CustomFeeds);
        Assert.Equal("blog.example.org", f.Name);                    // the feed's title is the name
        Assert.Equal("blog.example.org", Assert.Single(settings.CustomFeeds).Name);
        Assert.Equal("", vm.NewFeedUrl); Assert.False(vm.FeedMessageIsError);

        vm.NewFeedUrl = "http://BLOG.example.org/feed/";              // same feed, different spelling
        await vm.AddFeedCommand.ExecuteAsync(null);
        Assert.Single(vm.CustomFeeds); Assert.True(vm.FeedMessageIsError); Assert.Contains("already", vm.FeedMessage);
        vm.NewFeedUrl = DefaultFeeds().First().Url;                    // duplicate of a built-in feed
        await vm.AddFeedCommand.ExecuteAsync(null);
        Assert.Single(vm.CustomFeeds);

        f.Enabled = false;
        Assert.Contains("blog.example.org", settings.DisabledFeeds);
        f.AskDeleteCommand.Execute(null);
        Assert.True(f.IsConfirmingDelete);
        f.CancelDeleteCommand.Execute(null);
        Assert.Single(vm.CustomFeeds);
        f.AskDeleteCommand.Execute(null);
        f.ConfirmDeleteCommand.Execute(null);
        Assert.Empty(vm.CustomFeeds); Assert.Empty(settings.CustomFeeds); Assert.Empty(settings.DisabledFeeds);

        static IReadOnlyList<ThreatPulse.Core.Feeds.FeedSource> DefaultFeeds() => ThreatPulse.Core.Feeds.DefaultFeeds.News;
    }

    [AvaloniaFact]
    public async Task Email_settings_save_password_to_secret_store_not_json_and_presets_fill_fields()
    {
        var root = Temp();
        var settings = new AppSettings { FirstRunComplete = true };
        await using var sp = Build(settings, root: root);
        var vm = sp.GetRequiredService<SettingsViewModel>();
        var secrets = sp.GetRequiredService<ISecretStore>();

        vm.SelectedEmailPreset = vm.EmailPresets.First(p => p.Name == "Gmail");
        Assert.Equal("smtp.gmail.com", settings.Email.Host);
        Assert.Equal(587, settings.Email.Port);
        Assert.Equal("StartTls", settings.Email.Security);
        Assert.Contains("app password", vm.EmailPresetNote);
        vm.SelectedEmailPreset = vm.EmailPresets.First(p => p.Name == "Office 365");
        Assert.Equal("smtp.office365.com", vm.EmailHost);

        vm.EmailPassword = "s3cret-pw";
        vm.EmailUsername = "me@example.com"; vm.EmailFrom = "me@example.com"; vm.EmailTo = "me@example.com, you@example.com";
        vm.EmailEnabled = true;
        vm.EmailKinds.First(k => k.Kind == AlertKindName.HighEpss).IsChecked = true;
        vm.EmailKinds.First(k => k.Kind == AlertKindName.DailyBriefing).IsChecked = false;
        Assert.Equal("s3cret-pw", secrets.Get(SecretNames.SmtpPassword));
        Assert.Contains(AlertKindName.HighEpss, settings.Email.Kinds);
        Assert.DoesNotContain(AlertKindName.DailyBriefing, settings.Email.Kinds);

        var json = File.ReadAllText(new AppPaths(root).SettingsPath);
        Assert.DoesNotContain("s3cret-pw", json);
        Assert.Contains("smtp.office365.com", json);

        await vm.SendTestEmailCommand.ExecuteAsync(null);              // design data: fake transport
        Assert.False(vm.EmailTestIsError);
        Assert.Contains("Sent", vm.EmailTestText);
        var fake = (FakeSmtpSender)sp.GetRequiredService<ISmtpSender>();
        Assert.Equal("[ThreatPulse] Test email", Assert.Single(fake.Sent).Subject);

        fake.FailWith = "535 5.7.8 Authentication failed";
        await vm.SendTestEmailCommand.ExecuteAsync(null);
        Assert.True(vm.EmailTestIsError); Assert.Contains("535", vm.EmailTestText);
    }

    [AvaloniaFact]
    public async Task Email_failure_is_shown_once_as_in_app_notification()
    {
        var settings = new AppSettings { FirstRunComplete = true, Email = { Enabled = true, Host = "h", From = "a@b.c", To = "d@e.f" } };
        await using var sp = Build(settings);
        var fake = (FakeSmtpSender)sp.GetRequiredService<ISmtpSender>();
        fake.FailWith = "boom";
        var email = sp.GetRequiredService<EmailNotifier>();
        var center = sp.GetRequiredService<NotificationCenter>();
        await email.SendBatchAsync([A("CVE-1")]);
        await email.SendBatchAsync([A("CVE-2")]);
        Dispatcher.UIThread.RunJobs();
        Assert.Single(center.Items.Where(i => i.Title == "Email notification failed"));
    }
}

/// <summary>Screenshots of the new UI: Data section, Notifications section, open notification panel, feed marker.</summary>
public class AlertScreenshotTests
{
    private static string OutDir =>
        Environment.GetEnvironmentVariable("THREATPULSE_SCREENS") ?? Path.Combine(RepoRoot.Find(), "artifacts", "screens");

    private static async Task WaitAsync(Func<bool> cond, int ms = 4000)
    {
        var until = DateTime.UtcNow.AddMilliseconds(ms);
        while (!cond() && DateTime.UtcNow < until) { Dispatcher.UIThread.RunJobs(); await Task.Delay(25); }
        Dispatcher.UIThread.RunJobs();
    }

    private static void Capture(TopLevel w, string name, string theme)
    {
        Dispatcher.UIThread.RunJobs();
        AvaloniaHeadlessPlatform.ForceRenderTimerTick();
        var frame = w.CaptureRenderedFrame();
        Assert.NotNull(frame);
        Directory.CreateDirectory(OutDir);
        frame!.Save(Path.Combine(OutDir, $"{name}-{theme}.png"));
    }

    public static IEnumerable<object[]> Themes => [["light"], ["dark"]];

    [AvaloniaTheory]
    [MemberData(nameof(Themes))]
    public async Task Render_alert_ui(string theme)
    {
        var variant = theme == "dark" ? ThemeVariant.Dark : ThemeVariant.Light;
        Application.Current!.RequestedThemeVariant = variant;
        var settings = new AppSettings { FirstRunComplete = true, Theme = theme == "dark" ? "Dark" : "Light" };
        settings.Email.Enabled = true;
        await using var sp = AppHost.Build(new AppPaths(Path.Combine(Path.GetTempPath(), "tp-ui-" + Guid.NewGuid().ToString("N"))), settings,
            new AppHostOptions { EnableOsToasts = false, UseDesignData = true });
        var vm = sp.GetRequiredService<MainWindowViewModel>();
        var win = new MainWindow { DataContext = vm, Width = 1280, Height = 800, AllowClose = true, RequestedThemeVariant = variant };
        win.Show();
        await vm.ActivateAsync();
        await WaitAsync(() => vm.Feed.CvePane.Items.Count > 3);

        // Alerts: two unread (one on a card in the feed), one read.
        var ids = vm.Feed.CvePane.Items.OfType<CveItemViewModel>().Take(3).Select(c => c.CveId).ToList();
        var notifier = sp.GetRequiredService<INotifier>();
        notifier.Show(new Alert(AlertKind.BigNews, "Major security story: Fortinet zero-day under attack", "Several outlets report exploitation of a new FortiOS flaw."));
        notifier.Show(new Alert(AlertKind.CriticalWatchlist, $"Critical CVE: {ids[2]} (CVSS 9.8)", "Remote code execution in a product on your watchlist.", ids[2]));
        notifier.Show(new Alert(AlertKind.ExploitedWatchlist, $"Actively exploited: {ids[0]}", "It is in the CISA KEV catalog and matches your watchlist. Known ransomware use.", ids[0]));
        vm.Inbox.MarkRead(vm.Inbox.Items[2]);
        vm.Notifications.Items.Clear();
        await WaitAsync(() => vm.Feed.CvePane.Items.OfType<CveItemViewModel>().Any(c => c.HasAlertMarker));
        Capture(win, "alerts-feed-marker", theme);
        win.ShowAlertPanel();
        await WaitAsync(() => false, 300);
        Capture(win, "alerts-panel", theme);
        vm.Inbox.MarkAllRead(); // closes nothing; hide the flyout again
        win.FindBell().Flyout!.Hide();

        // Data section with custom feeds
        var s = vm.Settings;
        vm.NavigateTo(NavPage.Settings);
        s.SelectSection(SettingsSection.Data);
        s.NewFeedUrl = "https://isc.sans.edu/rssfeed.xml"; await s.AddFeedCommand.ExecuteAsync(null);
        s.NewFeedUrl = "https://www.schneier.com/feed/atom/"; await s.AddFeedCommand.ExecuteAsync(null);
        s.CustomFeeds[1].AskDeleteCommand.Execute(null);
        s.NewFeedUrl = "https://bad.example/page"; await s.AddFeedCommand.ExecuteAsync(null);
        vm.Notifications.Items.Clear();
        Dispatcher.UIThread.RunJobs();
        Scroll(win, bottom: true);
        Capture(win, "settings-data-feeds", theme);

        // Notifications section with the email card
        s.SelectSection(SettingsSection.Notifications);
        s.SelectedEmailPreset = s.EmailPresets.First(p => p.Name == "Gmail");
        s.EmailUsername = "me@gmail.com"; s.EmailPassword = "abcd efgh ijkl mnop"; s.EmailFrom = "me@gmail.com"; s.EmailTo = "me@gmail.com";
        s.SoundTestText = "Played.";
        await s.SendTestEmailCommand.ExecuteAsync(null);
        Scroll(win, bottom: false);
        Capture(win, "settings-notifications-top", theme);
        Scroll(win, bottom: true);
        Capture(win, "settings-notifications-email", theme);
        win.Close();
    }

    private static void Scroll(Window win, bool bottom)
    {
        Dispatcher.UIThread.RunJobs();
        var sv = win.GetVisualDescendants().OfType<ScrollViewer>().First(x => x.IsVisible && x.IsEffectivelyVisible && x.Content is StackPanel);
        if (bottom) sv.ScrollToEnd(); else sv.ScrollToHome();
        Dispatcher.UIThread.RunJobs();
    }
}

internal static class WindowExt
{
    public static Button FindBell(this MainWindow w) => w.GetVisualDescendants().OfType<Button>().First(b => b.Name == "BellButton");
}
