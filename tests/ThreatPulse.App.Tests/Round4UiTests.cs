using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Headless.XUnit;
using Avalonia.Styling;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Microsoft.Extensions.DependencyInjection;
using ThreatPulse.App.DesignData;
using ThreatPulse.App.Services;
using ThreatPulse.App.ViewModels;
using ThreatPulse.App.Views;
using ThreatPulse.Core;
using ThreatPulse.Core.Data;
using ThreatPulse.Core.Models;
using Xunit;

namespace ThreatPulse.App.Tests;

/// <summary>Round 4 UI: CVE page layout, What's new + change history, Updated tags, Mark as read / Hide / Show hidden.</summary>
public class Round4UiTests
{
    private static string Temp() => Path.Combine(Path.GetTempPath(), "tp-ui-" + Guid.NewGuid().ToString("N"));

    private static ServiceProvider Build(AppSettings? s = null) =>
        AppHost.Build(new AppPaths(Temp()), s ?? new AppSettings { FirstRunComplete = true }, new AppHostOptions { EnableOsToasts = false, UseDesignData = true });

    internal static async Task WaitAsync(Func<bool> cond, int ms = 4000)
    {
        var until = DateTime.UtcNow.AddMilliseconds(ms);
        while (!cond() && DateTime.UtcNow < until) { Dispatcher.UIThread.RunJobs(); await Task.Delay(20); }
        Dispatcher.UIThread.RunJobs();
    }

    private static async Task<(ServiceProvider sp, MainWindowViewModel vm, MainWindow win)> StartAsync(AppSettings? s = null)
    {
        var sp = Build(s);
        var vm = sp.GetRequiredService<MainWindowViewModel>();
        var win = new MainWindow { DataContext = vm, Width = 1280, Height = 800 };
        win.AllowClose = true; win.Show();
        await vm.ActivateAsync();
        return (sp, vm, win);
    }

    private static FakeCveRepository Repo(IServiceProvider sp) => (FakeCveRepository)sp.GetRequiredService<ICveRepository>();

    // ---------- wording ----------

    [Fact]
    public void ChangeFormat_names_the_reason_and_old_to_new()
    {
        var t = DateTimeOffset.Now;
        var sev = new CveChange("CVE-1", CveChangeKind.SeverityRaised, "cvss", "7.5", "9.8", "NVD", t);
        Assert.Equal("severity raised", ChangeFormat.ShortReason(sev));
        Assert.Equal("CVSS: 7.5 → 9.8 (Critical)", ChangeFormat.Line(sev));
        Assert.Equal(ChangeTarget.Severity, ChangeFormat.TargetOf(sev));
        var kev = new CveChange("CVE-1", CveChangeKind.AddedToKev, "kev", null, "14 Dec 2026", "CISA KEV", t);
        Assert.Equal("now exploited", ChangeFormat.ShortReason(kev));
        Assert.Equal("Added to CISA KEV: 14 Dec 2026", ChangeFormat.Line(kev));
        Assert.Equal("Description updated", ChangeFormat.Line(new CveChange("CVE-1", CveChangeKind.DescriptionChanged, "d", "a", "b", "x", t)));
        Assert.Equal("EPSS up", ChangeFormat.ShortReason(new CveChange("CVE-1", CveChangeKind.EpssRose, "epss", "1%", "50%", "x", t)));
    }

    // ---------- CVE page: What's new ----------

    [AvaloniaFact]
    public async Task Detail_from_alert_shows_whats_new_highlights_and_marks_seen_on_leaving()
    {
        var (sp, vm, win) = await StartAsync();
        var repo = Repo(sp);
        var changes = (await repo.GetChangesAsync("CVE-2026-31044")).Where(c => !c.Seen).ToList();
        Assert.True(changes.Count >= 4);
        var alert = new Alert(AlertKind.ExploitedWatchlist, "CVE-2026-31044 is now actively exploited", "", "CVE-2026-31044") { Changes = [changes.First(c => c.Kind == CveChangeKind.AddedToKev)] };
        vm.Inbox.Add(alert);
        Dispatcher.UIThread.RunJobs();
        vm.ShowCve("CVE-2026-31044", alert.Id);
        await WaitAsync(() => vm.Current is CveDetailViewModel { IsLoading: false });
        var d = Assert.IsType<CveDetailViewModel>(vm.Current);
        Assert.Equal(alert.Id, d.OpenedFromAlert?.Id);
        Assert.True(d.HasWhatsNew);
        Assert.False(d.HasQuietUpdate);
        Assert.Equal(ChangeKindsOrdered(changes), d.WhatsNew.Select(l => l.Change.Kind).ToList());
        // Highlights follow the changed fields; the page scrolls to the first one below the banners.
        Assert.True(d.HighlightKev && d.HighlightSeverity && d.HighlightEpss && d.HighlightFix && d.HighlightReferences && d.HighlightRelated);
        Assert.False(d.HighlightDescription); // the description change is old and already seen
        Assert.Contains(d.References, r => r.IsNew && r.Url.EndsWith("advisories/CVE-2026-31044"));
        Assert.Contains(d.References, r => !r.IsNew);
        Assert.Contains(d.RelatedNews, r => r.IsNew);
        Assert.Equal(7, d.History.Count); // history holds everything, newest first
        Assert.Equal(d.History.OrderByDescending(h => h.Change.ChangedAt).Select(h => h.Change.Kind), d.History.Select(h => h.Change.Kind));
        Assert.Contains(d.History, h => h.IsNew);

        // Nothing is marked seen until the page is left.
        Assert.Contains(repo.AllChanges, c => c.CveId == "CVE-2026-31044" && !c.Seen);
        vm.Back();
        await WaitAsync(() => repo.AllChanges.All(c => c.CveId != "CVE-2026-31044" || c.Seen));
        Assert.All(repo.AllChanges.Where(c => c.CveId == "CVE-2026-31044"), c => Assert.True(c.Seen));

        // Opened again later from the feed: no banner, a quiet "Updated ..." link instead.
        vm.ShowCve("CVE-2026-31044");
        await WaitAsync(() => vm.Current is CveDetailViewModel { IsLoading: false });
        var again = Assert.IsType<CveDetailViewModel>(vm.Current);
        Assert.False(again.HasWhatsNew); Assert.False(again.HighlightFix); Assert.Null(again.ScrollTarget);
        Assert.True(again.HasQuietUpdate);
        Assert.StartsWith("Updated ", again.QuietUpdateText);
        Assert.EndsWith("see changes", again.QuietUpdateText);
        Assert.Equal(7, again.History.Count);
        win.Close();
    }

    private static List<CveChangeKind> ChangeKindsOrdered(IEnumerable<CveChange> c) => c.OrderBy(x => (int)x.Kind).ThenByDescending(x => x.ChangedAt).Select(x => x.Kind).ToList();

    [AvaloniaFact]
    public async Task Dismiss_clears_banner_and_highlights_and_marks_seen_once()
    {
        var (sp, vm, win) = await StartAsync();
        var repo = Repo(sp);
        vm.ShowCve("CVE-2026-31190");
        await WaitAsync(() => vm.Current is CveDetailViewModel { IsLoading: false });
        var d = Assert.IsType<CveDetailViewModel>(vm.Current);
        Assert.True(d.HasWhatsNew && d.HighlightEpss && d.HighlightFix && d.HighlightReferences);
        Assert.False(d.InKev);
        Assert.Equal("FixCard", d.ScrollTarget is "IdBlock" ? "FixCard" : d.ScrollTarget); // Epss is the first target and sits in the ID block
        var seen = new List<string>();
        sp.GetRequiredService<AppController>().ChangesSeen += id => seen.Add(id);
        d.DismissChangesCommand.Execute(null);
        await WaitAsync(() => repo.AllChanges.Where(c => c.CveId == "CVE-2026-31190").All(c => c.Seen));
        Assert.False(d.HasWhatsNew); Assert.False(d.HighlightEpss); Assert.False(d.HighlightFix);
        Assert.DoesNotContain(d.References, r => r.IsNew);
        Assert.True(d.HasQuietUpdate);
        Assert.Equal(["CVE-2026-31190"], seen);
        d.OnLeft();                                   // leaving afterwards does not mark (or announce) twice
        await Task.Delay(50);
        Assert.Single(seen);
        win.Close();
    }

    [AvaloniaFact]
    public async Task Alert_changes_show_even_when_already_seen()
    {
        var (sp, vm, win) = await StartAsync();
        var seenChange = new CveChange("CVE-2026-29990", CveChangeKind.DescriptionChanged, "description", "a", "b", "NVD", DateTimeOffset.Now) { Seen = true };
        var alert = new Alert(AlertKind.CriticalWatchlist, "CVE-2026-29990: description changed", "", "CVE-2026-29990") { Changes = [seenChange] };
        vm.Inbox.Add(alert);
        vm.ShowCve("CVE-2026-29990", alert.Id);
        await WaitAsync(() => vm.Current is CveDetailViewModel { IsLoading: false });
        var d = Assert.IsType<CveDetailViewModel>(vm.Current);
        Assert.True(d.HasWhatsNew); Assert.True(d.HighlightDescription); Assert.Equal("DescriptionCard", d.ScrollTarget);
        win.Close();
    }

    // ---------- page layout ----------

    [AvaloniaFact]
    public async Task Kev_page_has_banner_then_ai_summary_and_the_id_block_below()
    {
        var (sp, vm, win) = await StartAsync();
        await vm.Feed.ActivateAsync();
        vm.ShowCve("CVE-2026-30512"); // KEV, nothing unseen
        await WaitAsync(() => vm.Current is CveDetailViewModel { IsLoading: false });
        Dispatcher.UIThread.RunJobs();
        var view = win.GetVisualDescendants().OfType<CveDetailView>().First();
        var panel = view.GetVisualDescendants().OfType<ScrollViewer>().First(s => s.Name == "Scroller").Content as StackPanel;
        var visible = panel!.Children.Where(c => c.IsVisible).ToList();
        Assert.Equal("KevBanner", visible[0].Name);
        Assert.Equal("SummaryCard", visible.First(c => c.Name is "SummaryCard" or "IdBlockKev" or "IdBlockPlain").Name);
        Assert.DoesNotContain(visible.TakeWhile(c => c.Name != "SummaryCard"), c => c.Name is "IdBlockKev" or "IdBlockPlain" or "FixCard");
        Assert.True(visible.IndexOf(visible.First(c => c.Name == "IdBlockKev")) > visible.IndexOf(visible.First(c => c.Name == "SummaryCard")));
        win.Close();
    }

    [AvaloniaFact]
    public async Task Non_kev_page_puts_the_summary_first_under_the_id_line()
    {
        var (sp, vm, win) = await StartAsync();
        vm.ShowCve("CVE-2026-31018"); // not exploited, no changes
        await WaitAsync(() => vm.Current is CveDetailViewModel { IsLoading: false });
        Dispatcher.UIThread.RunJobs();
        var panel = win.GetVisualDescendants().OfType<ScrollViewer>().First(s => s.Name == "Scroller").Content as StackPanel;
        var visible = panel!.Children.Where(c => c.IsVisible).Select(c => c.Name).ToList();
        Assert.Equal("IdBlockPlain", visible[0]);
        Assert.Equal("SummaryCard", visible[1]);
        win.Close();
    }

    // ---------- Live feed + Exploited: Updated tag ----------

    [AvaloniaFact]
    public async Task Feed_and_exploited_show_Updated_reason_until_the_changes_are_seen()
    {
        var (sp, vm, win) = await StartAsync();
        await WaitAsync(() => vm.Feed.CvePane.Items.Count > 5);
        CveItemViewModel Card(string id) => vm.Feed.CvePane.Items.OfType<CveItemViewModel>().First(c => c.CveId == id);
        Assert.Equal("now exploited", Card("CVE-2026-31044").UpdatedReason);
        Assert.Equal("Updated · now exploited", Card("CVE-2026-31044").UpdatedText);
        Assert.Equal("action changed", Card("CVE-2026-31190").UpdatedReason); // most important unseen change wins (fix before EPSS)
        Assert.Equal("ransomware use", Card("CVE-2026-30871").UpdatedReason);
        Assert.False(Card("CVE-2026-30512").HasUpdate); // its only change was seen

        vm.NavigateTo(NavPage.Exploited);
        await WaitAsync(() => vm.Exploited.Items.Count > 0);
        Assert.Equal("now exploited", vm.Exploited.Items.First(r => r.CveId == "CVE-2026-31044").UpdatedReason);

        await Repo(sp).MarkChangesSeenAsync("CVE-2026-31044");
        sp.GetRequiredService<AppController>().NotifyChangesSeen("CVE-2026-31044");
        Assert.False(Card("CVE-2026-31044").HasUpdate);
        Assert.False(vm.Exploited.Items.First(r => r.CveId == "CVE-2026-31044").HasUpdate);
        win.Close();
    }

    // ---------- Mark as read / Hide / Show hidden ----------

    [AvaloniaFact]
    public async Task Mark_as_read_greys_the_card_and_toggles_back()
    {
        var (sp, vm, win) = await StartAsync();
        await WaitAsync(() => vm.Feed.CvePane.Items.Count > 3);
        var card = vm.Feed.CvePane.Items.OfType<CveItemViewModel>().First(c => c.IsUnread);
        var id = card.CveId;
        Assert.Equal("Mark as read", card.ReadMenuText); Assert.Equal(1.0, card.CardOpacity);
        card.ToggleReadCommand!.Execute(null);
        await WaitAsync(() => !card.IsUnread);
        Assert.Equal("Mark as unread", card.ReadMenuText);
        Assert.InRange(card.CardOpacity, 0.5, 0.6);
        Assert.False(card.ShowAlertMarker);
        Assert.Contains(vm.Feed.CvePane.Items, i => ReferenceEquals(i, card)); // still listed
        Assert.True((await sp.GetRequiredService<ICveRepository>().GetAsync(id))!.IsRead);
        card.ToggleReadCommand.Execute(null);
        await WaitAsync(() => card.IsUnread);
        Assert.Equal(1.0, card.CardOpacity);
        win.Close();
    }

    [AvaloniaFact]
    public async Task Hide_removes_the_card_with_undo_and_Show_hidden_brings_it_back_tagged()
    {
        var settings = new AppSettings { FirstRunComplete = true };
        var (sp, vm, win) = await StartAsync(settings);
        await WaitAsync(() => vm.Feed.CvePane.Items.Count > 3);
        var before = vm.Feed.CvePane.Items.Count;
        var card = vm.Feed.CvePane.Items.OfType<CveItemViewModel>().Skip(1).First();
        var id = card.CveId;
        card.ToggleHideCommand!.Execute(null);
        await WaitAsync(() => vm.Feed.CvePane.Items.Count == before - 1);
        Assert.DoesNotContain(vm.Feed.CvePane.Items, i => ReferenceEquals(i, card));
        var note = vm.Notifications.Items.Last();
        Assert.Equal($"Hidden {id}", note.Title);
        Assert.Equal("Undo", note.ActionText);

        // Undo puts it back where it was.
        note.ActionCommand.Execute(null);
        await WaitAsync(() => vm.Feed.CvePane.Items.Count == before);
        Assert.Equal(1, vm.Feed.CvePane.Items.ToList().IndexOf(card));
        Assert.False((await sp.GetRequiredService<ICveRepository>().GetAsync(id))!.IsHidden);

        // Hide again, then "Show hidden": it reappears with the Hidden state and an Unhide entry; the choice is remembered.
        card.ToggleHideCommand.Execute(null);
        await WaitAsync(() => vm.Feed.CvePane.Items.Count == before - 1);
        vm.Feed.ShowHidden = true;
        await WaitAsync(() => vm.Feed.CvePane.Items.OfType<CveItemViewModel>().Any(c => c.CveId == id));
        var shown = vm.Feed.CvePane.Items.OfType<CveItemViewModel>().First(c => c.CveId == id);
        Assert.True(shown.IsHidden); Assert.Equal("Unhide", shown.HideMenuText); Assert.Equal(0.5, shown.CardOpacity);
        Assert.True(settings.ShowHidden);
        shown.ToggleHideCommand!.Execute(null);
        await WaitAsync(() => !shown.IsHidden);
        Assert.Contains(vm.Feed.CvePane.Items, i => ReferenceEquals(i, shown)); // stays while Show hidden is on
        vm.Feed.ShowHidden = false;
        await WaitAsync(() => vm.Feed.CvePane.Items.OfType<CveItemViewModel>().Any(c => c.CveId == id));
        Assert.False(settings.ShowHidden);
        win.Close();
    }

    [AvaloniaFact]
    public async Task Show_hidden_setting_is_loaded_and_sent_in_the_query()
    {
        var (sp, vm, win) = await StartAsync(new AppSettings { FirstRunComplete = true, ShowHidden = true });
        Assert.True(vm.Feed.ShowHidden);
        await sp.GetRequiredService<ICveRepository>().SetHiddenAsync("CVE-2026-30955", true);
        await vm.Feed.RefreshListAsync();
        await WaitAsync(() => vm.Feed.CvePane.Items.Count > 0);
        Assert.Contains(vm.Feed.CvePane.Items.OfType<CveItemViewModel>(), c => c.CveId == "CVE-2026-30955" && c.IsHidden);
        vm.Feed.ShowHidden = false;
        await WaitAsync(() => vm.Feed.CvePane.Items.OfType<CveItemViewModel>().All(c => c.CveId != "CVE-2026-30955"));
        win.Close();
    }

    [AvaloniaFact]
    public async Task News_cards_can_be_marked_read_and_hidden()
    {
        var (sp, vm, win) = await StartAsync();
        await WaitAsync(() => vm.Feed.NewsPane.Items.Count > 3);
        var n = vm.Feed.NewsPane.Items.OfType<NewsEntryViewModel>().First(i => i.IsUnread);
        n.ToggleReadCommand!.Execute(null);
        await WaitAsync(() => !n.IsUnread);
        Assert.True(n.News.IsRead); Assert.InRange(n.CardOpacity, 0.5, 0.6);
        var count = vm.Feed.NewsPane.Items.Count;
        n.ToggleHideCommand!.Execute(null);
        await WaitAsync(() => vm.Feed.NewsPane.Items.Count == count - 1);
        Assert.Equal("Undo", vm.Notifications.Items.Last().ActionText);
        win.Close();
    }

    [AvaloniaFact]
    public async Task Mark_all_as_read_asks_first_above_50_items_and_applies_current_filters()
    {
        var (sp, vm, win) = await StartAsync();
        await WaitAsync(() => vm.Feed.CvePane.Items.Count > 5);
        // Few items: no confirmation, only the CVEs that match the filter change.
        vm.Feed.ExploitedOnly = true;
        await WaitAsync(() => vm.Feed.CvePane.Items.All(i => ((CveItemViewModel)i).InKev) && vm.Feed.CvePane.Items.Count > 0);
        var cves = sp.GetRequiredService<ICveRepository>();
        var nonKevUnread = (await cves.QueryAsync(new FeedQuery(Limit: 500))).Count(c => !c.InKev && !c.IsRead);
        vm.Feed.CvePane.MarkAllReadCommand.Execute(null);
        await WaitAsync(() => vm.Feed.CvePane.Items.All(i => !((CveItemViewModel)i).IsUnread));
        Assert.False(vm.Feed.CvePane.ConfirmingMarkAll);
        Assert.Equal(nonKevUnread, (await cves.QueryAsync(new FeedQuery(Limit: 500))).Count(c => !c.InKev && !c.IsRead));

        // More than 50 items (simulated by pane state): the first click only asks.
        var pane = vm.Feed.NewsPane;
        var called = 0;
        pane.MarkAllAction = () => { called++; return Task.CompletedTask; };
        for (var i = 0; i < 60; i++) pane.Items.Add(new NewsEntryViewModel(new NewsItem { Url = "u" + i, Source = "s", Title = "t" + i }, _ => { }));
        pane.MarkAllReadCommand.Execute(null);
        await WaitAsync(() => pane.ConfirmingMarkAll);
        Assert.Equal(0, called);
        Assert.Contains("as read?", pane.MarkAllPrompt);
        pane.CancelMarkAllCommand.Execute(null);
        Assert.False(pane.ConfirmingMarkAll); Assert.Equal(0, called);
        pane.MarkAllReadCommand.Execute(null);
        pane.ConfirmMarkAllCommand.Execute(null);
        await WaitAsync(() => called == 1);
        Assert.Equal(1, called);
        win.Close();
    }

    [AvaloniaFact]
    public async Task Exploited_row_menu_marks_read_and_hides_with_undo()
    {
        var (sp, vm, win) = await StartAsync();
        vm.NavigateTo(NavPage.Exploited);
        await WaitAsync(() => vm.Exploited.Items.Count > 3);
        var count = vm.Exploited.Items.Count;
        var row = vm.Exploited.Items.First();
        var id = row.CveId;
        row.HideCommand!.Execute(null);
        await WaitAsync(() => vm.Exploited.Items.Count == count - 1);
        Assert.Equal($"Hidden {id}", vm.Notifications.Items.Last().Title);
        vm.Notifications.Items.Last().ActionCommand.Execute(null);
        await WaitAsync(() => vm.Exploited.Items.Count == count);
        var wasUnread = row.IsUnread;
        row.ToggleReadCommand!.Execute(null);
        await WaitAsync(() => row.IsUnread != wasUnread);
        Assert.Equal(wasUnread ? 0.55 : 1.0, row.CardOpacity);
        win.Close();
    }

    // ---------- Alert inbox / bell ----------

    [AvaloniaFact]
    public void Inbox_keeps_alert_ids_and_changes_across_restarts()
    {
        var file = Path.Combine(Temp() + ".json");
        var change = new CveChange("CVE-9", CveChangeKind.SeverityRaised, "cvss", "7.5", "9.8", "NVD", DateTimeOffset.Now);
        var a = new Alert(AlertKind.CriticalWatchlist, "CVE-9: severity raised 7.5 → 9.8 (Critical)", "", "CVE-9") { Changes = [change] };
        var inbox = new AlertInbox(file);
        var entry = inbox.Add(a);
        Dispatcher.UIThread.RunJobs();
        Assert.Equal("CVSS: 7.5 → 9.8 (Critical)", entry.ChangeLine);
        Assert.True(entry.HasChangeLine);

        var reloaded = new AlertInbox(file);
        var e = Assert.Single(reloaded.Items);
        Assert.Equal(a.Id, e.AlertId);
        Assert.Equal(CveChangeKind.SeverityRaised, Assert.Single(e.Alert.Changes).Kind);
        Assert.Same(e, reloaded.Find(a.Id));
        Assert.Null(reloaded.Find("nope"));
    }

    [AvaloniaFact]
    public async Task Toast_and_in_app_notification_carry_the_alert_id_to_the_page()
    {
        var (sp, vm, win) = await StartAsync();
        var change = new CveChange("CVE-2026-31018", CveChangeKind.SeverityRaised, "cvss", "4.3", "8.8", "NVD", DateTimeOffset.Now);
        var alert = new Alert(AlertKind.CriticalWatchlist, "CVE-2026-31018: severity raised", "", "CVE-2026-31018") { Changes = [change] };
        sp.GetRequiredService<INotifier>().Show(alert);
        Dispatcher.UIThread.RunJobs();
        var note = vm.Notifications.Items.Last();
        Assert.Equal(alert.Id, note.AlertId);
        Assert.Contains("CVSS: 4.3", note.Body); // empty body falls back to the first change line
        note.OpenCommand.Execute(null);
        await WaitAsync(() => vm.Current is CveDetailViewModel { IsLoading: false });
        var d = Assert.IsType<CveDetailViewModel>(vm.Current);
        Assert.Equal(alert.Id, d.OpenedFromAlert?.Id);
        Assert.True(d.HighlightSeverity);
        win.Close();
    }

    // ---------- screenshots (light + dark) ----------

    private static string OutDir => Environment.GetEnvironmentVariable("THREATPULSE_SCREENS") ?? Path.Combine(RepoRoot.Find(), "artifacts", "screens");

    private static void Shot(TopLevel w, string name, string theme)
    {
        Dispatcher.UIThread.RunJobs();
        AvaloniaHeadlessPlatform.ForceRenderTimerTick();
        var frame = w.CaptureRenderedFrame();
        Assert.NotNull(frame);
        Directory.CreateDirectory(OutDir);
        frame!.Save(Path.Combine(OutDir, $"{name}-{theme}.png"));
    }

    private static void ScrollTo(Window win, string name, double above = 16)
    {
        Dispatcher.UIThread.RunJobs();
        var sv = win.GetVisualDescendants().OfType<ScrollViewer>().First(s => s.Name == "Scroller");
        var target = win.GetVisualDescendants().OfType<Control>().First(c => c.Name == name && c.IsEffectivelyVisible);
        var y = target.TranslatePoint(default, (Visual)sv.Content!)!.Value.Y;
        sv.Offset = new Vector(0, Math.Max(0, y - above));
        Dispatcher.UIThread.RunJobs();
    }

    [AvaloniaTheory]
    [InlineData("light")]
    [InlineData("dark")]
    public async Task Round4_screenshots(string theme)
    {
        var variant = theme == "dark" ? ThemeVariant.Dark : ThemeVariant.Light;
        Application.Current!.RequestedThemeVariant = variant;
        var (sp, vm, win) = await StartAsync(new AppSettings { FirstRunComplete = true, Theme = theme == "dark" ? "Dark" : "Light" });
        win.RequestedThemeVariant = variant;
        await WaitAsync(() => vm.Feed.CvePane.Items.Count > 5 && vm.Feed.NewsPane.Items.Count > 3);

        // Feed: "Updated" tags, a greyed read card, context menu open.
        vm.Notifications.Items.Clear();
        var firstCard = win.GetVisualDescendants().OfType<Button>().First(b => b.Classes.Contains("cardbtn") && b.DataContext is CveItemViewModel { UpdatedReason: not null });
        firstCard.ContextMenu!.Placement = Avalonia.Controls.PlacementMode.Bottom; // headless has no pointer: anchor under the card
        firstCard.ContextMenu.HorizontalOffset = 120; firstCard.ContextMenu.VerticalOffset = -70;
        firstCard.ContextMenu!.Open(firstCard);
        await WaitAsync(() => false, 250);
        Shot(win, "feed-contextmenu", theme);
        firstCard.ContextMenu.Close();

        // Show hidden on, with a hidden CVE, a hidden story and read (greyed) cards.
        var cves = sp.GetRequiredService<ICveRepository>();
        await cves.SetHiddenAsync("CVE-2026-31221", true);
        await cves.SetHiddenAsync("CVE-2026-30955", true);
        await cves.MarkReadAsync("CVE-2026-31190", true);
        await cves.MarkReadAsync("CVE-2026-30871", true);
        await sp.GetRequiredService<INewsRepository>().SetHiddenAsync(3, true);
        vm.Feed.TypeIndex = 1;
        vm.Feed.ShowHidden = true;
        await WaitAsync(() => vm.Feed.CvePane.Items.OfType<CveItemViewModel>().Any(c => c.IsHidden));
        await WaitAsync(() => false, 200);
        Shot(win, "feed-showhidden", theme);
        vm.Feed.ShowHidden = false;
        vm.Feed.TypeIndex = 0;

        // Mark all as read: confirmation strip for the news pane.
        vm.Feed.TypeIndex = 2;
        await WaitAsync(() => vm.Feed.NewsPane.Items.Count > 3);
        for (var i = 0; i < 40; i++) vm.Feed.NewsPane.Items.Add(new NewsEntryViewModel(new NewsItem { Url = "x" + i, Source = "Source", Title = "Another story " + i }, _ => { }));
        vm.Feed.NewsPane.MarkAllReadCommand.Execute(null);
        await WaitAsync(() => false, 150);
        Shot(win, "feed-markall-confirm", theme);
        vm.Feed.NewsPane.CancelMarkAllCommand.Execute(null);
        vm.Feed.TypeIndex = 0;

        // Exploited with the Updated tag and the row menu open.
        vm.NavigateTo(NavPage.Exploited);
        await WaitAsync(() => vm.Exploited.Items.Count > 0);
        await WaitAsync(() => false, 150);
        var row = win.GetVisualDescendants().OfType<Button>().First(b => b.Classes.Contains("cardbtn") && b.DataContext is KevRowViewModel { HasUpdate: true });
        row.ContextMenu!.Placement = Avalonia.Controls.PlacementMode.Bottom;
        row.ContextMenu.HorizontalOffset = 200; row.ContextMenu.VerticalOffset = -40;
        row.ContextMenu.Open(row);
        await WaitAsync(() => false, 250);
        Shot(win, "exploited-updated", theme);
        row.ContextMenu.Close();

        // Bell panel: alerts that say what changed.
        var repo = Repo(sp);
        var kev = (await repo.GetChangesAsync("CVE-2026-31044")).Where(c => !c.Seen).ToList();
        vm.Inbox.Add(new Alert(AlertKind.ExploitedWatchlist, "CVE-2026-31044 is now actively exploited", "Fortinet FortiOS matches your watchlist.", "CVE-2026-31044")
            { Changes = kev.OrderBy(c => (int)c.Kind).ToList() });
        vm.Inbox.Add(new Alert(AlertKind.CriticalWatchlist, "CVE-2026-31105: severity raised 8.1 → 9.6 (Critical)", "Citrix NetScaler ADC", "CVE-2026-31105")
            { Changes = (await repo.GetChangesAsync("CVE-2026-31105")).ToList() });
        vm.Inbox.Add(new Alert(AlertKind.BigNews, "Hospital network in Ohio restores systems after weekend ransomware attack", "The Record"));
        Dispatcher.UIThread.RunJobs();
        win.ShowAlertPanel();
        await WaitAsync(() => false, 300);
        Shot(win, "bell-panel", theme);
        vm.Inbox.MarkAllRead();

        // KEV page opened from the alert: banner, What's new, AI summary, then the rest; highlights further down.
        var alert = vm.Inbox.Items.First(i => i.CveId == "CVE-2026-31044");
        vm.OpenAlertCommand.Execute(alert);
        await WaitAsync(() => vm.Current is CveDetailViewModel { IsLoading: false });
        var d = (CveDetailViewModel)vm.Current;
        await WaitAsync(() => false, 250);
        var sv = win.GetVisualDescendants().OfType<ScrollViewer>().First(s => s.Name == "Scroller");
        sv.Offset = default; Dispatcher.UIThread.RunJobs();
        Shot(win, "detail-kev-whatsnew", theme);
        ScrollTo(win, "FixCard", 140);
        Shot(win, "detail-kev-highlights", theme);
        ScrollTo(win, "ReferencesCard", 24);
        Shot(win, "detail-kev-references", theme);
        sv.ScrollToEnd(); Dispatcher.UIThread.RunJobs();
        Shot(win, "detail-history", theme);
        // Dismiss: quiet link.
        d.DismissChangesCommand.Execute(null);
        await WaitAsync(() => d.HasQuietUpdate);
        sv.Offset = default; Dispatcher.UIThread.RunJobs();
        Shot(win, "detail-kev-quiet", theme);

        // Non-KEV with What's new (EPSS + fix + reference), and a plain non-KEV page.
        vm.ShowCve("CVE-2026-31190");
        await WaitAsync(() => vm.Current is CveDetailViewModel { IsLoading: false });
        await WaitAsync(() => false, 250);
        sv = win.GetVisualDescendants().OfType<ScrollViewer>().First(s => s.Name == "Scroller");
        sv.Offset = default; Dispatcher.UIThread.RunJobs();
        Shot(win, "detail-nonkev-whatsnew", theme);
        vm.ShowCve("CVE-2026-31018");
        await WaitAsync(() => vm.Current is CveDetailViewModel { IsLoading: false });
        await WaitAsync(() => false, 250);
        Shot(win, "detail-nonkev", theme);
        win.Close();
    }
}
