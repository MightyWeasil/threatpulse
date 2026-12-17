using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Headless.XUnit;
using Avalonia.Styling;
using Avalonia.VisualTree;
using Avalonia.Threading;
using Microsoft.Extensions.DependencyInjection;
using ThreatPulse.App.Services;
using ThreatPulse.App.ViewModels;
using ThreatPulse.App.Views;
using ThreatPulse.Core;
using ThreatPulse.Core.Ai;
using ThreatPulse.Core.Models;
using Xunit;

namespace ThreatPulse.App.Tests;

/// <summary>Renders each page in both themes with design data and saves PNGs for visual review.</summary>
public class ScreenshotTests
{
    private static string OutDir =>
        Environment.GetEnvironmentVariable("THREATPULSE_SCREENS") ?? Path.Combine(RepoRoot.Find(), "artifacts", "screens");

    public static IEnumerable<object[]> Cases =>
        from page in new[] { "feed", "exploited", "detail", "detail-ms", "detail-original", "briefing", "settings", "firstrun" }
        from theme in new[] { "light", "dark" }
        select new object[] { page, theme };

    private static async Task WaitAsync(Func<bool> cond, int ms = 4000)
    {
        var until = DateTime.UtcNow.AddMilliseconds(ms);
        while (!cond() && DateTime.UtcNow < until)
        {
            Dispatcher.UIThread.RunJobs();
            await Task.Delay(25);
        }
        Dispatcher.UIThread.RunJobs();
    }

    private static void Capture(TopLevel window, string page, string theme)
    {
        Dispatcher.UIThread.RunJobs();
        AvaloniaHeadlessPlatform.ForceRenderTimerTick();
        var frame = window.CaptureRenderedFrame();
        Assert.NotNull(frame);
        Directory.CreateDirectory(OutDir);
        frame!.Save(Path.Combine(OutDir, $"{page}-{theme}.png"));
    }

    private static void ScrollHeadingToTop(ScrollViewer sv, Control heading)
    {
        Dispatcher.UIThread.RunJobs();
        var y = heading.TranslatePoint(default, (Visual)sv.Content!)!.Value.Y;
        sv.Offset = new Vector(0, Math.Max(0, y - 24));
        Dispatcher.UIThread.RunJobs();
    }

    [AvaloniaTheory]
    [MemberData(nameof(Cases))]
    public async Task Render(string page, string theme)
    {
        var variant = theme == "dark" ? ThemeVariant.Dark : ThemeVariant.Light;
        Application.Current!.RequestedThemeVariant = variant;
        var root = Path.Combine(Path.GetTempPath(), "tp-ui-" + Guid.NewGuid().ToString("N"));
        var paths = new AppPaths(root);
        var settings = new AppSettings { FirstRunComplete = page != "firstrun", Theme = theme == "dark" ? "Dark" : "Light" };
        await using var sp = AppHost.Build(paths, settings, new AppHostOptions
        {
            UseDesignData = true,
            DownloadHoldFraction = page == "settings" ? 0.43 : null,
            InstalledModels = page == "firstrun" ? [] : null,
            EnableOsToasts = false,
        });

        if (page == "firstrun")
        {
            var w = new FirstRunWindow { DataContext = sp.GetRequiredService<FirstRunViewModel>(), Width = 760 };
            w.RequestedThemeVariant = variant;
            w.Show();
            Capture(w, page, theme);
            w.Close();
            return;
        }

        var vm = sp.GetRequiredService<MainWindowViewModel>();
        var win = new MainWindow { DataContext = vm, Width = 1280, Height = 800 };
        win.AllowClose = true;
        win.RequestedThemeVariant = variant;
        win.Show();
        await vm.ActivateAsync();

        switch (page)
        {
            case "feed":
                await WaitAsync(() => vm.Feed.CvePane.Items.Count > 0 && vm.Feed.NewsPane.Items.Count > 0);
                Capture(win, "feed-closed", theme);
                // Severity flyout open with High + Critical ticked.
                vm.Feed.SelectSeverities([Severity.High, Severity.Critical]);
                await WaitAsync(() => vm.Feed.CvePane.Items.All(i => i is CveItemViewModel { Cve.Severity: >= Severity.High }) && vm.Feed.CvePane.Items.Count > 0);
                var sevButton = win.GetVisualDescendants().OfType<Button>().First(b => b.Name == "SeverityButton");
                sevButton.Flyout!.ShowAt(sevButton);
                await WaitAsync(() => false, 250);
                sevButton.Flyout.Hide();
                // Sort dropdown open.
                var sortBox = win.GetVisualDescendants().OfType<ComboBox>().First(b => b.Name == "SortBox");
                vm.Feed.SortIndex = 2;
                await WaitAsync(() => vm.Feed.HasNewsSortNote, 500);
                await WaitAsync(() => false, 250);
                Capture(win, "feed-sorted", theme);
                sortBox.IsDropDownOpen = true;
                await WaitAsync(() => false, 250);
                Capture(win, "feed-sort-open", theme);
                break;
            case "exploited":
                vm.NavigateTo(NavPage.Exploited);
                await WaitAsync(() => vm.Exploited.Items.Count > 0);
                vm.Exploited.Columns.Set("vendor", 260);
                vm.Exploited.Columns.Set("cve", 140);
                await WaitAsync(() => false, 150);
                break;
            case "detail-ms":
                vm.ShowCve("CVE-2026-30871");
                await WaitAsync(() => vm.Current is CveDetailViewModel { IsLoading: false });
                break;
            case "detail-original":
                vm.ShowCve("CVE-2026-29990");
                await WaitAsync(() => vm.Current is CveDetailViewModel { IsLoading: false });
                break;
            case "detail":
                vm.ShowCve("CVE-2026-31044");
                await WaitAsync(() => vm.Current is CveDetailViewModel { IsLoading: false });
                if (vm.Current is CveDetailViewModel d)
                {
                    d.Question = "What should I do first?";
                    d.AskCommand.Execute(null);
                    await WaitAsync(() => d.HasAnswer);
                }
                break;
            case "briefing":
                vm.NavigateTo(NavPage.Briefing);
                await WaitAsync(() => vm.Briefing.Selected is not null);
                break;
            case "settings":
                vm.NavigateTo(NavPage.Settings);
                await WaitAsync(() => vm.Settings.Watchlist.Count > 0);
                vm.Settings.Models[1].DownloadCommand.Execute(null);
                await WaitAsync(() => vm.Settings.Models[1].Percent > 40, 6000);
                // Cloud AI sample state: a saved key, a successful test and a failed one.
                vm.Settings.Providers[1].ApiKey = "sk-ant-demo"; vm.Settings.Providers[1].SaveCommand.Execute(null);
                await vm.Settings.Providers[1].TestCommand.ExecuteAsync(null);
                vm.Settings.ClaudeCodeTile!.ShowState(new(ClaudeCodeState.NotInstalled, null, null));
                vm.Settings.Providers[2].ApiKey = "sk-demo"; vm.Settings.Providers[2].SaveCommand.Execute(null);
                vm.Settings.Providers[3].Model = "deepseek-reasoner";
                vm.Notifications.Items.Clear();
                foreach (var item in vm.Settings.Sections)
                {
                    vm.Settings.SelectedSection = item;
                    Dispatcher.UIThread.RunJobs();
                    var sv = win.GetVisualDescendants().OfType<ScrollViewer>().First(x => x.IsVisible && x.IsEffectivelyVisible && x.Content is StackPanel);
                    sv.ScrollToHome();
                    var key = item.Section switch
                    {
                        SettingsSection.AiModel => "ai", SettingsSection.CloudAi => "cloud", SettingsSection.Data => "data", SettingsSection.Watchlist => "watchlist",
                        SettingsSection.Notifications => "notifications", SettingsSection.General => "general", SettingsSection.ReportBug => "reportbug", _ => "about",
                    };
                    Capture(win, "settings-" + key, theme);
                    if (item.Section == SettingsSection.AiModel)
                    {
                        vm.Settings.OwnModeIndex = 0; await vm.Settings.DetectOllamaCommand.ExecuteAsync(null);
                        ScrollHeadingToTop(sv, win.GetVisualDescendants().OfType<TextBlock>().First(t => t.Text == "Use my own"));
                        Capture(win, "settings-ai-own", theme);
                        vm.Settings.OwnModeIndex = 1; vm.Settings.OwnLlamaServerPath = @"C:\llama.cpp\llama-server.exe"; vm.Settings.OwnModelPath = @"D:\models\qwen3-8b-q4_k_m.gguf";
                        Dispatcher.UIThread.RunJobs();
                        Capture(win, "settings-ai-own-llama", theme);
                        vm.Settings.OwnModeIndex = 2; vm.Settings.ExternalUrl = "http://127.0.0.1:1234/v1"; vm.Settings.ExternalModel = "qwen2.5-7b-instruct";
                        Dispatcher.UIThread.RunJobs();
                        Capture(win, "settings-ai-own-external", theme);
                        vm.Settings.OwnModeIndex = 0;
                    }
                    if (item.Section == SettingsSection.CloudAi)
                    {
                        var tile = vm.Settings.ClaudeCodeTile!;
                        var exe = @"C:\Users\me\.local\bin\claude.exe";
                        tile.ShowState(new(ClaudeCodeState.NotInstalled, null, null));
                        Capture(win, "settings-cloud-claude-notinstalled", theme);
                        tile.ShowState(new(ClaudeCodeState.NotSignedIn, exe, "2.1.4"));
                        Capture(win, "settings-cloud-claude-notsignedin", theme);
                        tile.ShowState(new(ClaudeCodeState.Ready, exe, "2.1.4"));
                        Capture(win, "settings-cloud-claude-ready", theme);
                        var claudeOpt = vm.Settings.Routing[0].Options.First(o => o.Kind == AiProviderKind.ClaudeCode);
                        vm.Settings.Routing[0].Selected = claudeOpt; vm.Settings.Routing[2].Selected = claudeOpt;
                        ScrollHeadingToTop(sv, win.GetVisualDescendants().OfType<TextBlock>().First(t => t.Text == "Which AI handles each task" && t.IsEffectivelyVisible));
                        Capture(win, "settings-cloud-routing", theme);
                        vm.Settings.Routing[0].Selected = vm.Settings.Routing[0].Options[0]; vm.Settings.Routing[2].Selected = vm.Settings.Routing[2].Options[0];
                        tile.ShowState(new(ClaudeCodeState.NotInstalled, null, null));
                    }
                }
                vm.Settings.SelectSection(SettingsSection.About);
                vm.Notifications.Post("Claude API key saved", "Stored in Windows Credential Manager.");
                break;
        }
        Capture(win, page, theme);
        win.Close();
    }

    [AvaloniaFact]
    public async Task Feed_filters_and_paging_work()
    {
        var paths = new AppPaths(Path.Combine(Path.GetTempPath(), "tp-ui-" + Guid.NewGuid().ToString("N")));
        await using var sp = AppHost.Build(paths, new AppSettings { FirstRunComplete = true }, new AppHostOptions { EnableOsToasts = false, UseDesignData = true });
        var feed = sp.GetRequiredService<LiveFeedViewModel>();
        await feed.ActivateAsync();
        Assert.All(feed.CvePane.Items, i => Assert.True(i.IsCve)); Assert.NotEmpty(feed.CvePane.Items);
        Assert.All(feed.NewsPane.Items, i => Assert.False(i.IsCve)); Assert.NotEmpty(feed.NewsPane.Items);
        var times = feed.CvePane.Items.Select(i => i.When).ToList();
        Assert.Equal(times.OrderByDescending(t => t), times);
        Assert.True(feed.IsSplit && feed.ShowCves && feed.ShowNews);

        // Severity flyout: tick only High + Critical; the query gets exactly that set, news is untouched.
        var newsAtStart = feed.NewsPane.Items.Count;
        Assert.Equal("Severity: Any", feed.SeverityButtonText);
        Assert.Null(feed.SelectedSeverities);
        feed.SeverityChoices.First(o => o.Severity == Severity.Medium).IsChecked = false;
        feed.SeverityChoices.First(o => o.Severity == Severity.Low).IsChecked = false;
        feed.SeverityChoices.First(o => o.Severity == Severity.None).IsChecked = false;
        Assert.Equal("Severity: High, Critical", feed.SeverityButtonText);
        Assert.False(feed.AnySeverity);
        Assert.Equal(new HashSet<Severity> { Severity.High, Severity.Critical }, feed.SelectedSeverities);
        await WaitAsync(() => feed.CvePane.Items.Count > 0 && feed.CvePane.Items.All(i => i is CveItemViewModel { Cve.Severity: >= Severity.High }));
        Assert.All(feed.CvePane.Items, i => Assert.True(((CveItemViewModel)i).Cve.Severity >= Severity.High));
        Assert.Equal(newsAtStart, feed.NewsPane.Items.Count);
        // "Not scored" alone shows only unscored CVEs; the last ticked box cannot be cleared.
        feed.SelectSeverities([Severity.None]);
        await WaitAsync(() => feed.CvePane.Items.Count > 0 && feed.CvePane.Items.All(i => i is CveItemViewModel { Cve.Severity: Severity.None }));
        Assert.Equal("Severity: Not scored", feed.SeverityButtonText);
        feed.SeverityChoices.First(o => o.Severity == Severity.None).IsChecked = false;
        Assert.True(feed.SeverityChoices.First(o => o.Severity == Severity.None).IsChecked);
        // "Any" ticks everything again and clears the filter.
        feed.AnySeverity = true;
        Assert.All(feed.SeverityChoices, o => Assert.True(o.IsChecked));
        Assert.Null(feed.SelectedSeverities);
        Assert.Equal("Severity: Any", feed.SeverityButtonText);
        await WaitAsync(() => feed.CvePane.Items.Count > 0);

        // Exploited filter narrows CVEs only; news pane is untouched.
        var newsBefore = feed.NewsPane.Items.Count;
        feed.ExploitedOnly = true;
        await WaitAsync(() => feed.CvePane.Items.Count > 0 && feed.CvePane.Items.All(i => i is CveItemViewModel { InKev: true }));
        Assert.Equal(newsBefore, feed.NewsPane.Items.Count);

        // News only: CVE pane hidden, CVE filters disabled.
        feed.ExploitedOnly = false;
        feed.TypeIndex = 2;
        Assert.False(feed.ShowCves); Assert.True(feed.ShowNews); Assert.False(feed.CveFiltersEnabled);
        await WaitAsync(() => feed.NewsPane.Items.Count > 0);
    }

    [AvaloniaFact]
    public void Markdown_renders_blocks()
    {
        var c = (StackPanel)ThreatPulse.App.Controls.MarkdownView.Build("# T\n\ntext **bold** more\n\n- a\n- b\n\n1. x");
        Assert.Equal(5, c.Children.Count);
    }

    [AvaloniaFact]
    public async Task Feed_sort_changes_order_and_is_persisted()
    {
        var paths = new AppPaths(Path.Combine(Path.GetTempPath(), "tp-ui-" + Guid.NewGuid().ToString("N")));
        var settings = new AppSettings { FirstRunComplete = true };
        await using var sp = AppHost.Build(paths, settings, new AppHostOptions { EnableOsToasts = false, UseDesignData = true });
        var feed = sp.GetRequiredService<LiveFeedViewModel>();
        await feed.ActivateAsync();
        await WaitAsync(() => feed.CvePane.Items.Count > 1);
        Assert.False(feed.HasNewsSortNote);
        feed.SortIndex = 1; // oldest
        await WaitAsync(() => feed.CvePane.Items.Count > 1 && feed.CvePane.Items[0].When <= feed.CvePane.Items[^1].When);
        var times = feed.CvePane.Items.Select(i => i.When).ToList();
        Assert.Equal(times.OrderBy(t => t), times);
        Assert.Equal(FeedSort.Oldest, settings.FeedSort);
        Assert.False(feed.HasNewsSortNote);
        feed.SortIndex = 2; // most severe: news note appears, exploited first
        Assert.True(feed.HasNewsSortNote);
        await WaitAsync(() => feed.CvePane.Items.Count > 1 && feed.CvePane.Items[0] is CveItemViewModel { InKev: true });
        Assert.Equal(FeedSort.Severity, settings.FeedSort);
        Assert.True(feed.CvePane.Items.OfType<CveItemViewModel>().First().InKev);
    }
}
