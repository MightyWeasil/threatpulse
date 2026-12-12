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
using Xunit;

namespace ThreatPulse.App.Tests;

/// <summary>Renders each page in both themes with design data and saves PNGs for visual review.</summary>
public class ScreenshotTests
{
    private static string OutDir =>
        Environment.GetEnvironmentVariable("THREATPULSE_SCREENS") ?? "/home/claude/ThreatPulse/artifacts/screens";

    public static IEnumerable<object[]> Cases =>
        from page in new[] { "feed", "exploited", "detail", "briefing", "settings", "firstrun" }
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
                break;
            case "exploited":
                vm.NavigateTo(NavPage.Exploited);
                await WaitAsync(() => vm.Exploited.Items.Count > 0);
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
                var sv = win.GetVisualDescendants().OfType<ScrollViewer>().First(x => x.Content is StackPanel);
                sv.ScrollToHome();
                Capture(win, "settings-top", theme);
                sv.Offset = new Vector(0, 640);
                Dispatcher.UIThread.RunJobs();
                Capture(win, "settings-mid", theme);
                sv.ScrollToEnd();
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
}
