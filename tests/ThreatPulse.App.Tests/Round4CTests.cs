using Avalonia;
using Avalonia.Automation;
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
using ThreatPulse.App.Views.Settings;
using ThreatPulse.Core;
using ThreatPulse.Core.Ai;
using ThreatPulse.Core.Alerts;
using ThreatPulse.Core.LocalAi;
using Xunit;

namespace ThreatPulse.App.Tests;

/// <summary>Round 4, Agent C: Local AI Model section, shared routing panel, first-run model step, model folder, Report a bug.</summary>
public class Round4CTests
{
    private sealed class FakeShell : IShell
    {
        public List<string> Opened { get; } = [];
        public string? Clipboard { get; private set; }
        public Task OpenUrlAsync(string url) { Opened.Add(url); return Task.CompletedTask; }
        public Task CopyTextAsync(string text) { Clipboard = text; return Task.CompletedTask; }
        public void ShowMainWindow() { }
        public bool IsMainWindowActive => true;
    }

    private sealed class FakeFolders(string? pick) : IFolderShell
    {
        public string? Pick { get; set; } = pick;
        public List<string> Launched { get; } = [];
        public Task<string?> PickFolderAsync(string title, string? startFolder = null) => Task.FromResult(Pick);
        public Task OpenFolderAsync(string path) { Launched.Add(path); return Task.CompletedTask; }
    }

    private static string OutDir => Environment.GetEnvironmentVariable("THREATPULSE_SCREENS") ?? Path.Combine(RepoRoot.Find(), "artifacts", "screens");
    private static string Temp() => Path.Combine(Path.GetTempPath(), "tp-r4c-" + Guid.NewGuid().ToString("N"));

    private static ServiceProvider Build(AppSettings? settings = null, AppHostOptions? opts = null, Action<ServiceProvider>? prepare = null)
    {
        var sp = AppHost.Build(new AppPaths(Temp()), settings ?? new AppSettings { FirstRunComplete = true }, opts ?? new AppHostOptions { EnableOsToasts = false, UseDesignData = true });
        // The design-data model store reports a folder that does not exist yet: create it so the row looks like a normal install.
        Directory.CreateDirectory(sp.GetRequiredService<IModelStore>().ModelsDirectory);
        prepare?.Invoke(sp);
        return sp;
    }

    private static async Task WaitAsync(Func<bool> cond, int ms = 4000)
    {
        var until = DateTime.UtcNow.AddMilliseconds(ms);
        while (!cond() && DateTime.UtcNow < until) { Dispatcher.UIThread.RunJobs(); await Task.Delay(20); }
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

    private static void ScrollTo(Window win, string text)
    {
        Dispatcher.UIThread.RunJobs();
        var sv = win.GetVisualDescendants().OfType<ScrollViewer>().First(x => x.IsEffectivelyVisible && x.Content is StackPanel);
        var heading = win.GetVisualDescendants().OfType<TextBlock>().First(t => t.Text == text && t.IsEffectivelyVisible);
        var y = heading.TranslatePoint(default, (Visual)sv.Content!)!.Value.Y;
        sv.Offset = new Vector(0, Math.Max(0, y - 24));
        Dispatcher.UIThread.RunJobs();
    }

    // ------------------------------------------------------------------ screenshots ------------------------------------------------------------------

    [AvaloniaTheory]
    [InlineData("light")]
    [InlineData("dark")]
    public async Task Screenshots_first_run_model_step(string theme)
    {
        var variant = theme == "dark" ? ThemeVariant.Dark : ThemeVariant.Light;
        Application.Current!.RequestedThemeVariant = variant;

        // Recommended + plenty of space.
        await using (var sp = Build(new AppSettings { Theme = theme == "dark" ? "Dark" : "Light" }, new AppHostOptions { EnableOsToasts = false, UseDesignData = true, InstalledModels = [] }))
        {
            var vm = sp.GetRequiredService<FirstRunViewModel>();
            vm.NextCommand.Execute(null);
            var w = new FirstRunWindow { DataContext = vm, Width = 760, RequestedThemeVariant = variant };
            w.Show();
            Capture(w, "firstrun-model", theme);
            w.Close();
        }

        // Too little space + network + synced folder warnings, folder chosen with "Change...".
        var storage = new StorageChecker(freeBytes: _ => 3L << 30, isNetworkDrive: _ => false, syncRoots: () => [@"C:\Users\me\OneDrive"], canWrite: _ => true);
        var folders = new FakeFolders(@"\\nas\backup\OneDrive - Contoso\ai models");
        await using (var sp = Build(new AppSettings { Theme = theme == "dark" ? "Dark" : "Light" },
                   new AppHostOptions { EnableOsToasts = false, UseDesignData = true, InstalledModels = [], StorageChecker = storage, FolderShell = folders }))
        {
            var vm = sp.GetRequiredService<FirstRunViewModel>();
            vm.NextCommand.Execute(null);
            await vm.ChangeFolderCommand.ExecuteAsync(null);
            var w = new FirstRunWindow { DataContext = vm, Width = 760, RequestedThemeVariant = variant };
            w.Show();
            Capture(w, "firstrun-model-warnings", theme);
            Assert.Equal(3, vm.StorageWarnings.Count);
            w.Close();
        }
    }

    [AvaloniaTheory]
    [InlineData("light")]
    [InlineData("dark")]
    public async Task Screenshots_settings_sections(string theme)
    {
        var variant = theme == "dark" ? ThemeVariant.Dark : ThemeVariant.Light;
        Application.Current!.RequestedThemeVariant = variant;
        var shell = new FakeShell();
        await using var sp = Build(new AppSettings { FirstRunComplete = true, Theme = theme == "dark" ? "Dark" : "Light",
                Email = { Host = "smtp.example.com", From = "me@example.com", To = "me@example.com", Username = "me@example.com" } },
            new AppHostOptions { EnableOsToasts = false, UseDesignData = true, Shell = shell, FolderShell = new FakeFolders(@"D:\ThreatPulse models") });
        var vm = sp.GetRequiredService<MainWindowViewModel>();
        var win = new MainWindow { DataContext = vm, Width = 1280, Height = 860, AllowClose = true, RequestedThemeVariant = variant };
        win.Show();
        await vm.ActivateAsync();
        vm.NavigateTo(NavPage.Settings);
        vm.Notifications.Items.Clear();
        var s = vm.Settings;

        // Local AI Model: folder row, then the routing panel at the bottom.
        s.SelectSection(SettingsSection.AiModel);
        Dispatcher.UIThread.RunJobs();
        Capture(win, "settings-localai-folder", theme);
        ScrollTo(win, "Which AI handles each task");
        Capture(win, "settings-localai-routing", theme);

        // Move dialog (idle, then in progress).
        s.SelectSection(SettingsSection.AiModel);
        Dispatcher.UIThread.RunJobs();
        s.BeginFolderChange(@"\\nas\share\models");
        Capture(win, "settings-move-dialog", theme);
        s.CancelMoveCommand.Execute(null);
        Assert.False(s.ShowMoveDialog);

        // Missing folder notice.
        s.SelectSection(SettingsSection.CloudAi);
        Dispatcher.UIThread.RunJobs();
        ScrollTo(win, "Which AI handles each task");
        Capture(win, "settings-cloud-routing-panel", theme);

        // Report a bug with a filled-in form and the preview.
        s.SelectSection(SettingsSection.ReportBug);
        s.ReportFolder = Temp;
        s.BugTitle = "Summaries stop after the PC wakes from sleep";
        s.BugWhat = "After sleep the feed still loads but new CVEs stay on \"Summary pending\" until I restart the app.";
        s.BugExpected = "Summaries continue after wake-up.";
        s.BugSteps = "1. Let the PC sleep for an hour\n2. Wake it\n3. Press Refresh";
        await s.RefreshDiagnosticsAsync();
        Dispatcher.UIThread.RunJobs();
        s.SaveReportCommand.Execute(null);
        Capture(win, "settings-reportbug", theme);
        ScrollTo(win, "What will be sent (read-only)");
        Capture(win, "settings-reportbug-preview", theme);
        win.Close();
    }

    [AvaloniaFact]
    public async Task Screenshot_move_dialog_in_progress()
    {
        Application.Current!.RequestedThemeVariant = ThemeVariant.Light;
        await using var sp = Build(opts: new AppHostOptions { EnableOsToasts = false, UseDesignData = true, ModelMoveHoldFraction = 0.4,
            InstalledModels = ["qwen3.5-2b-q4_k_m", "qwen3.5-9b-q4_k_m"] }, prepare: p => Directory.CreateDirectory(p.GetRequiredService<IModelStore>().ModelsDirectory));
        var vm = sp.GetRequiredService<MainWindowViewModel>();
        var win = new MainWindow { DataContext = vm, Width = 1280, Height = 860, AllowClose = true };
        win.Show(); await vm.ActivateAsync();
        vm.NavigateTo(NavPage.Settings);
        vm.Settings.SelectSection(SettingsSection.AiModel);
        vm.Settings.BeginFolderChange(@"D:\ThreatPulse models");
        _ = vm.Settings.MoveModelsCommand.ExecuteAsync(null);
        await WaitAsync(() => vm.Settings.MovePercent >= 39);
        Capture(win, "settings-move-progress", "light");
        vm.Settings.CancelMoveCommand.Execute(null);
        await WaitAsync(() => !vm.Settings.IsMoving);
        Assert.Contains("Cancelled", vm.Settings.MoveError);
        win.Close();
    }

    // ------------------------------------------------------------------ section layout ------------------------------------------------------------------

    [AvaloniaFact]
    public async Task Sections_are_named_and_ordered_and_routing_panel_is_in_both_ai_sections()
    {
        await using var sp = Build();
        var vm = sp.GetRequiredService<MainWindowViewModel>();
        var labels = vm.Settings.Sections.Select(x => x.Label).ToList();
        Assert.Equal("Local AI Model", labels[0]);
        Assert.DoesNotContain("AI model", labels);
        Assert.Equal(labels.IndexOf("General") + 1, labels.IndexOf("Report a bug"));
        Assert.Equal(labels.IndexOf("Report a bug") + 1, labels.IndexOf("About"));

        var win = new MainWindow { DataContext = vm, Width = 1280, Height = 800, AllowClose = true };
        win.Show();
        vm.NavigateTo(NavPage.Settings);
        Dispatcher.UIThread.RunJobs();
        // A section's template is only built once it has been shown, so visit both.
        vm.Settings.SelectSection(SettingsSection.CloudAi); Dispatcher.UIThread.RunJobs();
        vm.Settings.SelectSection(SettingsSection.AiModel); Dispatcher.UIThread.RunJobs();
        var ai = win.GetVisualDescendants().OfType<AiModelSection>().Single();
        var cloud = win.GetVisualDescendants().OfType<CloudAiSection>().Single();
        Assert.Single(ai.GetVisualDescendants().OfType<AiRoutingPanel>());
        Assert.Single(cloud.GetVisualDescendants().OfType<AiRoutingPanel>());
        // Both panels bind the same rows: a change made in one is the value shown in the other.
        var row = vm.Settings.Routing[0];
        row.Selected = row.Options.First(o => o.Kind == AiProviderKind.OpenAI);
        Assert.Equal(AiProviderKind.OpenAI, sp.GetRequiredService<AppSettings>().AiRouting[AiJob.CveSummary]);
        var combos = win.GetVisualDescendants().OfType<ComboBox>().Where(c => AutomationProperties.GetName(c) == "CVE summaries").ToList();
        Assert.Equal(2, combos.Count);
        Assert.All(combos, c => Assert.Equal(AiProviderKind.OpenAI, ((ProviderOption)c.SelectedItem!).Kind));
        win.Close();
    }

    [AvaloniaFact]
    public async Task Idle_unload_default_is_labelled_and_reset_restores_defaults()
    {
        var settings = new AppSettings { FirstRunComplete = true, EngineIdleUnloadMinutes = 10, UseGpuForLocalAi = false, PauseAiWhileGaming = false };
        await using var sp = Build(settings);
        var s = sp.GetRequiredService<SettingsViewModel>();
        Assert.Contains(s.IdleUnloadOptions, o => o.Value == 2 && o.Label == "2 minutes (default)");
        Assert.Equal(10, s.IdleUnload.Value);
        s.ResetLocalAiDefaultsCommand.Execute(null);
        Assert.Equal(2, settings.EngineIdleUnloadMinutes);
        Assert.True(settings.UseGpuForLocalAi);
        Assert.True(settings.PauseAiWhileGaming);
    }

    // ------------------------------------------------------------------ first run ------------------------------------------------------------------

    [AvaloniaFact]
    public async Task First_run_never_downloads_until_confirmed_and_preselects_the_recommended_tier()
    {
        await using var sp = Build(new AppSettings(), new AppHostOptions { EnableOsToasts = false, UseDesignData = true, InstalledModels = [] });
        var dl = sp.GetRequiredService<ModelDownloadService>();
        var vm = sp.GetRequiredService<FirstRunViewModel>();
        Assert.False(dl.IsDownloading);
        Assert.True(dl.NeedsModel);
        Assert.Equal(ModelDownloadService.NeedKind, dl.Status().Kind);
        Assert.Equal("Local AI: no model – choose one", dl.Status().Text);
        Assert.True(vm.SelectedTier!.IsRecommended);
        Assert.Equal("Qwen3.5 9B", vm.SelectedTier.Name);
        Assert.Equal("Download and continue", vm.PrimaryText);
        vm.NextCommand.Execute(null);
        Assert.True(vm.IsModelStep);
        await Task.Delay(100);
        Assert.False(dl.IsDownloading);

        var completed = false; vm.Completed += (_, _) => completed = true;
        await vm.ContinueCommand.ExecuteAsync(null);
        Assert.True(completed);
        Assert.True(dl.IsDownloading);
        Assert.Equal("qwen3.5-9b-q4_k_m", dl.Current!.Id);
        Assert.True(sp.GetRequiredService<AppSettings>().FirstRunComplete);
        dl.Cancel();
    }

    [AvaloniaFact]
    public async Task First_run_skip_and_use_own_do_not_download()
    {
        await using (var sp = Build(new AppSettings(), new AppHostOptions { EnableOsToasts = false, UseDesignData = true, InstalledModels = [] }))
        {
            var vm = sp.GetRequiredService<FirstRunViewModel>();
            await vm.SkipCommand.ExecuteAsync(null);
            Assert.False(sp.GetRequiredService<ModelDownloadService>().IsDownloading);
            Assert.Null(vm.OpenSettingsSection);
            Assert.True(sp.GetRequiredService<AppSettings>().FirstRunComplete);
        }
        await using (var sp = Build(new AppSettings(), new AppHostOptions { EnableOsToasts = false, UseDesignData = true, InstalledModels = [] }))
        {
            var vm = sp.GetRequiredService<FirstRunViewModel>();
            vm.ChooseOwnCommand.Execute(null);
            Assert.Null(vm.SelectedTier);
            Assert.False(vm.ShowStorage);
            await vm.ContinueCommand.ExecuteAsync(null);
            Assert.Equal(SettingsSection.AiModel, vm.OpenSettingsSection);
            Assert.False(sp.GetRequiredService<ModelDownloadService>().IsDownloading);
        }
    }

    [AvaloniaFact]
    public async Task First_run_folder_change_applies_before_the_download_and_warns()
    {
        var folders = new FakeFolders(@"\\server\models");
        var storage = new StorageChecker(freeBytes: _ => 1L << 30, isNetworkDrive: _ => false, syncRoots: () => [], canWrite: _ => true);
        await using var sp = Build(new AppSettings(), new AppHostOptions { EnableOsToasts = false, UseDesignData = true, InstalledModels = [], StorageChecker = storage, FolderShell = folders });
        var vm = sp.GetRequiredService<FirstRunViewModel>();
        Assert.True(vm.IsDefaultFolder);
        await vm.ChangeFolderCommand.ExecuteAsync(null);
        Assert.False(vm.IsDefaultFolder);
        Assert.Equal(2, vm.StorageWarnings.Count); // too little space + network drive
        Assert.Contains(vm.StorageWarnings, w => w.StartsWith("Not enough free space"));
        Assert.Contains(vm.StorageWarnings, w => w.Contains("network drive"));
        await vm.ContinueCommand.ExecuteAsync(null);
        Assert.Equal(@"\\server\models", sp.GetRequiredService<IModelStore>().ModelsDirectory);
        sp.GetRequiredService<ModelDownloadService>().Cancel();
    }

    [AvaloniaFact]
    public async Task First_run_preselects_a_bundled_model_and_asks_only_for_the_folder()
    {
        var dir = Temp(); Directory.CreateDirectory(dir);
        var catalog = new FakeModelCatalog();
        var m = catalog.All[0];
        await using (var f = new FileStream(Path.Combine(dir, m.FileName), FileMode.Create)) f.SetLength(m.SizeBytes); // sparse
        var settings = new AppSettings();
        var sc = new ServiceCollection();
        await using var sp = Build(settings, new AppHostOptions { EnableOsToasts = false, UseDesignData = true, InstalledModels = [] });
        var vm = new FirstRunViewModel(sp.GetRequiredService<SettingsService>(), sp.GetRequiredService<Core.Data.IWatchlistRepository>(), catalog,
            sp.GetRequiredService<IHardwareProbe>(), sp.GetRequiredService<ModelDownloadService>(), null, null, new BundledModels(dir));
        Assert.True(vm.SelectedTier!.IsBundled);
        Assert.Equal(m.Id, vm.SelectedTier.Info.Id);
        Assert.Equal("Already included – no download", vm.SelectedTier.DownloadText);
        Assert.Equal("Continue", vm.PrimaryText);
        Assert.True(vm.ShowStorage);
    }

    [Fact]
    public void Storage_checker_flags_space_network_synced_and_unwritable()
    {
        var gb = 1L << 30;
        StorageChecker C(long free, bool net = false, bool write = true, params string[] roots) => new(_ => free, _ => net, () => roots, _ => write);
        Assert.Empty(C(10 * gb).Check(@"D:\models", 5 * gb).Warnings);
        // exactly size is not enough: size + 10 % is required
        Assert.Contains(C(5 * gb).Check(@"D:\models", 5 * gb).Warnings, w => w.Issue == StorageIssue.TooLittleSpace);
        Assert.DoesNotContain(C((long)(5.6 * gb)).Check(@"D:\models", 5 * gb).Warnings, w => w.Issue == StorageIssue.TooLittleSpace);
        Assert.Contains(C(100 * gb).Check(@"\\nas\share\models", gb).Warnings, w => w.Issue == StorageIssue.NetworkDrive);
        Assert.Contains(C(100 * gb, net: true).Check(@"Z:\models", gb).Warnings, w => w.Issue == StorageIssue.NetworkDrive);
        Assert.DoesNotContain(C(100 * gb).Check(@"\\?\C:\models", gb).Warnings, w => w.Issue == StorageIssue.NetworkDrive);
        Assert.Contains(C(100 * gb).Check(@"C:\Users\me\OneDrive\models", gb).Warnings, w => w.Issue == StorageIssue.SyncedFolder);
        Assert.Contains(C(100 * gb).Check(@"C:\Users\me\Dropbox (Personal)\ai", gb).Warnings, w => w.Issue == StorageIssue.SyncedFolder);
        Assert.Contains(C(100 * gb).Check(@"G:\Google Drive\ai", gb).Warnings, w => w.Issue == StorageIssue.SyncedFolder);
        Assert.Contains(C(100 * gb, false, true, @"E:\Work Sync").Check(@"E:\Work Sync\models", gb).Warnings, w => w.Issue == StorageIssue.SyncedFolder);
        Assert.DoesNotContain(C(100 * gb, false, true, @"E:\Work").Check(@"E:\Workshop\models", gb).Warnings, w => w.Issue == StorageIssue.SyncedFolder);
        var bad = C(100 * gb, write: false).Check(@"D:\ro", gb);
        Assert.True(bad.HasBlocking);
    }

    // ------------------------------------------------------------------ model folder ------------------------------------------------------------------

    [AvaloniaFact]
    public async Task Model_folder_row_shows_path_and_open_folder_launches_it()
    {
        var folders = new FakeFolders(null);
        await using var sp = Build(opts: new AppHostOptions { EnableOsToasts = false, UseDesignData = true, FolderShell = folders });
        var s = sp.GetRequiredService<SettingsViewModel>();
        var store = sp.GetRequiredService<IModelStore>();
        Directory.CreateDirectory(store.ModelsDirectory);
        s.ModelFolderPath = "";
        await s.ActivateAsync();
        Assert.Equal(store.ModelsDirectory, s.ModelFolderPath);
        Assert.Contains("used by models", s.ModelFolderUsedText);
        Assert.False(s.ModelFolderMissing);
        await s.OpenModelFolderCommand.ExecuteAsync(null);
        Assert.Equal([store.ModelsDirectory], folders.Launched);
    }

    [AvaloniaFact]
    public async Task Changing_the_folder_moves_models_stops_the_engine_and_updates_the_row()
    {
        var folders = new FakeFolders(Temp());
        await using var sp = Build(opts: new AppHostOptions { EnableOsToasts = false, UseDesignData = true, FolderShell = folders });
        var s = sp.GetRequiredService<SettingsViewModel>();
        var store = sp.GetRequiredService<IModelStore>();
        var engine = sp.GetRequiredService<ILocalEngine>();
        await engine.StartAsync(sp.GetRequiredService<IModelCatalog>().All[0]);
        Assert.Equal(EngineState.Ready, engine.State);
        await s.ChangeModelFolderCommand.ExecuteAsync(null);
        Assert.True(s.ShowMoveDialog);
        Assert.True(s.CanMoveModels);
        Assert.Equal(folders.Pick, s.PendingFolder);
        await s.MoveModelsCommand.ExecuteAsync(null);
        Assert.False(s.ShowMoveDialog);
        Assert.Equal(folders.Pick, store.ModelsDirectory);
        Assert.Equal(folders.Pick, s.ModelFolderPath);
        Assert.True(store.IsInstalled(sp.GetRequiredService<IModelCatalog>().All[0])); // moved, not dropped
        await WaitAsync(() => engine.State == EngineState.Ready); // restarted afterwards
    }

    [AvaloniaFact]
    public async Task Start_empty_there_uses_the_folder_without_the_old_models()
    {
        await using var sp = Build();
        var s = sp.GetRequiredService<SettingsViewModel>();
        var store = sp.GetRequiredService<IModelStore>();
        var target = Temp();
        s.BeginFolderChange(target);
        await s.StartEmptyCommand.ExecuteAsync(null);
        Assert.Equal(target, store.ModelsDirectory);
        Assert.False(store.IsInstalled(sp.GetRequiredService<IModelCatalog>().All[0]));
    }

    [AvaloniaFact]
    public async Task Choosing_the_same_folder_again_only_shows_a_note_and_a_missing_folder_is_reported()
    {
        await using var sp = Build();
        var s = sp.GetRequiredService<SettingsViewModel>();
        s.BeginFolderChange(s.ModelFolderPath);
        Assert.False(s.ShowMoveDialog);
        Assert.Contains("already", s.ModelFolderNote);

        var missing = Path.Combine(Temp(), "gone");
        s.BeginFolderChange(missing);
        await s.StartEmptyCommand.ExecuteAsync(null);
        await s.ActivateAsync();
        Assert.True(s.ModelFolderMissing);
        Assert.Equal("folder not found", s.ModelFolderUsedText);
    }

    // ------------------------------------------------------------------ report a bug ------------------------------------------------------------------

    [AvaloniaFact]
    public async Task Report_preview_is_redacted_and_buttons_use_the_same_text()
    {
        var shell = new FakeShell();
        var reports = Temp();
        await using var sp = Build(new AppSettings { FirstRunComplete = true }, new AppHostOptions { EnableOsToasts = false, UseDesignData = true, Shell = shell });
        var secrets = sp.GetRequiredService<ISecretStore>();
        secrets.Set(SecretNames.ClaudeApiKey, "sk-ant-api03-FAKEFAKEFAKEFAKE1234");
        secrets.Set(SecretNames.SmtpPassword, "my-fake-smtp-password");
        var paths = sp.GetRequiredService<AppPaths>();
        File.WriteAllText(Path.Combine(paths.LogsDirectory, $"threatpulse-{DateTime.Now:yyyyMMdd}.log"),
            "12:00 info loaded C:\\Users\\jsmith\\AppData\\x using my-fake-smtp-password and sk-ant-api03-FAKEFAKEFAKEFAKE1234 for me@example.com\n");
        var s = sp.GetRequiredService<SettingsViewModel>();
        s.ReportFolder = () => reports;
        s.Clock = () => new DateTime(2026, 12, 17, 9, 30, 0);
        s.SelectSection(SettingsSection.ReportBug);
        s.BugTitle = "Feed empty"; s.BugWhat = "Nothing loads"; s.BugExpected = "CVEs";
        await s.RefreshDiagnosticsAsync();

        foreach (var bad in new[] { "FAKEFAKE", "my-fake-smtp-password", "jsmith", "me@example.com" }) Assert.DoesNotContain(bad, s.ReportPreview);
        Assert.Contains(@"C:\Users\<user>\AppData\x", s.ReportPreview);
        Assert.Contains("ThreatPulse: ", s.ReportPreview);
        Assert.Contains("Local AI mode: Bundled", s.ReportPreview);

        await s.SaveReportCommand.ExecuteAsync(null);
        Assert.Equal(Path.Combine(reports, "ThreatPulse bug report 2026-12-17 0930.txt"), s.LastSavedReportPath);
        Assert.Equal(s.ReportPreview.TrimEnd(), File.ReadAllText(s.LastSavedReportPath!).TrimEnd());

        await s.CopyReportCommand.ExecuteAsync(null);
        Assert.Equal(s.ReportPreview.TrimEnd(), shell.Clipboard!.TrimEnd());

        await s.OpenOnGitHubCommand.ExecuteAsync(null);
        var url = Assert.Single(shell.Opened);
        Assert.StartsWith("https://github.com/MightyWeasil/threatpulse/issues/new?template=bug_report.yml&labels=bug&title=Feed%20empty", url);
        Assert.True(url.Length <= 7000);
        Assert.Contains("loaded C:", shell.Clipboard); // the log excerpt is on the clipboard now
        Assert.DoesNotContain("FAKEFAKE", url);
        Assert.Contains("clipboard", s.BugStatus);
    }

    [AvaloniaFact]
    public async Task Report_without_diagnostics_contains_none_and_empty_form_is_refused()
    {
        var shell = new FakeShell();
        await using var sp = Build(opts: new AppHostOptions { EnableOsToasts = false, UseDesignData = true, Shell = shell });
        var s = sp.GetRequiredService<SettingsViewModel>();
        await s.OpenOnGitHubCommand.ExecuteAsync(null);
        Assert.Empty(shell.Opened);
        Assert.True(s.BugStatusIsError);
        s.BugWhat = "Crash"; s.IncludeDiagnostics = false;
        Assert.DoesNotContain("Windows:", s.ReportPreview);
        Assert.Contains("not included", s.ReportPreview);
    }

    [AvaloniaFact]
    public async Task Email_button_only_when_smtp_is_configured_and_attaches_the_full_report()
    {
        await using (var sp = Build())
        {
            var s = sp.GetRequiredService<SettingsViewModel>();
            await s.RefreshDiagnosticsAsync();
            Assert.False(s.CanEmailReport);
        }
        var settings = new AppSettings { FirstRunComplete = true, Email = { Host = "smtp.example.com", From = "me@example.com", To = "me@example.com" } };
        await using (var sp = Build(settings))
        {
            var s = sp.GetRequiredService<SettingsViewModel>();
            s.Clock = () => new DateTime(2026, 12, 17, 9, 30, 0);
            s.BugWhat = "It broke";
            await s.RefreshDiagnosticsAsync();
            Assert.True(s.CanEmailReport);
            await s.EmailReportCommand.ExecuteAsync(null);
            var sent = Assert.Single(((FakeAttachmentSmtpSender)sp.GetRequiredService<IAttachmentSmtpSender>()).Sent);
            Assert.StartsWith("[ThreatPulse bug]", sent.Message.Subject);
            var att = Assert.Single(sent.Attachments);
            Assert.Equal("ThreatPulse bug report 2026-12-17 0930.txt", att.FileName);
            Assert.Contains("It broke", System.Text.Encoding.UTF8.GetString(att.Content));
            Assert.Contains("Sent to", s.BugStatus);
        }
    }

    [AvaloniaFact]
    public async Task AppController_ReportBug_opens_the_section_and_prefills_the_error()
    {
        await using var sp = Build();
        var s = sp.GetRequiredService<SettingsViewModel>();
        var main = sp.GetRequiredService<MainWindowViewModel>();
        s.SelectSection(SettingsSection.General);
        sp.GetRequiredService<AppController>().ReportBug("AI request failed: HTTP 500");
        Dispatcher.UIThread.RunJobs();
        Assert.True(s.IsReportBugSelected);
        Assert.Contains("AI request failed: HTTP 500", s.BugWhat);
        Assert.Contains("AI request failed: HTTP 500", s.ReportPreview);
        Assert.Equal(NavPage.Settings, main.SelectedNav!.Page);
    }
}
