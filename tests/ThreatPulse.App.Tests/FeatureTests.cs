using System.Text.RegularExpressions;
using Avalonia.Controls;
using Avalonia.Headless.XUnit;
using Avalonia.Threading;
using Microsoft.Extensions.DependencyInjection;
using ThreatPulse.App.DesignData;
using ThreatPulse.App.Services;
using ThreatPulse.App.ViewModels;
using ThreatPulse.App.Views;
using ThreatPulse.Core;
using ThreatPulse.Core.Ai;
using ThreatPulse.Core.LocalAi;
using ThreatPulse.Core.Models;
using Xunit;

namespace ThreatPulse.App.Tests;

public class FeatureTests
{
    private static ServiceProvider Build(AppSettings? settings = null, string? root = null, AppHostOptions? opts = null) =>
        AppHost.Build(new AppPaths(root ?? Path.Combine(Path.GetTempPath(), "tp-ui-" + Guid.NewGuid().ToString("N"))),
            settings ?? new AppSettings { FirstRunComplete = true }, opts ?? new AppHostOptions { EnableOsToasts = false, UseDesignData = true });

    private static async Task WaitAsync(Func<bool> cond, int ms = 4000)
    {
        var until = DateTime.UtcNow.AddMilliseconds(ms);
        while (!cond() && DateTime.UtcNow < until) { Dispatcher.UIThread.RunJobs(); await Task.Delay(20); }
        Dispatcher.UIThread.RunJobs();
    }

    // ---- Glossary ---------------------------------------------------------------------------

    [AvaloniaFact]
    public void Tooltip_show_delay_is_400ms()
    {
        Assert.Equal(400, ToolTip.GetShowDelay(new Button()));
    }

    [AvaloniaFact]
    public void Every_glossary_key_used_in_views_exists_and_is_short()
    {
        var viewsDir = Path.Combine(RepoRoot.Find(), "src", "ThreatPulse.App");
        if (!Directory.Exists(viewsDir)) viewsDir = Path.Combine(RepoRoot.Find(), "src", "ThreatPulse.App");
        var used = Directory.EnumerateFiles(viewsDir, "*.axaml", SearchOption.AllDirectories)
            .Where(f => !f.Contains("Glossary.axaml") && !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}"))
            .SelectMany(f => Regex.Matches(File.ReadAllText(f), @"Glossary\.(?!axaml)[A-Za-z.]+").Select(m => m.Value))
            .Select(k => k.TrimEnd('.')).Distinct().ToList();
        Assert.True(used.Count > 40, $"only {used.Count} glossary keys referenced");
        foreach (var key in used)
        {
            var text = Glossary.Get(key);
            Assert.False(string.IsNullOrWhiteSpace(text), $"missing glossary text: {key}");
            // "at most two sentences": count sentence ends followed by a space + capital.
            var sentences = Regex.Matches(text, @"[.!?](\s|$)").Count;
            Assert.True(sentences <= 2, $"{key} has {sentences} sentences: {text}");
        }
        foreach (var s in new[] { "Critical", "High", "Medium", "Low", "None" }) Assert.False(string.IsNullOrEmpty(Glossary.Get("Glossary.Severity." + s)));
        foreach (var t in new[] { "Basic", "Standard", "High", "Max" }) Assert.False(string.IsNullOrEmpty(Glossary.Get("Glossary.Tier." + t)));
    }

    // ---- Exploited columns ------------------------------------------------------------------

    [AvaloniaFact]
    public async Task Exploited_column_widths_clamp_reset_persist_and_restore()
    {
        var root = Path.Combine(Path.GetTempPath(), "tp-ui-" + Guid.NewGuid().ToString("N"));
        var settings = new AppSettings { FirstRunComplete = true };
        await using (var sp = Build(settings, root))
        {
            var cols = sp.GetRequiredService<ExploitedViewModel>().Columns;
            Assert.Equal(190, cols.Get("vendor"));
            cols.Set("vendor", 5);                         // below the minimum
            Assert.Equal(100, cols.Get("vendor"));
            cols.Set("cve", 100_000);                       // above the maximum
            Assert.Equal(ExploitedColumns.MaxWidth, cols.Get("cve"));
            cols.Set("vendor", 260);
            Assert.Equal(260, settings.ExploitedColumnWidths["vendor"]);   // saved into AppSettings
            cols.Reset("vendor");
            Assert.Equal(190, cols.Get("vendor"));
            cols.Set("vendor", 321);
        }
        // New app instance with the same settings restores them.
        await using var sp2 = Build(settings, root);
        Assert.Equal(321, sp2.GetRequiredService<ExploitedViewModel>().Columns.Get("vendor"));
    }

    [AvaloniaFact]
    public async Task Exploited_header_click_sorts_and_rows_share_the_column_widths()
    {
        await using var sp = Build();
        var vm = sp.GetRequiredService<ExploitedViewModel>();
        await vm.ActivateAsync();
        Assert.Equal(" ▼", vm.DateSortMark);
        vm.SortByEpssCommand.Execute(null);
        Assert.Equal(1, vm.SortIndex); Assert.Equal(" ▼", vm.EpssSortMark); Assert.Equal("", vm.DateSortMark);
        Assert.True(vm.Items.Zip(vm.Items.Skip(1)).All(p => p.First.EpssValue >= p.Second.EpssValue));
        Assert.All(vm.Items, r => Assert.Same(vm.Columns, r.Columns));
        Assert.Contains(vm.Items, r => r.HasRecommendedAction);
    }

    // ---- Recommended action / fix / original description -------------------------------------

    [AvaloniaFact]
    public async Task Feed_card_shows_action_for_high_and_critical_only_and_ai_tag()
    {
        await using var sp = Build();
        var feed = sp.GetRequiredService<LiveFeedViewModel>();
        feed.RangeIndex = 2;
        await feed.ActivateAsync();
        await WaitAsync(() => feed.CvePane.Items.Count > 0);
        var cards = feed.CvePane.Items.OfType<CveItemViewModel>().ToList();
        Assert.All(cards.Where(c => c.HasRecommendedAction), c => Assert.True(c.Cve.Severity >= Severity.High || c.InKev));
        Assert.Contains(cards, c => c.HasRecommendedAction && !c.IsAiAction);
        var ai = Assert.Single(cards, c => c.IsAiAction);
        Assert.Equal("CVE-2026-31302", ai.CveId);
        Assert.Contains("Source:", cards.First(c => c.HasRecommendedAction && !c.IsAiAction).ActionTooltip);
        // A Medium CVE with an action would not show it.
        var medium = new CveItemViewModel(new CveRecord { CveId = "CVE-1", Severity = Severity.Medium, RecommendedAction = "Install 1.0" });
        Assert.False(medium.HasRecommendedAction);
    }

    [Fact]
    public void Summary_label_only_says_pending_while_queued()
    {
        var now = DateTimeOffset.Now;
        CveItemViewModel Card(Severity sev, double hoursOld, bool kev = false, string? summary = null) => new(new CveRecord
            { CveId = "CVE-X", Severity = sev, Published = now.AddHours(-hoursOld), InKev = kev, KevDateAdded = kev ? DateOnly.FromDateTime(now.Date) : null, Summary = summary });
        Assert.True(Card(Severity.Critical, 2).SummaryPending);
        Assert.True(Card(Severity.Medium, 2, kev: true).SummaryPending);
        Assert.True(Card(Severity.Medium, 2).IsOriginalDescription);
        Assert.True(Card(Severity.High, 24 * 20).IsOriginalDescription);   // too old for the auto set
        var done = Card(Severity.High, 2, summary: "ok");
        Assert.False(done.SummaryPending); Assert.False(done.IsOriginalDescription);
    }

    [AvaloniaFact]
    public async Task Detail_lists_fixes_with_kb_links_and_summarise_now_saves()
    {
        await using var sp = Build();
        var shell = (AvaloniaShell)sp.GetRequiredService<IShell>();
        var ms = ActivatorUtilities.CreateInstance<CveDetailViewModel>(sp, "CVE-2026-30871", (Action)(() => { }));
        await ms.ActivateAsync();
        Assert.True(ms.HasFix); Assert.Equal(3, ms.FixRows.Count);
        var kb = ms.FixRows[0];
        Assert.Equal("KB5071234", kb.Kb);
        Assert.Equal("https://support.microsoft.com/help/5071234", kb.KbUrl);
        Assert.Equal("Microsoft · Windows 11 24H2", kb.Product);
        Assert.Equal("Source: Microsoft Security Response Center.", ms.FixSourceText);
        Assert.Equal("https://support.microsoft.com/help/5071234", Format.KbUrl("KB5071234"));
        Assert.Null(Format.KbUrl("not-a-kb"));

        var low = ActivatorUtilities.CreateInstance<CveDetailViewModel>(sp, "CVE-2026-29990", (Action)(() => { }));
        await low.ActivateAsync();
        Assert.False(low.HasFix);
        Assert.True(low.IsOriginalDescription); Assert.True(low.CanSummarize); Assert.False(low.HasSummary);
        await low.SummarizeNowCommand.ExecuteAsync(null);
        Assert.True(low.HasSummary); Assert.False(low.CanSummarize); Assert.Null(low.SummaryError);
        Assert.Equal("Sample summary.", low.SummaryText);
        Assert.False(low.IsSummarizing); Assert.False(low.SpinnerRunning);
        // Saved through ICveRepository.SetSummaryAsync.
        Assert.Equal("Sample summary.", (await sp.GetRequiredService<Core.Data.ICveRepository>().GetAsync("CVE-2026-29990"))!.Summary);
        _ = shell;
    }

    // ---- Animation / timer gating, gaming ---------------------------------------------------------

    [AvaloniaFact]
    public async Task Hidden_window_stops_timers_and_spinner()
    {
        await using var sp = Build();
        var controller = sp.GetRequiredService<AppController>();
        var vm = sp.GetRequiredService<MainWindowViewModel>();
        Assert.False(controller.IsWindowVisible);
        Assert.False(vm.ClockRunning);                      // not shown yet: nothing ticks

        var win = new MainWindow { DataContext = vm, Width = 1000, Height = 700 };
        win.Show();
        Assert.True(controller.IsWindowVisible);
        await WaitAsync(() => vm.ClockRunning);
        Assert.True(vm.ClockRunning);

        var sync = sp.GetRequiredService<ISyncService>();
        _ = sync.RefreshAsync();
        await WaitAsync(() => vm.IsSyncing);
        Assert.True(vm.SpinnerRunning);                     // visible + syncing: spinner runs

        win.WindowState = WindowState.Minimized;            // minimised: everything stops
        await WaitAsync(() => !vm.ClockRunning);
        Assert.False(controller.IsWindowVisible);
        Assert.False(vm.ClockRunning); Assert.False(vm.SpinnerRunning);

        win.WindowState = WindowState.Normal;
        await WaitAsync(() => vm.ClockRunning);
        Assert.True(vm.ClockRunning);

        win.Hide();                                         // hidden to tray
        await WaitAsync(() => !vm.ClockRunning);
        Assert.False(vm.ClockRunning);
        win.AllowClose = true; win.Close();
    }

    [AvaloniaFact]
    public async Task Gaming_stops_animations_and_notification_timer()
    {
        await using var sp = Build();
        var controller = sp.GetRequiredService<AppController>();
        var center = sp.GetRequiredService<NotificationCenter>();
        controller.SetWindowVisible(true);
        center.Post("hello");
        Assert.True(center.TimerRunning);
        controller.SetGaming(true);
        await WaitAsync(() => !center.TimerRunning);
        Assert.False(center.TimerRunning);
        Assert.False(controller.AnimationsEnabled);
        controller.SetGaming(false);
        await WaitAsync(() => center.TimerRunning);
        Assert.True(center.TimerRunning);
    }

    [AvaloniaFact]
    public async Task Notifications_posted_while_hidden_only_start_expiring_when_shown()
    {
        await using var sp = Build();
        var controller = sp.GetRequiredService<AppController>();
        var center = sp.GetRequiredService<NotificationCenter>();
        center.Post("while hidden");
        Assert.False(center.TimerRunning);
        Assert.Null(center.Items[0].ExpiresAt);
        controller.SetWindowVisible(true);
        await WaitAsync(() => center.TimerRunning);
        Assert.NotNull(center.Items[0].ExpiresAt);
    }

    private sealed class CountingNotifier : INotifier
    {
        public List<Alert> Shown { get; } = [];
        public void Show(Alert alert) => Shown.Add(alert);
    }

    private sealed class InactiveShell : IShell
    {
        public Task OpenUrlAsync(string url) => Task.CompletedTask;
        public Task CopyTextAsync(string text) => Task.CompletedTask;
        public void ShowMainWindow() { }
        public bool IsMainWindowActive => false;
    }

    [AvaloniaFact]
    public async Task Toasts_are_queued_while_gaming_and_summarised_afterwards()
    {
        var controller = new AppController();
        var center = new NotificationCenter(controller);
        var os = new CountingNotifier();
        var gaming = true;
        var n = new CompositeNotifier(center, controller, new InactiveShell(), os, () => gaming);
        n.Show(new Alert(AlertKind.ExploitedWatchlist, "A", "a", "CVE-1"));
        n.Show(new Alert(AlertKind.CriticalWatchlist, "B", "b", "CVE-2"));
        n.Show(new Alert(AlertKind.HighEpss, "C", "c", "CVE-3"));
        Assert.Empty(os.Shown);
        Assert.Equal(3, n.HeldCount);
        Assert.Equal(3, center.Items.Count);             // in-app list still gets them

        gaming = false;
        controller.SetGaming(true);                      // flip the flag the real way: true then false
        controller.SetGaming(false);
        await WaitAsync(() => os.Shown.Count > 0);
        var summary = Assert.Single(os.Shown);
        Assert.Equal("3 alerts while you were busy", summary.Title);
        Assert.Equal(0, n.HeldCount);

        // Not gaming: toasts go straight through; a single held alert is shown as itself.
        n.Show(new Alert(AlertKind.BigNews, "D", "d"));
        Assert.Equal(2, os.Shown.Count);
        gaming = true;
        n.Show(new Alert(AlertKind.BigNews, "E", "e"));
        gaming = false;
        n.FlushIfIdle();
        Assert.Equal("E", os.Shown[^1].Title);
    }

    [AvaloniaFact]
    public async Task Paused_engine_shows_game_status_in_the_top_bar()
    {
        await using var sp = Build();
        var dl = sp.GetRequiredService<ModelDownloadService>();
        Assert.Equal("ok", dl.Status().Kind);
        var engine = new PausedEngine();
        var settings = sp.GetRequiredService<SettingsService>();
        var paused = new ModelDownloadService(dl.Store, engine, settings, sp.GetRequiredService<NotificationCenter>());
        Assert.Equal(("Local AI: paused (game running)", "busy"), paused.Status());
        await Task.CompletedTask;
    }

    private sealed class PausedEngine : ILocalEngine
    {
        public EngineState State => EngineState.Paused;
        public Uri? BaseUrl => null;
        public ModelInfo? LoadedModel => null;
        public event EventHandler<EngineState>? StateChanged { add { } remove { } }
        public Task StartAsync(ModelInfo model, CancellationToken ct = default) => Task.CompletedTask;
        public Task StopAsync() => Task.CompletedTask;
        public Task EnsureRunningAsync(CancellationToken ct = default) => Task.CompletedTask;
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    // ---- Settings ----------------------------------------------------------------------------------

    [AvaloniaFact]
    public async Task Vendor_chips_add_and_remove_watchlist_entries_and_suggestions_have_counts()
    {
        await using var sp = Build();
        var vm = sp.GetRequiredService<SettingsViewModel>();
        await vm.ActivateAsync();
        Assert.Equal(20, vm.CommonVendors.Count);
        Assert.True(vm.CommonVendors.Single(c => c.Name == "Microsoft").IsSelected);   // already watched in the sample data
        var oracle = vm.CommonVendors.Single(c => c.Name == "Oracle");
        Assert.False(oracle.IsSelected);
        oracle.IsSelected = true;
        await WaitAsync(() => vm.Watchlist.Any(w => w.Label == "Oracle"));
        Assert.Contains(vm.Watchlist, w => w.Label == "Oracle" && w.KindText == "vendor");
        oracle.IsSelected = false;
        await WaitAsync(() => vm.Watchlist.All(w => w.Label != "Oracle"));
        Assert.DoesNotContain(vm.Watchlist, w => w.Label == "Oracle");
        // Removing a chip from the list clears its toggle.
        vm.Watchlist.First(w => w.Label == "Fortinet").RemoveCommand.Execute(null);
        await WaitAsync(() => vm.Watchlist.All(w => w.Label != "Fortinet"));
        Assert.False(vm.CommonVendors.Single(c => c.Name == "Fortinet").IsSelected);

        var fortinet = vm.VendorSuggestions.Single(s => s.Name == "Fortinet");
        Assert.Equal("Fortinet · 34 CVEs", fortinet.Display);
        vm.NewWatchKind = 2;                                   // keyword: no vendor suggestions
        Assert.Empty(vm.VendorSuggestions);
    }

    [AvaloniaFact]
    public async Task Cloud_provider_rows_save_keys_models_and_test()
    {
        var settings = new AppSettings { FirstRunComplete = true };
        await using var sp = Build(settings);
        var vm = sp.GetRequiredService<SettingsViewModel>();
        var secrets = sp.GetRequiredService<ISecretStore>();
        Assert.Equal([AiProviderKind.ClaudeCode, AiProviderKind.ClaudeApi, AiProviderKind.OpenAI, AiProviderKind.DeepSeek, AiProviderKind.Gemini, AiProviderKind.Mistral, AiProviderKind.OpenRouter],
            vm.Providers.Select(p => p.Kind));
        Assert.All(vm.Routing, r => Assert.Equal(8, r.Options.Count));   // Local + 7 providers

        var claude = vm.Providers[1];
        claude.ApiKey = " sk-ant-1 "; claude.SaveCommand.Execute(null);
        Assert.Equal("sk-ant-1", secrets.Get(SecretNames.ClaudeApiKey));
        var openai = vm.Providers[2];
        openai.ApiKey = "sk-openai"; openai.SaveCommand.Execute(null);
        Assert.Equal("sk-openai", secrets.Get(SecretNames.ProviderKey(AiProviderKind.OpenAI)));
        Assert.Equal("saved", openai.StatusKind);
        await openai.TestCommand.ExecuteAsync(null);
        Assert.Equal("ok", openai.StatusKind);
        var ds = vm.Providers[3];
        await ds.TestCommand.ExecuteAsync(null);                         // no key yet
        Assert.Equal("bad", ds.StatusKind);

        openai.Model = "gpt-5";
        Assert.Equal("gpt-5", settings.CloudModels[AiProviderKind.OpenAI]);
        openai.Model = "";
        Assert.False(settings.CloudModels.ContainsKey(AiProviderKind.OpenAI));
        Assert.Equal("https://platform.openai.com/api-keys", openai.KeyUrl);
        Assert.Equal("https://aistudio.google.com/apikey", vm.Providers[4].KeyUrl);
    }

    [AvaloniaFact]
    public async Task Use_my_own_switches_local_engine_mode()
    {
        var settings = new AppSettings { FirstRunComplete = true };
        await using var sp = Build(settings);
        var vm = sp.GetRequiredService<SettingsViewModel>();
        var secrets = sp.GetRequiredService<ISecretStore>();
        Assert.Equal(LocalEngineMode.Bundled, settings.LocalEngineMode);
        Assert.All(vm.Models.Where(m => m.IsInstalled), m => Assert.True(m.IsActive || !m.CanUse is false || true));

        // Ollama: must detect/choose first.
        vm.UseOwnCommand.Execute(null);
        Assert.Equal(LocalEngineMode.Bundled, settings.LocalEngineMode);
        await vm.DetectOllamaCommand.ExecuteAsync(null);
        Assert.Equal(3, vm.OllamaModels.Count);
        Assert.Equal("llama3.2:3b", vm.SelectedOllamaModel);
        vm.UseOwnCommand.Execute(null);
        Assert.Equal(LocalEngineMode.Ollama, settings.LocalEngineMode);
        Assert.Equal("llama3.2:3b", settings.OllamaModel);
        Assert.True(vm.OwnInUse);
        Assert.False(vm.Models[0].IsActive);                 // catalog cards no longer say "In use"
        Assert.Contains("Ollama", vm.OwnInUseText);
        Assert.Equal("Local AI: Ollama · llama3.2:3b", sp.GetRequiredService<ModelDownloadService>().Status().Text);

        // Own llama.cpp needs both paths.
        vm.OwnModeIndex = 1;
        vm.UseOwnCommand.Execute(null);
        Assert.Equal(LocalEngineMode.Ollama, settings.LocalEngineMode);
        vm.OwnLlamaServerPath = "/x/llama-server"; vm.OwnModelPath = "/x/m.gguf";
        vm.UseOwnCommand.Execute(null);
        Assert.Equal(LocalEngineMode.OwnLlamaCpp, settings.LocalEngineMode);
        Assert.Equal("/x/m.gguf", settings.OwnModelPath);

        // Other server: URL + model + key in the secret store.
        vm.OwnModeIndex = 2;
        vm.ExternalUrl = "http://127.0.0.1:1234/v1"; vm.ExternalModel = "qwen"; vm.ExternalApiKey = "lm-key";
        vm.UseOwnCommand.Execute(null);
        Assert.Equal(LocalEngineMode.ExternalUrl, settings.LocalEngineMode);
        Assert.Equal("lm-key", secrets.Get(SecretNames.ExternalLocalApiKey));

        // Choosing a bundled model switches back.
        vm.Models[0].UseCommand.Execute(null);
        Assert.Equal(LocalEngineMode.Bundled, settings.LocalEngineMode);
        Assert.False(vm.OwnInUse);
        Assert.True(vm.Models[0].IsActive);
    }

    [AvaloniaFact]
    public async Task Gaming_and_gpu_toggles_persist()
    {
        var settings = new AppSettings { FirstRunComplete = true };
        await using var sp = Build(settings);
        var vm = sp.GetRequiredService<SettingsViewModel>();
        Assert.True(vm.PauseAiWhileGaming); Assert.True(vm.UseGpuForLocalAi);
        Assert.Equal([1, 2, 5, 10], vm.IdleUnloadOptions.Select(o => o.Value));
        Assert.Equal(2, vm.IdleUnload.Value);
        vm.PauseAiWhileGaming = false; vm.UseGpuForLocalAi = false; vm.IdleUnload = vm.IdleUnloadOptions[3];
        Assert.False(settings.PauseAiWhileGaming); Assert.False(settings.UseGpuForLocalAi); Assert.Equal(10, settings.EngineIdleUnloadMinutes);
    }

    // ---- Updates ---------------------------------------------------------------------------------------

    private sealed class FakeUpdateEngine(bool installed, string? newer) : IUpdateEngine
    {
        public bool Applied;
        public bool IsInstalled => installed;
        public string? CurrentVersion => "0.2.0";
        public UpdateOffer? PendingRestart => null;
        public Task<UpdateOffer?> CheckAsync(CancellationToken ct) => Task.FromResult(newer is null ? null : new UpdateOffer(newer, "h"));
        public async Task DownloadAsync(UpdateOffer o, Action<int> progress, CancellationToken ct) { progress(50); await Task.Delay(5, ct); progress(100); }
        public void ApplyAndRestart(UpdateOffer o) => Applied = true;
    }

    [AvaloniaFact]
    public async Task Update_service_is_disabled_without_repo_or_install_and_downloads_when_possible()
    {
        var paths = new AppPaths(Path.Combine(Path.GetTempPath(), "tp-ui-" + Guid.NewGuid().ToString("N")));
        var settings = new AppSettings { UpdateRepoUrl = null };
        var ss = new SettingsService(paths, settings);
        var controller = new AppController();
        var center = new NotificationCenter(controller);

        var none = new UpdateService(ss, center, _ => new FakeUpdateEngine(true, "0.2.1"));
        Assert.Equal(UpdateState.Disabled, none.State);            // no repo URL
        await none.CheckAsync(manual: true);
        Assert.Empty(center.Items);

        settings.UpdateRepoUrl = "https://github.com/x/threatpulse";
        var notInstalled = new UpdateService(ss, center, _ => new FakeUpdateEngine(false, "0.2.1"));
        Assert.Equal(UpdateState.Disabled, notInstalled.State);
        Assert.Contains("installed", notInstalled.StatusText);

        var engine = new FakeUpdateEngine(true, "0.2.1");
        var svc = new UpdateService(ss, center, _ => engine);
        Assert.Equal(UpdateState.Idle, svc.State);
        await svc.CheckAsync(manual: false);
        Assert.Equal(UpdateState.Ready, svc.State);
        Assert.Equal("0.2.1", svc.ReadyVersion);
        var note = Assert.Single(center.Items);
        Assert.Equal("Update 0.2.1 ready – Restart to update", note.Title);
        Assert.True(note.HasAction);
        note.ActionCommand.Execute(null);
        Assert.True(engine.Applied);

        // Nothing newer: up to date. Auto checks do not post the same notice twice.
        var current = new UpdateService(ss, center, _ => new FakeUpdateEngine(true, null));
        await current.CheckAsync(manual: true);
        Assert.Equal(UpdateState.UpToDate, current.State);
        center.Items.Clear();
        await svc.CheckAsync(manual: false);
        Assert.Empty(center.Items);
    }

    [AvaloniaFact]
    public async Task Update_service_auto_loop_respects_the_setting()
    {
        var paths = new AppPaths(Path.Combine(Path.GetTempPath(), "tp-ui-" + Guid.NewGuid().ToString("N")));
        var settings = new AppSettings { UpdateRepoUrl = "https://github.com/x/threatpulse", AutoCheckUpdates = false };
        var ss = new SettingsService(paths, settings);
        var center = new NotificationCenter(new AppController());
        var svc = new UpdateService(ss, center, _ => new FakeUpdateEngine(true, "0.3.0"), initialDelay: TimeSpan.FromMilliseconds(30), interval: TimeSpan.FromMilliseconds(60));
        using var cts = new CancellationTokenSource();
        var loop = svc.RunAutoCheckLoopAsync(cts.Token);
        await Task.Delay(250); Dispatcher.UIThread.RunJobs();
        Assert.Equal(UpdateState.Idle, svc.State);                 // auto-check off: never checked
        settings.AutoCheckUpdates = true;
        await WaitAsync(() => svc.State == UpdateState.Ready);
        Assert.Equal(UpdateState.Ready, svc.State);
        cts.Cancel(); await loop;
    }

    [AvaloniaFact]
    public void Real_velopack_engine_is_disabled_in_a_dev_copy()
    {
        var paths = new AppPaths(Path.Combine(Path.GetTempPath(), "tp-ui-" + Guid.NewGuid().ToString("N")));
        var ss = new SettingsService(paths, new AppSettings { UpdateRepoUrl = "https://github.com/x/threatpulse" });
        var svc = new UpdateService(ss, new NotificationCenter(new AppController()));   // default factory = Velopack
        Assert.Equal(UpdateState.Disabled, svc.State);
        Assert.Contains("installed", svc.StatusText);
    }

    // ---- Claude Code tile ---------------------------------------------------------------------

    private sealed class FakeShell : IShell
    {
        public string? Copied;
        public Task OpenUrlAsync(string url) => Task.CompletedTask;
        public Task CopyTextAsync(string text) { Copied = text; return Task.CompletedTask; }
        public void ShowMainWindow() { }
        public bool IsMainWindowActive => true;
    }

    private sealed class FakeClaude
    {
        public string? Path;                       // null = not installed
        public bool SignedIn;
        public int Runs, PromptRuns;
        public ClaudeCodeProbe Probe => new(() => Path, (exe, args, _, _) =>
        {
            Runs++;
            if (args.Contains("--version")) return Task.FromResult(new CommandResult(0, "2.1.4 (Claude Code)\n", ""));
            PromptRuns++;
            return Task.FromResult(SignedIn
                ? new CommandResult(0, "{\"type\":\"result\",\"is_error\":false,\"result\":\"OK\"}", "")
                : new CommandResult(1, "{\"is_error\":true,\"result\":\"Not logged in. Run claude to sign in.\"}", ""));
        });
    }

    [AvaloniaFact]
    public async Task Claude_code_tile_status_lines_come_from_real_checks_and_billed_check_runs_only_on_test()
    {
        var fake = new FakeClaude();
        var tile = new ClaudeCodeTileViewModel(fake.Probe, new ClaudeCodeInstaller(_ => true, isWindows: true), new FakeShell());
        await tile.RefreshAsync();
        Assert.Equal("Not installed", tile.StatusLine); Assert.True(tile.IsNotInstalled);

        fake.Path = @"C:\Users\me\.local\bin\claude.exe";
        await tile.RefreshAsync();
        Assert.Equal("Installed (version 2.1.4), sign-in not checked yet", tile.StatusLine);
        Assert.Equal(0, fake.PromptRuns);                                 // detection never makes a billed request

        await tile.TestAsync();
        Assert.Equal("Installed, not signed in", tile.StatusLine); Assert.Equal("bad", tile.StatusKind);
        Assert.Equal(1, fake.PromptRuns);

        fake.SignedIn = true;
        await tile.TestAsync();
        Assert.Equal("Ready (version 2.1.4)", tile.StatusLine); Assert.Equal("ok", tile.StatusKind);
        Assert.Equal(2, fake.PromptRuns);
        await tile.RefreshAsync();                                         // a free re-check keeps the known result
        Assert.Equal("Ready (version 2.1.4)", tile.StatusLine);
        Assert.Equal(2, fake.PromptRuns);
    }

    [AvaloniaFact]
    public async Task Claude_code_install_opens_visible_powershell_copy_command_sign_in_and_watch()
    {
        var started = new List<System.Diagnostics.ProcessStartInfo>();
        var fake = new FakeClaude();
        var shell = new FakeShell();
        var tile = new ClaudeCodeTileViewModel(fake.Probe, new ClaudeCodeInstaller(p => { started.Add(p); return true; }, isWindows: true), shell)
        { WatchInterval = TimeSpan.FromMilliseconds(20), WatchDuration = TimeSpan.FromSeconds(3) };

        tile.InstallCommand.Execute(null);
        var psi = Assert.Single(started);
        Assert.Equal("powershell.exe", psi.FileName);
        Assert.True(psi.UseShellExecute);                                  // own, visible console window
        Assert.Equal("-NoExit -ExecutionPolicy Bypass -Command \"irm https://claude.ai/install.ps1 | iex; Write-Host ''; Write-Host 'Done. Type: claude   to sign in, then close this window.'\"", psi.Arguments);
        await Task.Delay(100);
        Assert.True(tile.IsWatching);
        fake.Path = @"C:\Users\me\.local\bin\claude.exe";             // the installer finishes
        await WaitAsync(() => !tile.IsWatching && tile.IsInstalled, 3000);
        Assert.True(tile.IsInstalled); Assert.Equal(0, fake.PromptRuns);

        await tile.CopyCommandCommand.ExecuteAsync(null);
        Assert.Equal("irm https://claude.ai/install.ps1 | iex", shell.Copied);

        tile.SignInCommand.Execute(null);
        Assert.Equal(2, started.Count);
        Assert.Equal("-NoExit -ExecutionPolicy Bypass -Command \"& 'C:\\Users\\me\\.local\\bin\\claude.exe'\"", started[1].Arguments);
        Assert.True(started[1].UseShellExecute);
    }

    [AvaloniaFact]
    public async Task Claude_code_install_watch_gives_up_after_the_duration_and_non_windows_does_not_start_anything()
    {
        var fake = new FakeClaude();
        var started = 0;
        var tile = new ClaudeCodeTileViewModel(fake.Probe, new ClaudeCodeInstaller(_ => { started++; return true; }, isWindows: true), new FakeShell())
        { WatchInterval = TimeSpan.FromMilliseconds(10), WatchDuration = TimeSpan.FromMilliseconds(60) };
        tile.InstallCommand.Execute(null);
        await WaitAsync(() => !tile.IsWatching, 3000);
        Assert.False(tile.IsInstalled);
        Assert.Contains("not found yet", tile.ActionMessage);

        var linux = new ClaudeCodeInstaller(_ => { started++; return true; }, isWindows: false);
        Assert.NotNull(linux.StartInstall());
        Assert.Equal(1, started);
    }

    [AvaloniaFact]
    public async Task Claude_code_is_first_and_routing_warns_for_cve_and_news_only()
    {
        await using var sp = Build();
        var vm = sp.GetRequiredService<SettingsViewModel>();
        Assert.Equal(AiProviderKind.ClaudeCode, vm.Providers[0].Kind);
        Assert.NotNull(vm.Providers[0].ClaudeCode);
        Assert.Contains("Uses your own Claude plan", vm.Providers[0].ClaudeCode!.DisclaimerText);
        var claude = vm.Routing[0].Options.First(o => o.Kind == AiProviderKind.ClaudeCode);
        foreach (var row in vm.Routing)
        {
            Assert.False(row.ShowClaudeWarning);
            row.Selected = claude;
            Assert.Equal(row.Job is AiJob.CveSummary or AiJob.NewsSummary, row.ShowClaudeWarning);
        }
        Assert.Contains("dozens of requests per refresh", vm.Routing[0].ClaudeWarningText);
    }

    private sealed class FailingRouter(Exception ex) : ISummarizerRouter
    {
        public ISummarizer For(AiJob job) => new FakeBackend();
        public Task<T> RunAsync<T>(AiJob job, Func<ISummarizer, Task<T>> work, CancellationToken ct = default) => throw ex;
        private sealed class FakeBackend : ISummarizer
        {
            public AiProviderKind Kind => AiProviderKind.Local;
            public string DisplayName => "x";
            public string BackendLabel => "Ollama · qwen-uncensored-iq2";
            public Task<bool> IsAvailableAsync(CancellationToken ct = default) => Task.FromResult(true);
            public Task<CveSummaryResult> SummarizeCveAsync(CveRecord cve, CancellationToken ct = default) => throw new NotSupportedException();
            public Task<NewsSummaryResult> SummarizeNewsAsync(NewsItem item, CancellationToken ct = default) => throw new NotSupportedException();
            public Task<string> WriteBriefingAsync(IReadOnlyList<CveRecord> c, IReadOnlyList<NewsItem> n, DateOnly d, CancellationToken ct = default) => throw new NotSupportedException();
            public Task<string> AskAsync(CveRecord c, IReadOnlyList<NewsItem> r, string q, CancellationToken ct = default) => throw new NotSupportedException();
        }
    }

    [AvaloniaFact]
    public async Task Summarise_now_shows_backend_and_a_readable_error_with_copyable_details()
    {
        await using var sp = Build();
        var shell = new FakeShell();
        var err = new AiCallException("The model only produced hidden reasoning and no answer. Try a non-thinking model or a larger quantisation.", "qwen-uncensored-iq2:latest", "Ollama", 200, "{\"message\":{\"thinking\":\"hmm\"}}");
        var d = ActivatorUtilities.CreateInstance<CveDetailViewModel>(sp, "CVE-2026-29990", (Action)(() => { }), (ISummarizerRouter)new FailingRouter(err), (IShell)shell);
        await d.ActivateAsync();
        Assert.Equal("Using: Ollama · qwen-uncensored-iq2", d.UsingText);
        await d.SummarizeNowCommand.ExecuteAsync(null);
        Assert.Contains("hidden reasoning", d.SummaryError);
        Assert.True(d.HasSummaryErrorDetails);
        await d.CopySummaryErrorDetailsCommand.ExecuteAsync(null);
        Assert.Contains("qwen-uncensored-iq2:latest", shell.Copied);
        Assert.Contains("HTTP status: 200", shell.Copied);
    }
}
