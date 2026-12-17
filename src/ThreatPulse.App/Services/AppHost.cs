using Microsoft.Extensions.Logging;
using Microsoft.Extensions.DependencyInjection;
using ThreatPulse.App.DesignData;
using ThreatPulse.App.ViewModels;
using ThreatPulse.Core;
using ThreatPulse.Core.Ai;
using ThreatPulse.Core.Alerts;
using ThreatPulse.Core.Feeds;
using ThreatPulse.Core.Data;
using ThreatPulse.Core.LocalAi;
#if REAL_SERVICES
using ThreatPulse.Core.Sync;
using ThreatPulse.Core.Secrets;
#endif

namespace ThreatPulse.App.Services;

public sealed record AppHostOptions
{
    /// <summary>Use in-memory sample data instead of the real Core services.</summary>
#if REAL_SERVICES
    public bool UseDesignData { get; init; }
#else
    public bool UseDesignData { get; init; } = true;
#endif
    /// <summary>Design data only: models stall downloading at this fraction (for screenshots).</summary>
    public double? DownloadHoldFraction { get; init; }
    /// <summary>Design data only: moving models to a new folder stalls at this fraction (for screenshots).</summary>
    public double? ModelMoveHoldFraction { get; init; }
    /// <summary>Design data only: which model ids start out installed.</summary>
    public string[]? InstalledModels { get; init; }
    public bool EnableOsToasts { get; init; } = true;
    /// <summary>Tests: replaces the alert sound player (default: winmm on Windows, silent elsewhere).</summary>
    public ISoundPlayer? SoundPlayer { get; init; }
    /// <summary>Tests: replaces the model-folder checker (free space, network/synced folders).</summary>
    public StorageChecker? StorageChecker { get; init; }
    /// <summary>Tests: replaces browser/clipboard access.</summary>
    public IShell? Shell { get; init; }
    /// <summary>Tests: replaces the folder picker / Explorer launcher.</summary>
    public IFolderShell? FolderShell { get; init; }
    /// <summary>Tests: replaces the feed validator (design data uses an offline fake).</summary>
    public IFeedValidator? FeedValidator { get; init; }
}

/// <summary>
/// Composition root and the ONLY place that knows concrete service types.
/// With REAL_SERVICES defined it wires the Core implementations; otherwise (default today) it
/// uses the in-memory fakes from DesignData so the app runs without Core.
/// </summary>
public static class AppHost
{
    public static ServiceProvider Build(AppPaths paths, AppSettings settings, AppHostOptions? options = null)
    {
        options ??= new AppHostOptions();
        var s = new ServiceCollection();

        // --- UI infrastructure (always real) ---
        s.AddSingleton(paths);
        s.AddSingleton(settings);
        s.AddSingleton(new SettingsService(paths, settings));
        s.AddSingleton<AppController>();
        s.AddSingleton<NotificationCenter>();
        s.AddSingleton<AvaloniaShell>();
        s.AddSingleton<IShell>(sp => options.Shell ?? sp.GetRequiredService<AvaloniaShell>());
        s.AddSingleton<IFilePicker>(sp => sp.GetRequiredService<AvaloniaShell>());
        s.AddSingleton<IFolderShell>(sp => options.FolderShell ?? sp.GetRequiredService<AvaloniaShell>());
        s.AddSingleton(options.StorageChecker ?? new StorageChecker());
        s.AddSingleton(new BundledModels());
        // While AppController.IsGaming is true OS toasts are held and shown as one summary afterwards.
        s.AddSingleton(sp => new AlertInbox(Path.Combine(paths.Root, "alerts.json"), sp.GetRequiredService<AppController>()));
        s.AddSingleton<ISoundPlayer>(sp => options.SoundPlayer
            ?? (OperatingSystem.IsWindows() && !options.UseDesignData ? new WinmmSoundPlayer(() => WinmmSoundPlayer.ExtractWav(paths.Root)) : new SilentSoundPlayer()));
        s.AddSingleton(sp => new AlertSound(() => sp.GetRequiredService<AppSettings>(), () => sp.GetRequiredService<AppController>().IsGaming,
            sp.GetRequiredService<ISoundPlayer>()));
        s.AddSingleton<INotifier>(sp => new CompositeNotifier(
            sp.GetRequiredService<NotificationCenter>(), sp.GetRequiredService<AppController>(), sp.GetRequiredService<IShell>(),
            options.EnableOsToasts ? CreateOsNotifier(sp.GetRequiredService<AppController>()) : null,
            isGaming: () => sp.GetRequiredService<AppController>().IsGaming,
            inbox: sp.GetRequiredService<AlertInbox>(), sound: sp.GetRequiredService<AlertSound>()));
        // Email: real MailKit transport in the real build, a recording fake with design data. Failures surface once as an in-app notification.
        s.AddSingleton<ISmtpSender>(sp => options.UseDesignData ? new FakeSmtpSender() : new MailKitSender());
        s.AddSingleton(sp =>
        {
            var n = new EmailNotifier(() => sp.GetRequiredService<AppSettings>(), sp.GetRequiredService<ISecretStore>(), sp.GetRequiredService<ISmtpSender>(),
                logger: sp.GetService<ILogger<EmailNotifier>>());
            var center = sp.GetRequiredService<NotificationCenter>();
            n.Failed += msg => center.Post("Email notification failed", msg.Replace("Email notification failed: ", ""), lifetime: TimeSpan.FromSeconds(15));
            return n;
        });
        s.AddSingleton<IAttachmentSmtpSender>(sp => options.UseDesignData ? new FakeAttachmentSmtpSender() : new MailKitAttachmentSender());
        s.AddSingleton(sp => new AttachmentMailer(() => sp.GetRequiredService<AppSettings>(), sp.GetRequiredService<ISecretStore>(),
            sp.GetRequiredService<IAttachmentSmtpSender>(), sp.GetService<ILogger<AttachmentMailer>>()));
        s.AddSingleton<IFeedValidator>(sp => options.FeedValidator ?? (options.UseDesignData ? new FakeFeedValidator() : new FeedValidator(FeedValidationHttp())));
        s.AddSingleton<UpdateService>();
        s.AddSingleton<ModelDownloadService>();
        s.AddSingleton<WindowPlacement>(_ => new WindowPlacement(paths.Root));
        if (options.UseDesignData) s.AddSingleton<IStartupRegistration, NullStartupRegistration>();
        else s.AddSingleton<IStartupRegistration, StartupRegistration>();

        // --- View models ---
        s.AddSingleton<MainWindowViewModel>();
        s.AddSingleton<LiveFeedViewModel>();
        s.AddSingleton<ExploitedViewModel>();
        s.AddSingleton<BriefingViewModel>();
        s.AddSingleton<SettingsViewModel>();
        s.AddTransient<FirstRunViewModel>();

        // --- Core services ---
        if (options.UseDesignData) AddDesignData(s, options);
        else AddRealServices(s, paths, settings);

        return s.BuildServiceProvider();
    }

    private static HttpClient FeedValidationHttp()
    {
        var h = new HttpClient { Timeout = TimeSpan.FromSeconds(60) };
        h.DefaultRequestHeaders.UserAgent.ParseAdd("ThreatPulse/0.1 (+desktop app)");
        return h;
    }

    private static INotifier? CreateOsNotifier(AppController controller)
    {
#if WINDOWS
        return OperatingSystem.IsWindowsVersionAtLeast(10, 0, 17763) ? new WindowsToastNotifier(controller) : null;
#else
        _ = controller;
        return null;
#endif
    }

    private static void AddDesignData(IServiceCollection s, AppHostOptions o)
    {
        var now = DateTimeOffset.Now;
        s.AddSingleton<ICveRepository>(new FakeCveRepository(now));
        s.AddSingleton<INewsRepository>(new FakeNewsRepository(now));
        s.AddSingleton<IWatchlistRepository, FakeWatchlistRepository>();
        s.AddSingleton<IBriefingRepository>(new FakeBriefingRepository(now));
        s.AddSingleton<IBriefingGenerator, FakeBriefingGenerator>();
        s.AddSingleton<ISyncService, FakeSyncService>();
        s.AddSingleton<ISecretStore, FakeSecretStore>();
        s.AddSingleton<IHardwareProbe, FakeHardwareProbe>();
        s.AddSingleton<IModelCatalog, FakeModelCatalog>();
        s.AddSingleton<IModelStore>(sp => new FakeModelStore(sp.GetRequiredService<IModelCatalog>(), o.InstalledModels, null, o.DownloadHoldFraction) { MoveHoldFraction = o.ModelMoveHoldFraction });
        s.AddSingleton<ILocalEngine, FakeLocalEngine>();
        s.AddSingleton<ISummarizerRouter, FakeSummarizerRouter>();
        s.AddSingleton(FakeAiHooks.Create());
    }

#if REAL_SERVICES
    private static void AddRealServices(IServiceCollection s, AppPaths paths, AppSettings settings)
    {
        const string ua = "ThreatPulse/0.1 (+desktop app)";
        // Feeds: generous timeout (NVD pages are large). Models: no timeout (multi-GB). Engine: local calls.
        var feedHttp = new HttpClient { Timeout = TimeSpan.FromMinutes(3) };
        feedHttp.DefaultRequestHeaders.UserAgent.ParseAdd(ua);
        var modelHttp = new HttpClient { Timeout = Timeout.InfiniteTimeSpan };
        modelHttp.DefaultRequestHeaders.UserAgent.ParseAdd(ua);
        var aiHttp = new HttpClient { Timeout = TimeSpan.FromMinutes(5) };
        var msrcHttp = new HttpClient { Timeout = TimeSpan.FromMinutes(10) }; // monthly CVRF documents are ~23 MB
        msrcHttp.DefaultRequestHeaders.UserAgent.ParseAdd(ua);
        aiHttp.DefaultRequestHeaders.UserAgent.ParseAdd(ua);

        s.AddLogging(b => b.SetMinimumLevel(LogLevel.Debug).AddProvider(new FileLoggerProvider(paths.LogsDirectory)));
        static ILogger<T> Log<T>(IServiceProvider sp) => sp.GetRequiredService<ILogger<T>>();

        var db = new SqliteDatabase(paths.DatabasePath);
        db.InitializeAsync().GetAwaiter().GetResult(); // schema must exist before the first view queries
        s.AddSingleton<IDatabase>(db);
        s.AddSingleton<ICveRepository>(new CveRepository(db));
        s.AddSingleton<INewsRepository>(new NewsRepository(db));
        s.AddSingleton<IWatchlistRepository>(new WatchlistRepository(db));
        s.AddSingleton<IBriefingRepository>(new BriefingRepository(db));
        s.AddSingleton<IKeyValueStore>(new KeyValueStore(db));
        s.AddSingleton<ISecretStore>(_ => OperatingSystem.IsWindows() ? new WindowsCredentialStore() : new MemorySecretStore());

        // Local AI
        s.AddSingleton<IHardwareProbe, WindowsHardwareProbe>();
        s.AddSingleton<ModelCatalog>();
        s.AddSingleton<IModelCatalog>(sp => sp.GetRequiredService<ModelCatalog>());
        SeedBundledModels(settings, paths.ModelsDirectoryFor(settings));
        s.AddSingleton<IModelStore>(sp => new ModelStore(paths.ModelsDirectory, sp.GetRequiredService<ModelCatalog>(), modelHttp,
            sp.GetRequiredService<AppSettings>(), _ => sp.GetRequiredService<SettingsService>().Save()));
        // Local engine: bundled llama-server, the user's own llama-server + .gguf, or an external server (Ollama / LM Studio / URL).
        s.AddSingleton(sp =>
        {
            var st = sp.GetRequiredService<AppSettings>();
            var store = sp.GetRequiredService<IModelStore>();
            var bundled = new LlamaServerEngine(st, store, paths, logger: Log<LlamaServerEngine>(sp));
            var own = new LlamaServerEngine(st, store, paths.LogsDirectory, AppPaths.EngineDirectory, logger: Log<LlamaServerEngine>(sp))
            {
                ServerPathProvider = () => st.OwnLlamaServerPath,
                ModelPathProvider = () => st.OwnModelPath,
                LogFileName = "llama-own.log",
            };
            var external = new ExternalEngine(st, sp.GetRequiredService<ISecretStore>(), aiHttp, Log<ExternalEngine>(sp));
            return new LocalEngineSwitch(st, bundled, own, external, Log<LocalEngineSwitch>(sp));
        });
        s.AddSingleton<ILocalEngine>(sp => sp.GetRequiredService<LocalEngineSwitch>());
        // Gaming / full screen: unloads the model, holds AI work and OS toasts, stops UI animations.
        s.AddSingleton<IFullscreenDetector>(_ => OperatingSystem.IsWindows() ? new WindowsFullscreenDetector() : new NeverBusyDetector());
        s.AddSingleton(sp => new GamingGuard(sp.GetRequiredService<IFullscreenDetector>(), sp.GetRequiredService<ILocalEngine>(),
            sp.GetRequiredService<AppSettings>(), logger: Log<GamingGuard>(sp)));
        s.AddSingleton(new OllamaClient(aiHttp));

        // Summarisers
        s.AddSingleton<ISummarizer>(sp => new LocalSummarizer(sp.GetRequiredService<ILocalEngine>(), aiHttp, sp.GetRequiredService<IModelStore>(), sp.GetRequiredService<AppSettings>(), sp.GetService<ILogger<LocalSummarizer>>()));
        s.AddSingleton<ISummarizer>(sp => new ClaudeApiSummarizer(aiHttp, sp.GetRequiredService<AppSettings>(), sp.GetRequiredService<ISecretStore>()));
        s.AddSingleton<ISummarizer>(sp => new ClaudeCodeSummarizer(sp.GetRequiredService<AppSettings>()));
        foreach (var provider in CloudProviderCatalog.All)
        {
            var kind = provider.Kind;
            s.AddSingleton<ISummarizer>(sp => new OpenAiCompatibleSummarizer(kind, aiHttp, sp.GetRequiredService<AppSettings>(), sp.GetRequiredService<ISecretStore>(), logger: sp.GetService<ILogger<OpenAiCompatibleSummarizer>>()));
        }
        s.AddSingleton<ISummarizerRouter>(sp => new SummarizerRouter(sp.GetRequiredService<AppSettings>(), sp.GetServices<ISummarizer>(), Log<SummarizerRouter>(sp)));
        s.AddSingleton(sp => new SummaryWorker(sp.GetRequiredService<ICveRepository>(), sp.GetRequiredService<INewsRepository>(),
            sp.GetRequiredService<ISummarizerRouter>(), sp.GetRequiredService<AppSettings>(), PowerStatus.IsOnBattery, Log<SummaryWorker>(sp),
            isBusy: () => sp.GetRequiredService<GamingGuard>().IsBusy, engine: sp.GetRequiredService<ILocalEngine>()));
        s.AddSingleton(sp => new BriefingService(sp.GetRequiredService<ICveRepository>(), sp.GetRequiredService<INewsRepository>(),
            sp.GetRequiredService<IBriefingRepository>(), sp.GetRequiredService<ISummarizerRouter>(),
            logger: Log<BriefingService>(sp), isBusy: () => sp.GetRequiredService<GamingGuard>().IsBusy));
        s.AddSingleton<IBriefingGenerator, RealBriefingGenerator>();

        // Feeds + sync
        s.AddSingleton(sp => new SyncEngine(
            new CveListClient(feedHttp, Log<CveListClient>(sp)),
            new NvdClient(feedHttp, () => sp.GetRequiredService<ISecretStore>().Get(SecretNames.NvdApiKey), Log<NvdClient>(sp)),
            new KevClient(feedHttp, Log<KevClient>(sp)), new EpssClient(feedHttp, Log<EpssClient>(sp)), new RssClient(feedHttp, Log<RssClient>(sp)),
            sp.GetRequiredService<ICveRepository>(), sp.GetRequiredService<INewsRepository>(), sp.GetRequiredService<IKeyValueStore>(),
            () => sp.GetRequiredService<AppSettings>(), logger: Log<SyncEngine>(sp),
            msrc: new MsrcClient(msrcHttp, Log<MsrcClient>(sp))));
        s.AddSingleton(sp => new SyncScheduler(sp.GetRequiredService<SyncEngine>(), () => sp.GetRequiredService<AppSettings>(), logger: Log<SyncScheduler>(sp)));
        s.AddSingleton(sp => new AlertEngine(() => sp.GetRequiredService<AppSettings>()));
        s.AddSingleton(sp => RealAiHooks.Create(sp));
        s.AddSingleton<RealSyncService>();
        s.AddSingleton<ISyncService>(sp => sp.GetRequiredService<RealSyncService>());
    }

    /// <summary>
    /// Offline installer, upgrades only: once first run is complete, a model shipped in &lt;install dir&gt;\models is copied into the model folder
    /// (only if its size matches the catalog). On a NEW install nothing is copied here: the first-run window offers the bundled model and
    /// copies it into the folder the user chooses.
    /// </summary>
    private static void SeedBundledModels(AppSettings settings, string modelsDirectory)
    {
        if (!settings.FirstRunComplete) return;
        if (settings.ModelsDirectory is not null && !Directory.Exists(modelsDirectory)) return; // unplugged drive: never create a stray folder
        var bundled = new BundledModels();
        foreach (var m in new ModelCatalog().AllIncludingHidden)
        {
            var src = bundled.SourcePath(m);
            var dst = Path.Combine(modelsDirectory, m.FileName);
            try
            {
                if (src is not null && !File.Exists(dst))
                {
                    Directory.CreateDirectory(modelsDirectory);
                    File.Copy(src, dst + ".part", overwrite: true);
                    File.Move(dst + ".part", dst);
                }
            }
            catch (IOException) { /* disk full or locked: the Settings page offers the download */ }
        }
    }

    /// <summary>Runs after the UI is up: ensures a local model, starts the sync timer and the daily briefing.</summary>
    public static Task StartBackgroundAsync(IServiceProvider sp, CancellationToken ct)
    {
        var settings = sp.GetRequiredService<AppSettings>();
        var store = sp.GetRequiredService<IModelStore>();
        var downloads = sp.GetRequiredService<ModelDownloadService>();
        var catalog = sp.GetRequiredService<IModelCatalog>();
        // Self-heal, never a download: a model that is installed but not chosen becomes active; with nothing installed we only offer.
        if (settings.FirstRunComplete && settings.LocalEngineMode == LocalEngineMode.Bundled && store.ActiveModel is null && !downloads.IsDownloading)
        {
            var installed = catalog.All.OrderByDescending(m => m.Tier).FirstOrDefault(store.IsInstalled);
            if (installed is not null) downloads.SetActive(installed);
            else
            {
                var missingFolder = store.DirectoryMissing || !Directory.Exists(store.ModelsDirectory);
                sp.GetRequiredService<NotificationCenter>().Post(
                    missingFolder ? "Model folder not found" : "Choose a local AI model",
                    missingFolder ? "The AI model folder is missing (drive unplugged?). Open Settings > Local AI Model to choose it again."
                                  : "ThreatPulse has no AI model yet, so there are no AI summaries. Open Settings > Local AI Model to pick one.",
                    lifetime: TimeSpan.FromMinutes(10));
            }
        }

        // Start with Windows: (re)register on every launch while enabled, so the entry follows the app if it moves.
        var startup = sp.GetRequiredService<IStartupRegistration>();
        if (settings.StartWithWindows && startup.IsSupported)
        {
            try { startup.SetEnabled(true); } catch (Exception) { /* registry blocked by policy: leave it off */ }
        }

        // Suggest a better model once when this PC can run a higher tier than the one in use.
        var hw = sp.GetRequiredService<IHardwareProbe>().Probe(store.ModelsDirectory);
        if (catalog.Recommended(hw) is { } best && store.ActiveModel is { } active && best.Tier > active.Tier
            && settings.UpgradeOfferedModelId != best.Id && !store.IsInstalled(best))
        {
            settings.UpgradeOfferedModelId = best.Id;
            sp.GetRequiredService<SettingsService>().Save();
            sp.GetRequiredService<NotificationCenter>().Post($"Your PC can run {best.DisplayName}",
                $"It writes noticeably better summaries ({best.SizeBytes / 1_000_000_000.0:0.#} GB download). Open Settings > Local AI Model to download it.",
                lifetime: TimeSpan.FromMinutes(10));
        }

        // Updates: first check a minute after start, then daily (no-op unless installed by Velopack and a repo URL is set).
        _ = sp.GetRequiredService<UpdateService>().RunAutoCheckLoopAsync(ct);

        // Gaming / full-screen guard: polls every 10 s; forwards to the UI so toasts are held and animations stop.
        var guard = sp.GetRequiredService<GamingGuard>();
        var controller = sp.GetRequiredService<AppController>();
        guard.BusyChanged += busy => controller.SetGaming(busy);

        sp.GetRequiredService<RealSyncService>(); // subscribes to engine events
        sp.GetRequiredService<SyncScheduler>().Start(); // catch-up sync now, then every RefreshMinutes
        _ = sp.GetRequiredService<RealSyncService>().RunDailyBriefingLoopAsync(ct);
        return Task.CompletedTask;
    }
#else
    private static void AddRealServices(IServiceCollection s, AppPaths paths, AppSettings settings) =>
        throw new InvalidOperationException("Real services are not compiled in. Define REAL_SERVICES or use design data.");

    public static Task StartBackgroundAsync(IServiceProvider sp, CancellationToken ct) => Task.CompletedTask;
#endif
}
