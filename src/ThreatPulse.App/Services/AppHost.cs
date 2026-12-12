using Microsoft.Extensions.Logging;
using Microsoft.Extensions.DependencyInjection;
using ThreatPulse.App.DesignData;
using ThreatPulse.App.ViewModels;
using ThreatPulse.Core;
using ThreatPulse.Core.Ai;
using ThreatPulse.Core.Data;
using ThreatPulse.Core.LocalAi;
#if REAL_SERVICES
using ThreatPulse.Core.Alerts;
using ThreatPulse.Core.Feeds;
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
    /// <summary>Design data only: which model ids start out installed.</summary>
    public string[]? InstalledModels { get; init; }
    public bool EnableOsToasts { get; init; } = true;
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
        s.AddSingleton<IShell>(sp => sp.GetRequiredService<AvaloniaShell>());
        s.AddSingleton<INotifier>(sp => new CompositeNotifier(
            sp.GetRequiredService<NotificationCenter>(), sp.GetRequiredService<AppController>(), sp.GetRequiredService<IShell>(),
            options.EnableOsToasts ? CreateOsNotifier(sp.GetRequiredService<AppController>()) : null));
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
        else AddRealServices(s, paths);

        return s.BuildServiceProvider();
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
        s.AddSingleton<IModelStore>(sp => new FakeModelStore(sp.GetRequiredService<IModelCatalog>(), o.InstalledModels, null, o.DownloadHoldFraction));
        s.AddSingleton<ILocalEngine, FakeLocalEngine>();
        s.AddSingleton<ISummarizerRouter, FakeSummarizerRouter>();
    }

#if REAL_SERVICES
    private static void AddRealServices(IServiceCollection s, AppPaths paths)
    {
        const string ua = "ThreatPulse/0.1 (+desktop app)";
        // Feeds: generous timeout (NVD pages are large). Models: no timeout (multi-GB). Engine: local calls.
        var feedHttp = new HttpClient { Timeout = TimeSpan.FromMinutes(3) };
        feedHttp.DefaultRequestHeaders.UserAgent.ParseAdd(ua);
        var modelHttp = new HttpClient { Timeout = Timeout.InfiniteTimeSpan };
        modelHttp.DefaultRequestHeaders.UserAgent.ParseAdd(ua);
        var aiHttp = new HttpClient { Timeout = TimeSpan.FromMinutes(5) };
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
        SeedBundledModels(paths);
        s.AddSingleton<IModelStore>(sp => new ModelStore(paths.ModelsDirectory, sp.GetRequiredService<ModelCatalog>(), modelHttp,
            sp.GetRequiredService<AppSettings>(), _ => sp.GetRequiredService<SettingsService>().Save()));
        s.AddSingleton<ILocalEngine>(sp => new LlamaServerEngine(sp.GetRequiredService<AppSettings>(), sp.GetRequiredService<IModelStore>(), paths, logger: Log<LlamaServerEngine>(sp)));

        // Summarisers
        s.AddSingleton<ISummarizer>(sp => new LocalSummarizer(sp.GetRequiredService<ILocalEngine>(), aiHttp, sp.GetRequiredService<IModelStore>()));
        s.AddSingleton<ISummarizer>(sp => new ClaudeApiSummarizer(aiHttp, sp.GetRequiredService<AppSettings>(), sp.GetRequiredService<ISecretStore>()));
        s.AddSingleton<ISummarizer>(sp => new ClaudeCodeSummarizer(sp.GetRequiredService<AppSettings>()));
        s.AddSingleton<ISummarizerRouter>(sp => new SummarizerRouter(sp.GetRequiredService<AppSettings>(), sp.GetServices<ISummarizer>(), Log<SummarizerRouter>(sp)));
        s.AddSingleton(sp => new SummaryWorker(sp.GetRequiredService<ICveRepository>(), sp.GetRequiredService<INewsRepository>(),
            sp.GetRequiredService<ISummarizerRouter>(), sp.GetRequiredService<AppSettings>(), PowerStatus.IsOnBattery, Log<SummaryWorker>(sp)));
        s.AddSingleton(sp => new BriefingService(sp.GetRequiredService<ICveRepository>(), sp.GetRequiredService<INewsRepository>(),
            sp.GetRequiredService<IBriefingRepository>(), sp.GetRequiredService<ISummarizerRouter>()));
        s.AddSingleton<IBriefingGenerator, RealBriefingGenerator>();

        // Feeds + sync
        s.AddSingleton(sp => new SyncEngine(
            new CveListClient(feedHttp, Log<CveListClient>(sp)),
            new NvdClient(feedHttp, () => sp.GetRequiredService<ISecretStore>().Get(SecretNames.NvdApiKey), Log<NvdClient>(sp)),
            new KevClient(feedHttp, Log<KevClient>(sp)), new EpssClient(feedHttp, Log<EpssClient>(sp)), new RssClient(feedHttp, Log<RssClient>(sp)),
            sp.GetRequiredService<ICveRepository>(), sp.GetRequiredService<INewsRepository>(), sp.GetRequiredService<IKeyValueStore>(),
            () => sp.GetRequiredService<AppSettings>(), logger: Log<SyncEngine>(sp)));
        s.AddSingleton(sp => new SyncScheduler(sp.GetRequiredService<SyncEngine>(), () => sp.GetRequiredService<AppSettings>(), logger: Log<SyncScheduler>(sp)));
        s.AddSingleton(sp => new AlertEngine(() => sp.GetRequiredService<AppSettings>()));
        s.AddSingleton<RealSyncService>();
        s.AddSingleton<ISyncService>(sp => sp.GetRequiredService<RealSyncService>());
    }

    /// <summary>
    /// Offline installer: a model shipped in &lt;install dir&gt;\models is copied into the user's model folder on first launch
    /// (only if its size matches the catalog, so a truncated file is never used), so no download is needed.
    /// </summary>
    private static void SeedBundledModels(AppPaths paths)
    {
        var bundled = Path.Combine(AppContext.BaseDirectory, "models");
        if (!Directory.Exists(bundled)) return;
        foreach (var m in new ModelCatalog().AllIncludingHidden)
        {
            var src = Path.Combine(bundled, m.FileName);
            var dst = Path.Combine(paths.ModelsDirectory, m.FileName);
            try
            {
                if (File.Exists(src) && !File.Exists(dst) && new FileInfo(src).Length == m.SizeBytes)
                {
                    File.Copy(src, dst + ".part", overwrite: true);
                    File.Move(dst + ".part", dst);
                }
            }
            catch (IOException) { /* disk full or locked: the normal download path takes over */ }
        }
    }

    /// <summary>Runs after the UI is up: ensures a local model, starts the sync timer and the daily briefing.</summary>
    public static Task StartBackgroundAsync(IServiceProvider sp, CancellationToken ct)
    {
        var settings = sp.GetRequiredService<AppSettings>();
        var store = sp.GetRequiredService<IModelStore>();
        var downloads = sp.GetRequiredService<ModelDownloadService>();
        var catalog = sp.GetRequiredService<IModelCatalog>();
        // Self-heal: if no model is installed (offline first run, deleted file) and nothing is downloading, fetch the default.
        if (settings.FirstRunComplete && store.ActiveModel is null && !catalog.All.Any(store.IsInstalled) && !downloads.IsDownloading)
            downloads.Start(catalog.Default);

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
                $"It writes noticeably better summaries ({best.SizeBytes / 1_000_000_000.0:0.#} GB download). Open Settings > AI model to download it.",
                lifetime: TimeSpan.FromMinutes(10));
        }

        sp.GetRequiredService<RealSyncService>(); // subscribes to engine events
        sp.GetRequiredService<SyncScheduler>().Start(); // catch-up sync now, then every RefreshMinutes
        _ = sp.GetRequiredService<RealSyncService>().RunDailyBriefingLoopAsync(ct);
        return Task.CompletedTask;
    }
#else
    private static void AddRealServices(IServiceCollection s, AppPaths paths) =>
        throw new InvalidOperationException("Real services are not compiled in. Define REAL_SERVICES or use design data.");

    public static Task StartBackgroundAsync(IServiceProvider sp, CancellationToken ct) => Task.CompletedTask;
#endif
}
