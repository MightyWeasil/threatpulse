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
        s.AddSingleton<HttpClient>(_ => new HttpClient { DefaultRequestHeaders = { { "User-Agent", "ThreatPulse/0.1" } } });
        s.AddSingleton<IDatabase>(_ => new SqliteDatabase(paths.DatabasePath));
        s.AddSingleton<ICveRepository, CveRepository>();
        s.AddSingleton<INewsRepository, NewsRepository>();
        s.AddSingleton<IWatchlistRepository, WatchlistRepository>();
        s.AddSingleton<IBriefingRepository, BriefingRepository>();
        s.AddSingleton<IKeyValueStore, KeyValueStore>();
        s.AddSingleton<ISecretStore>(_ => OperatingSystem.IsWindows() ? new WindowsCredentialStore() : new MemorySecretStore());
        s.AddSingleton<IHardwareProbe, WindowsHardwareProbe>();
        s.AddSingleton<IModelCatalog, ModelCatalog>();
        s.AddSingleton<IModelStore, ModelStore>();
        s.AddSingleton<ILocalEngine, LlamaServerEngine>();
        s.AddSingleton<ISummarizerRouter, SummarizerRouter>();
        s.AddSingleton<BriefingService>();
        s.AddSingleton<IBriefingGenerator, RealBriefingGenerator>();
        s.AddSingleton<AlertEngine>();
        s.AddSingleton<SyncEngine>();
        s.AddSingleton<SyncScheduler>();
        s.AddSingleton<SummaryWorker>();
        s.AddSingleton<ISyncService, RealSyncService>();
    }

    /// <summary>Runs after the UI is up: creates the DB schema and starts schedulers/workers.</summary>
    public static async Task StartBackgroundAsync(IServiceProvider sp, CancellationToken ct)
    {
        await sp.GetRequiredService<IDatabase>().InitializeAsync(ct);
        sp.GetRequiredService<SyncScheduler>(); // timer + catch-up sync on start (ctor-started or via its own Start())
        _ = sp.GetRequiredService<SummaryWorker>();
    }
#else
    private static void AddRealServices(IServiceCollection s, AppPaths paths) =>
        throw new InvalidOperationException("Real services are not compiled in. Define REAL_SERVICES or use design data.");

    public static Task StartBackgroundAsync(IServiceProvider sp, CancellationToken ct) => Task.CompletedTask;
#endif
}
