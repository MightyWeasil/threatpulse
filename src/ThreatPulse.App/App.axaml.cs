using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Platform;
using Avalonia.Threading;
using Microsoft.Extensions.DependencyInjection;
using ThreatPulse.App.Services;
using ThreatPulse.App.ViewModels;
using ThreatPulse.App.Views;
using ThreatPulse.Core;
using ThreatPulse.Core.Models;

namespace ThreatPulse.App;

public partial class App : Application
{
    private IServiceProvider? _services;
    private MainWindow? _main;
    private TrayIcon? _tray;
    private NativeMenuItem? _pauseItem;
    private readonly CancellationTokenSource _shutdown = new();

    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        // Under the headless test platform there is no desktop lifetime: tests build their own windows.
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            var args = desktop.Args ?? [];
            var paths = new AppPaths();
            var settings = AppSettings.Load(paths.SettingsPath);
            var sp = _services = AppHost.Build(paths, settings);
            var settingsService = sp.GetRequiredService<SettingsService>();
            settingsService.ApplyTheme();

            _main = new MainWindow { DataContext = sp.GetRequiredService<MainWindowViewModel>() };
            _main.UsePlacement(sp.GetRequiredService<WindowPlacement>());
            var shell = sp.GetRequiredService<AvaloniaShell>();
            shell.MainWindow = _main;
            var controller = sp.GetRequiredService<AppController>();
            controller.ShowWindowRequested += shell.ShowMainWindow;
            _main.HiddenToTray += (_, _) => ShowTrayNotice(sp, paths);

            SetupTray(desktop, sp, controller, shell);
            Program.Instance?.Listen(() => controller.ShowWindow());
            desktop.Exit += (_, _) => _shutdown.Cancel();

            var background = args.Contains("--background");
            if (!settings.FirstRunComplete)
            {
                var vm = sp.GetRequiredService<FirstRunViewModel>();
                var first = new FirstRunWindow { DataContext = vm };
                vm.Completed += (_, _) =>
                {
                    first.Close();
                    StartMain(sp, shell, background: false);
                    if (vm.OpenSettingsSection is { } section)
                    {
                        sp.GetRequiredService<SettingsViewModel>().SelectSection(section);
                        controller.OpenSettings();
                    }
                };
                first.Closed += (_, _) =>
                {
                    // Closing the welcome window without choosing still lets the app run with defaults.
                    if (!settings.FirstRunComplete) { settings.FirstRunComplete = true; settingsService.Save(); StartMain(sp, shell, false); }
                };
                first.Show();
            }
            else StartMain(sp, shell, background);

            _ = AppHost.StartBackgroundAsync(sp, _shutdown.Token);
        }
        base.OnFrameworkInitializationCompleted();
    }

    private bool _mainStarted;
    private void StartMain(IServiceProvider sp, AvaloniaShell shell, bool background)
    {
        if (_mainStarted || _main is null) return;
        _mainStarted = true;
        if (!background) _main.Show();
        _ = ((MainWindowViewModel)_main.DataContext!).ActivateAsync();
    }

    private void SetupTray(IClassicDesktopStyleApplicationLifetime desktop, IServiceProvider sp, AppController controller, AvaloniaShell shell)
    {
        var vm = sp.GetRequiredService<MainWindowViewModel>();
        var menu = new NativeMenu();
        var open = new NativeMenuItem("Open ThreatPulse");
        open.Click += (_, _) => shell.ShowMainWindow();
        var refresh = new NativeMenuItem("Refresh now");
        refresh.Click += (_, _) => controller.Refresh();
        var report = new NativeMenuItem("Report a bug...");
        report.Click += (_, _) => controller.ReportBug();
        _pauseItem = new NativeMenuItem("Pause alerts for 1 hour");
        _pauseItem.Click += (_, _) => controller.PauseAlerts(controller.AlertsPaused ? null : TimeSpan.FromHours(1));
        var quit = new NativeMenuItem("Quit");
        quit.Click += (_, _) =>
        {
            if (_main is not null) _main.AllowClose = true;
            _tray!.IsVisible = false;
            desktop.Shutdown();
        };
        menu.Items.Add(open); menu.Items.Add(refresh); menu.Items.Add(_pauseItem); menu.Items.Add(report);
        menu.Items.Add(new NativeMenuItemSeparator()); menu.Items.Add(quit);

        _tray = new TrayIcon
        {
            Icon = new WindowIcon(AssetLoader.Open(new Uri("avares://ThreatPulse/Assets/threatpulse.ico"))),
            ToolTipText = vm.TrayTooltip,
            Menu = menu,
            IsVisible = true,
        };
        _tray.Clicked += (_, _) => shell.ShowMainWindow();
        vm.PropertyChanged += (_, e) => { if (e.PropertyName == nameof(MainWindowViewModel.TrayTooltip)) _tray.ToolTipText = vm.TrayTooltip; };
        controller.PauseChanged += () => _pauseItem.Header = controller.AlertsPaused ? "Resume alerts" : "Pause alerts for 1 hour";
        TrayIcon.SetIcons(this, [_tray]);
    }

    private static void ShowTrayNotice(IServiceProvider sp, AppPaths paths)
    {
        var marker = Path.Combine(paths.Root, ".tray-notice-shown");
        if (File.Exists(marker)) return;
        try { File.WriteAllText(marker, DateTime.UtcNow.ToString("O")); } catch (IOException) { }
        var notice = new Alert(AlertKind.DailyBriefing,
            "ThreatPulse is still running",
            "It lives in the system tray and keeps watching for new threats. Use the tray icon to open or quit.");
        var notifier = sp.GetRequiredService<INotifier>();
        if (notifier is CompositeNotifier composite) composite.ShowInfo(notice); // no bell entry, no sound
        else notifier.Show(notice);
    }
}
