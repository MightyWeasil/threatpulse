using Avalonia;
using ThreatPulse.App.Services;
using Velopack;

namespace ThreatPulse.App;

internal static class Program
{
    internal static SingleInstance? Instance { get; private set; }

    [STAThread]
    public static void Main(string[] args)
    {
        // Must run first: handles Velopack install/update/uninstall hooks, then returns for a normal launch.
        VelopackApp.Build()
            .OnBeforeUninstallFastCallback(_ =>
            {
                // Remove the "Start with Windows" entry so nothing points at a deleted exe.
                new StartupRegistration().SetEnabled(false);
            })
            .Run();

        // Second launch: signal the running instance to show its window, then exit.
        using var instance = SingleInstance.Acquire();
        if (!instance.IsFirst) return;
        Instance = instance;
        BuildAvaloniaApp().StartWithClassicDesktopLifetime(args, Avalonia.Controls.ShutdownMode.OnExplicitShutdown);
    }

    public static AppBuilder BuildAvaloniaApp()
    {
        var b = AppBuilder.Configure<App>()
            .UsePlatformDetect()
            .WithInterFont()
            .LogToTrace();
        // Diagnostics for "FPS drops while ThreatPulse is open" (BACKLOG item 0, suspect 3): set THREATPULSE_SOFTWARE_RENDER=1
        // to draw the window on the CPU instead of the GPU compositor and compare frame rates.
        if (Environment.GetEnvironmentVariable("THREATPULSE_SOFTWARE_RENDER") == "1")
            b = b.With(new Win32PlatformOptions { RenderingMode = [Win32RenderingMode.Software] });
        return b;
    }
}
