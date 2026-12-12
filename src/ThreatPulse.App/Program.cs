using Avalonia;
using ThreatPulse.App.Services;

namespace ThreatPulse.App;

internal static class Program
{
    internal static SingleInstance? Instance { get; private set; }

    [STAThread]
    public static void Main(string[] args)
    {
        // Second launch: signal the running instance to show its window, then exit.
        using var instance = SingleInstance.Acquire();
        if (!instance.IsFirst) return;
        Instance = instance;
        BuildAvaloniaApp().StartWithClassicDesktopLifetime(args, Avalonia.Controls.ShutdownMode.OnExplicitShutdown);
    }

    public static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<App>()
            .UsePlatformDetect()
            .WithInterFont()
            .LogToTrace();
}
