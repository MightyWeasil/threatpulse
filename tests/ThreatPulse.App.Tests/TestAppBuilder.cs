using Avalonia;
using Avalonia.Headless;
using ThreatPulse.App;

[assembly: AvaloniaTestApplication(typeof(ThreatPulse.App.Tests.TestAppBuilder))]

namespace ThreatPulse.App.Tests;

public static class TestAppBuilder
{
    public static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<ThreatPulse.App.App>()
            .UseSkia()
            .UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false })
            .WithInterFont();
}
