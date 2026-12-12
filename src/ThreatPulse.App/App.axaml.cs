using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;

namespace ThreatPulse.App;

public partial class App : Application
{
    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            desktop.MainWindow = new Window { Title = "ThreatPulse", Width = 1200, Height = 800 };
            desktop.MainWindow.Closed += (_, _) => desktop.Shutdown();
        }
        base.OnFrameworkInitializationCompleted();
    }
}
