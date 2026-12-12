using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Platform.Storage;

namespace ThreatPulse.App.Services;

/// <summary>IShell on top of Avalonia: browser launch, clipboard and main window visibility.</summary>
public sealed class AvaloniaShell : IShell, IFilePicker
{
    public Window? MainWindow { get; set; }

    private Window? Win => MainWindow ??
        (Application.Current?.ApplicationLifetime as IClassicDesktopStyleApplicationLifetime)?.MainWindow;

    public bool IsMainWindowActive => Win is { IsVisible: true, IsActive: true };

    public async Task OpenUrlAsync(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || (uri.Scheme != "https" && uri.Scheme != "http")) return;
        var top = Win is { } w ? TopLevel.GetTopLevel(w) : null;
        if (top?.Launcher is { } launcher) await launcher.LaunchUriAsync(uri);
    }

    public async Task CopyTextAsync(string text)
    {
        var top = Win is { } w ? TopLevel.GetTopLevel(w) : null;
        if (top?.Clipboard is { } cb) await cb.SetTextAsync(text);
    }

    public void ShowMainWindow()
    {
        if (Win is not { } w) return;
        if (!w.IsVisible) w.Show();
        if (w.WindowState == WindowState.Minimized) w.WindowState = WindowState.Normal;
        w.Activate();
    }

    public async Task<string?> PickFileAsync(string title, string filterName, params string[] patterns)
    {
        var top = Win is { } w ? TopLevel.GetTopLevel(w) : null;
        if (top?.StorageProvider is not { CanOpen: true } sp) return null;
        var files = await sp.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = title,
            AllowMultiple = false,
            FileTypeFilter = [new FilePickerFileType(filterName) { Patterns = patterns }, FilePickerFileTypes.All],
        });
        return files.Count > 0 ? files[0].TryGetLocalPath() : null;
    }
}
