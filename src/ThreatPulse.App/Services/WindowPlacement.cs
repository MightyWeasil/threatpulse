using System.Text.Json;
using Avalonia;
using Avalonia.Controls;

namespace ThreatPulse.App.Services;

/// <summary>Remembers the main window's size/position/maximised state in window.json.</summary>
public sealed class WindowPlacement
{
    private sealed record State(double Width, double Height, int X, int Y, bool Maximized);
    private readonly string _file;
    public WindowPlacement(string root) => _file = Path.Combine(root, "window.json");

    public void Restore(Window w)
    {
        try
        {
            if (!File.Exists(_file)) return;
            var s = JsonSerializer.Deserialize<State>(File.ReadAllText(_file));
            if (s is null || s.Width < w.MinWidth || s.Height < w.MinHeight) return;
            w.Width = s.Width; w.Height = s.Height;
            if (w.Screens.All.Any(sc => sc.WorkingArea.Contains(new PixelPoint(s.X + 40, s.Y + 40))))
            {
                w.WindowStartupLocation = WindowStartupLocation.Manual;
                w.Position = new PixelPoint(s.X, s.Y);
            }
            if (s.Maximized) w.WindowState = WindowState.Maximized;
        }
        catch (Exception) { /* ignore corrupt file */ }
    }

    public void Save(Window w)
    {
        try
        {
            var max = w.WindowState == WindowState.Maximized;
            if (w.WindowState == WindowState.Minimized) return;
            var old = File.Exists(_file) ? JsonSerializer.Deserialize<State>(File.ReadAllText(_file)) : null;
            var st = max && old is not null
                ? old with { Maximized = true }
                : new State(w.Width, w.Height, w.Position.X, w.Position.Y, max);
            File.WriteAllText(_file, JsonSerializer.Serialize(st));
        }
        catch (Exception) { }
    }
}
