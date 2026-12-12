using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace ThreatPulse.Core.LocalAi;

/// <summary>For non-Windows platforms and tests.</summary>
public sealed class NeverBusyDetector : IFullscreenDetector
{
    public bool IsBusy() => false;
}

/// <summary>Test helper / manual override.</summary>
public sealed class FuncFullscreenDetector(Func<bool> busy) : IFullscreenDetector
{
    public bool IsBusy() => busy();
}

/// <summary>
/// Busy when Windows says a D3D full-screen app / presentation / "busy" app is running (SHQueryUserNotificationState),
/// or when the foreground window covers its whole monitor (borderless-windowed games, which that API misses).
/// </summary>
public sealed class WindowsFullscreenDetector : IFullscreenDetector
{
    private const int QUNS_BUSY = 2, QUNS_RUNNING_D3D_FULL_SCREEN = 3, QUNS_PRESENTATION_MODE = 4;
    private static readonly string[] ShellClasses = ["Progman", "WorkerW", "Shell_TrayWnd", "Shell_SecondaryTrayWnd", "SysListView32", "NotifyIconOverflowWindow", "XamlExplorerHostIslandWindow"];

    private readonly Func<int?>? _userState;
    private readonly Func<ForegroundInfo?>? _foreground;

    public WindowsFullscreenDetector() { }

    /// <summary>Test hook: replace the two Win32 probes.</summary>
    public WindowsFullscreenDetector(Func<int?> userNotificationState, Func<ForegroundInfo?> foreground)
    {
        _userState = userNotificationState; _foreground = foreground;
    }

    /// <summary>Foreground window facts needed for the "covers the whole monitor" test.</summary>
    public sealed record ForegroundInfo(int ProcessId, string ClassName, (int L, int T, int R, int B) Window, (int L, int T, int R, int B) Monitor, bool IsMinimized);

    public bool IsBusy()
    {
        try
        {
            var state = _userState is not null ? _userState() : (OperatingSystem.IsWindows() ? QueryUserState() : null);
            if (state is QUNS_BUSY or QUNS_RUNNING_D3D_FULL_SCREEN or QUNS_PRESENTATION_MODE) return true;
            var fg = _foreground is not null ? _foreground() : (OperatingSystem.IsWindows() ? QueryForeground() : null);
            return CoversMonitor(fg);
        }
        catch { return false; }
    }

    internal static bool CoversMonitor(ForegroundInfo? fg)
    {
        if (fg is null || fg.IsMinimized || fg.ProcessId == Environment.ProcessId) return false;
        if (ShellClasses.Contains(fg.ClassName, StringComparer.OrdinalIgnoreCase)) return false;
        var (wl, wt, wr, wb) = fg.Window; var (ml, mt, mr, mb) = fg.Monitor;
        if (mr - ml <= 0 || mb - mt <= 0) return false;
        return wl <= ml && wt <= mt && wr >= mr && wb >= mb;
    }

    // ---- Win32 ----
    [SupportedOSPlatform("windows")]
    private static int? QueryUserState() => SHQueryUserNotificationState(out var s) == 0 ? s : null;

    [SupportedOSPlatform("windows")]
    private static ForegroundInfo? QueryForeground()
    {
        var h = GetForegroundWindow();
        if (h == IntPtr.Zero) return null;
        GetWindowThreadProcessId(h, out var pid);
        var sb = new StringBuilder(256);
        GetClassName(h, sb, sb.Capacity);
        if (!GetWindowRect(h, out var r)) return null;
        var mon = MonitorFromWindow(h, 2 /* MONITOR_DEFAULTTONEAREST */);
        var mi = new MONITORINFO { cbSize = Marshal.SizeOf<MONITORINFO>() };
        if (mon == IntPtr.Zero || !GetMonitorInfo(mon, ref mi)) return null;
        return new((int)pid, sb.ToString(), (r.Left, r.Top, r.Right, r.Bottom),
            (mi.rcMonitor.Left, mi.rcMonitor.Top, mi.rcMonitor.Right, mi.rcMonitor.Bottom), IsIconic(h));
    }

    [StructLayout(LayoutKind.Sequential)] private struct RECT { public int Left, Top, Right, Bottom; }
    [StructLayout(LayoutKind.Sequential)] private struct MONITORINFO { public int cbSize; public RECT rcMonitor; public RECT rcWork; public uint dwFlags; }

    [DllImport("shell32.dll")] private static extern int SHQueryUserNotificationState(out int state);
    [DllImport("user32.dll")] private static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetClassName(IntPtr hWnd, StringBuilder text, int max);
    [DllImport("user32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);
    [DllImport("user32.dll")] private static extern IntPtr MonitorFromWindow(IntPtr hWnd, uint flags);
    [DllImport("user32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool GetMonitorInfo(IntPtr hMonitor, ref MONITORINFO info);
    [DllImport("user32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool IsIconic(IntPtr hWnd);
}
