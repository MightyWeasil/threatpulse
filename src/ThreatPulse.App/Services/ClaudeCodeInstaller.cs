using System.Diagnostics;
using ThreatPulse.Core.Ai;

namespace ThreatPulse.App.Services;

/// <summary>
/// Starts Claude Code's official installer and the sign-in in a VISIBLE PowerShell window, so the user can watch what happens
/// and type their own login. ThreatPulse never touches Claude Code's credential files.
/// </summary>
public sealed class ClaudeCodeInstaller
{
    /// <summary>The documented one-liner for the native Windows installer.</summary>
    public const string InstallCommand = "irm https://claude.ai/install.ps1 | iex";

    private readonly Func<ProcessStartInfo, bool> _start;
    private readonly bool _isWindows;

    /// <param name="start">Test hook: starts the process, returns true on success.</param>
    public ClaudeCodeInstaller(Func<ProcessStartInfo, bool>? start = null, bool? isWindows = null)
    {
        _start = start ?? (psi => Process.Start(psi) is not null);
        _isWindows = isWindows ?? OperatingSystem.IsWindows();
    }

    public bool CanInstall => _isWindows;

    internal static ProcessStartInfo InstallStartInfo() => new("powershell.exe")
    {
        // UseShellExecute=true gives the process its own console window that stays open (-NoExit).
        UseShellExecute = true,
        Arguments = "-NoExit -ExecutionPolicy Bypass -Command \"" + InstallCommand + "; Write-Host ''; Write-Host 'Done. Type: claude   to sign in, then close this window.'\"",
    };

    internal static ProcessStartInfo SignInStartInfo(string claudePath) => new("powershell.exe")
    {
        UseShellExecute = true,
        Arguments = "-NoExit -ExecutionPolicy Bypass -Command \"& '" + claudePath.Replace("'", "''") + "'\"",
    };

    /// <summary>Opens the PowerShell window that installs Claude Code. Returns an error text, or null on success.</summary>
    public string? StartInstall()
    {
        if (!_isWindows) return "The installer window is only available on Windows. Copy the command and run it in your terminal.";
        try { return _start(InstallStartInfo()) ? null : "Could not open PowerShell."; }
        catch (Exception ex) { return "Could not open PowerShell: " + ex.Message; }
    }

    /// <summary>Opens a PowerShell window running `claude` so the user can sign in.</summary>
    public string? StartSignIn(string claudePath)
    {
        if (!_isWindows) return "Run `claude` in your terminal to sign in.";
        try { return _start(SignInStartInfo(claudePath)) ? null : "Could not open PowerShell."; }
        catch (Exception ex) { return "Could not open PowerShell: " + ex.Message; }
    }

    /// <summary>
    /// After an install: look for the program every <paramref name="interval"/> until found or <paramref name="total"/> has passed.
    /// Uses only the cheap detection (never the signed-in check, which costs usage).
    /// </summary>
    public static async Task<ClaudeCodeStatus?> WaitForInstallAsync(Func<CancellationToken, Task<ClaudeCodeStatus>> detect, TimeSpan interval, TimeSpan total,
        CancellationToken ct, Func<TimeSpan, CancellationToken, Task>? delay = null)
    {
        delay ??= (t, c) => Task.Delay(t, c);
        for (var waited = TimeSpan.Zero; waited <= total; waited += interval)
        {
            var s = await detect(ct).ConfigureAwait(false);
            if (s.State != ClaudeCodeState.NotInstalled) return s;
            await delay(interval, ct).ConfigureAwait(false);
        }
        return null;
    }
}
