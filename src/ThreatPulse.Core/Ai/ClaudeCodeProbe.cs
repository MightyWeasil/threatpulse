using System.Text.RegularExpressions;

namespace ThreatPulse.Core.Ai;

public enum ClaudeCodeState { NotInstalled, Installed, NotSignedIn, Ready }

/// <summary>Result of a Claude Code check. <see cref="Version"/> is the text from `claude --version` (e.g. "2.1.4").</summary>
public sealed record ClaudeCodeStatus(ClaudeCodeState State, string? Path, string? Version, string? Message = null);

/// <summary>
/// Detects the user's Claude Code CLI. <see cref="DetectAsync"/> is free (finds the executable and runs `claude --version`);
/// <see cref="CheckSignedInAsync"/> makes one real request (`claude -p "Reply with OK"`), which counts toward the user's plan,
/// so it must only run when the user asks. Never reads Claude Code's credential files: the CLI does its own auth.
/// </summary>
public sealed partial class ClaudeCodeProbe
{
    private readonly Func<string?> _find;
    private readonly Func<string, IReadOnlyList<string>, TimeSpan, CancellationToken, Task<CommandResult>> _run;

    public ClaudeCodeProbe(Func<string?>? find = null,
        Func<string, IReadOnlyList<string>, TimeSpan, CancellationToken, Task<CommandResult>>? run = null)
    {
        _find = find ?? ClaudeCodeSummarizer.FindClaude;
        _run = run ?? ((exe, args, timeout, ct) => ClaudeCodeSummarizer.RunProcessAsync(exe, args, null, timeout, ct));
    }

    [GeneratedRegex(@"\d+\.\d+(\.\d+)?([-+.][0-9A-Za-z.]+)?")]
    private static partial Regex VersionRegex();

    public async Task<ClaudeCodeStatus> DetectAsync(CancellationToken ct = default)
    {
        var path = _find();
        if (path is null) return new(ClaudeCodeState.NotInstalled, null, null);
        try
        {
            var r = await _run(path, ["--version"], TimeSpan.FromSeconds(15), ct).ConfigureAwait(false);
            if (r.ExitCode != 0)
                return new(ClaudeCodeState.NotInstalled, path, null, "Found claude but `claude --version` failed: " + Short(r.StdErr));
            var v = VersionRegex().Match(r.StdOut) is { Success: true } m ? m.Value : r.StdOut.Trim();
            return new(ClaudeCodeState.Installed, path, v.Length == 0 ? null : v);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex) { return new(ClaudeCodeState.NotInstalled, path, null, "Could not run claude: " + ex.Message); }
    }

    /// <summary>One real request with a 30 s timeout. Only call this when the user pressed Test.</summary>
    public async Task<ClaudeCodeStatus> CheckSignedInAsync(ClaudeCodeStatus installed, CancellationToken ct = default)
    {
        if (installed.Path is null) return installed with { State = ClaudeCodeState.NotInstalled };
        try
        {
            var r = await _run(installed.Path, ["-p", "Reply with OK", "--output-format", "json"], TimeSpan.FromSeconds(30), ct).ConfigureAwait(false);
            var node = Prompts.ExtractJsonObject(r.StdOut);
            var isError = node?["is_error"]?.GetValue<bool>() == true;
            var result = node?["result"]?.ToString() ?? "";
            if (r.ExitCode == 0 && node is not null && !isError)
                return installed with { State = ClaudeCodeState.Ready, Message = null };
            var text = (result.Length > 0 ? result : r.StdErr.Length > 0 ? r.StdErr : r.StdOut);
            return installed with { State = ClaudeCodeState.NotSignedIn, Message = Short(text) };
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (OperationCanceledException) { return installed with { State = ClaudeCodeState.Installed, Message = "The check timed out after 30 seconds." }; }
        catch (Exception ex) { return installed with { State = ClaudeCodeState.Installed, Message = ex.Message }; }
    }

    private static string Short(string s) { s = s.Trim(); return s.Length > 300 ? s[..300] : s; }
}
