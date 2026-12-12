using System.Diagnostics;
using System.Text;
using System.Text.Json.Nodes;

namespace ThreatPulse.Core.Ai;

public sealed record CommandResult(int ExitCode, string StdOut, string StdErr);

/// <summary>Uses the user's own installed Claude Code (`claude -p`). Never reads credentials; the CLI handles its own auth.</summary>
public sealed class ClaudeCodeSummarizer : TextModelSummarizer
{
    private readonly Func<IReadOnlyList<string>, string?, TimeSpan, CancellationToken, Task<CommandResult>> _run;
    private readonly string? _executable;
    private readonly AppSettings _settings;
    private bool? _available;

    public TimeSpan RunTimeout { get; set; } = TimeSpan.FromMinutes(3);

    /// <param name="run">Test hook: (args, stdin, timeout, ct) -> result.</param>
    public ClaudeCodeSummarizer(AppSettings settings, string? executable = null,
        Func<IReadOnlyList<string>, string?, TimeSpan, CancellationToken, Task<CommandResult>>? run = null)
    {
        _settings = settings;
        _executable = executable;
        _run = run ?? DefaultRun;
    }

    public override AiProviderKind Kind => AiProviderKind.ClaudeCode;
    public override string DisplayName => "Claude Code";
    protected override string ModelLabel(AiJob job) => "Claude Code";

    public override async Task<bool> IsAvailableAsync(CancellationToken ct = default)
    {
        if (_available is true) return true;
        try
        {
            var r = await _run(["--version"], null, TimeSpan.FromSeconds(10), ct).ConfigureAwait(false);
            _available = r.ExitCode == 0;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch { _available = false; }
        return _available.Value;
    }

    protected override async Task<string> CompleteAsync(ModelRequest request, CancellationToken ct)
    {
        var prompt = request.System + "\n\nDo not use any tools. Reply with the answer text only.\n\n" + WithJsonInstruction(request);
        var r = await _run(["-p", "--output-format", "json"], prompt, RunTimeout, ct).ConfigureAwait(false);
        if (r.ExitCode != 0) throw new InvalidOperationException($"claude exited with {r.ExitCode}: {Short(r.StdErr)}");
        var node = Prompts.ExtractJsonObject(r.StdOut) ?? throw new InvalidOperationException("claude returned no JSON.");
        if (node["is_error"]?.GetValue<bool>() == true) throw new InvalidOperationException("claude reported an error: " + Short(node["result"]?.ToString() ?? ""));
        return node["result"]?.GetValue<string>() ?? throw new InvalidOperationException("claude JSON had no result field.");
    }

    private static string Short(string s) => s.Length > 300 ? s[..300] : s;

    /// <summary>
    /// The `claude` CLI: PATH first, then the standard install folders. ThreatPulse may have started (at sign-in) before
    /// Claude Code was installed, so its PATH can be stale.
    /// </summary>
    public static string? FindClaude()
    {
        if (FindOnPath("claude") is { } onPath) return onPath;
        if (!OperatingSystem.IsWindows()) return null;
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var roaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        string[] candidates =
        [
            Path.Combine(home, ".local", "bin", "claude.exe"),            // native installer (irm https://claude.ai/install.ps1 | iex)
            Path.Combine(local, "Microsoft", "WinGet", "Links", "claude.exe"), // winget install Anthropic.ClaudeCode
            Path.Combine(roaming, "npm", "claude.cmd"),                    // npm install -g @anthropic-ai/claude-code
        ];
        return candidates.FirstOrDefault(File.Exists);
    }

    /// <summary>Find an executable on PATH (also .cmd/.exe on Windows).</summary>
    public static string? FindOnPath(string name)
    {
        var exts = OperatingSystem.IsWindows() ? new[] { ".exe", ".cmd", ".bat", "" } : new[] { "" };
        foreach (var dir in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
            foreach (var e in exts)
            {
                try
                {
                    var p = Path.Combine(dir.Trim('"'), name + e);
                    if (File.Exists(p)) return p;
                }
                catch (ArgumentException) { }
            }
        return null;
    }

    private Task<CommandResult> DefaultRun(IReadOnlyList<string> args, string? stdin, TimeSpan timeout, CancellationToken ct)
    {
        var exe = _executable ?? FindClaude() ?? throw new FileNotFoundException(
            "Claude Code isn't installed. The Claude desktop app doesn't include it: install Claude Code (see Settings), run `claude` once to sign in, then press Test again.");
        return RunProcessAsync(exe, args, stdin, timeout, ct);
    }

    /// <summary>Runs a program hidden, optionally feeding stdin; kills it on timeout/cancel. .cmd shims (npm) are started through cmd.exe.</summary>
    public static async Task<CommandResult> RunProcessAsync(string exe, IReadOnlyList<string> args, string? stdin, TimeSpan timeout, CancellationToken ct)
    {
        var psi = new ProcessStartInfo(exe)
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi) ?? throw new InvalidOperationException("Could not start claude.");
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);
        try
        {
            var outTask = p.StandardOutput.ReadToEndAsync(cts.Token);
            var errTask = p.StandardError.ReadToEndAsync(cts.Token);
            if (stdin is not null) await p.StandardInput.WriteAsync(stdin.AsMemory(), cts.Token).ConfigureAwait(false);
            p.StandardInput.Close();
            await p.WaitForExitAsync(cts.Token).ConfigureAwait(false);
            return new(p.ExitCode, await outTask.ConfigureAwait(false), await errTask.ConfigureAwait(false));
        }
        catch
        {
            try { if (!p.HasExited) p.Kill(true); } catch { }
            throw;
        }
    }
}
