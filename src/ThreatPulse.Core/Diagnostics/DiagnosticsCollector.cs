using System.Text;
using ThreatPulse.Core.Ai;
using ThreatPulse.Core.LocalAi;

namespace ThreatPulse.Core.Diagnostics;

/// <summary>What the collector needs from the running app (all plain data, so it can be tested).</summary>
public sealed record DiagnosticsInput(
    string AppVersion,
    string WindowsVersion,
    AppSettings Settings,
    HardwareInfo? Hardware = null,
    ModelInfo? ActiveModel = null,
    /// <summary>Failed sources of the last sync ("Source: message"), or the last sync error text. Null/empty = none.</summary>
    IReadOnlyList<string>? LastSyncErrors = null,
    DateTimeOffset? LastSync = null,
    string? LogsDirectory = null);

/// <summary>The redacted report: <see cref="Summary"/> (short, goes into the GitHub issue body), <see cref="LogExcerpt"/> and <see cref="Full"/> (both; the file / email attachment).</summary>
public sealed record DiagnosticsReport(string Summary, string LogExcerpt, string Full);

/// <summary>Builds the diagnostic text for a bug report. Everything passes through <see cref="Redactor"/>.</summary>
public sealed class DiagnosticsCollector(Redactor redactor, TimeProvider? time = null, int logLines = 200)
{
    private readonly TimeProvider _time = time ?? TimeProvider.System;

    public DiagnosticsReport Collect(DiagnosticsInput i)
    {
        var s = i.Settings;
        var sb = new StringBuilder();
        sb.AppendLine($"ThreatPulse: {i.AppVersion}");
        sb.AppendLine($"Windows: {i.WindowsVersion}");
        if (i.Hardware is { } hw)
        {
            var gpu = hw.Gpus.Count == 0 ? "none detected" : string.Join("; ", hw.Gpus.Select(g => g.DedicatedVramBytes > 0 ? $"{g.Name} ({Gb(g.DedicatedVramBytes)})" : g.Name));
            sb.AppendLine($"RAM: {Gb(hw.TotalRamBytes)}");
            sb.AppendLine($"GPU: {gpu}");
        }
        sb.AppendLine($"Local AI mode: {s.LocalEngineMode}" + LocalDetail(s, i.ActiveModel));
        sb.AppendLine($"Use GPU for local AI: {(s.UseGpuForLocalAi ? "yes" : "no")}; idle unload: {s.EngineIdleUnloadMinutes} min; pause while gaming: {(s.PauseAiWhileGaming ? "yes" : "no")}");
        sb.AppendLine("AI routing: " + string.Join(", ", Enum.GetValues<AiJob>().Select(j => $"{j}={s.AiRouting.GetValueOrDefault(j, AiProviderKind.Local)}")));
        sb.AppendLine("Last sync: " + (i.LastSync is { } t ? t.ToLocalTime().ToString("yyyy-MM-dd HH:mm") : "never"));
        if (i.LastSyncErrors is { Count: > 0 } errs)
        {
            sb.AppendLine("Feeds that failed in the last sync:");
            foreach (var e in errs.Take(20)) sb.AppendLine("  - " + Trim(e, 300));
        }
        else sb.AppendLine("Feeds that failed in the last sync: none");
        var summary = redactor.Redact(sb.ToString().TrimEnd());

        var logs = new StringBuilder();
        if (!string.IsNullOrEmpty(i.LogsDirectory) && Directory.Exists(i.LogsDirectory))
        {
            var today = Path.Combine(i.LogsDirectory, $"threatpulse-{_time.GetLocalNow():yyyyMMdd}.log");
            AppendLog(logs, "threatpulse log (today)", today);
            AppendLog(logs, "llama-server.log", Path.Combine(i.LogsDirectory, "llama-server.log"));
        }
        var excerpt = redactor.Redact(logs.ToString().TrimEnd());
        var full = summary + (excerpt.Length > 0 ? "\n\n" + excerpt : "") + "\n";
        return new DiagnosticsReport(summary, excerpt, full);
    }

    private static string LocalDetail(AppSettings s, ModelInfo? active) => s.LocalEngineMode switch
    {
        LocalEngineMode.Bundled => active is null ? ", no model installed" : $", model {active.DisplayName} ({active.Id})",
        LocalEngineMode.Ollama => $", Ollama model {s.OllamaModel ?? "(none)"}",
        LocalEngineMode.OwnLlamaCpp => $", model file {(string.IsNullOrEmpty(s.OwnModelPath) ? "(none)" : Path.GetFileName(s.OwnModelPath))}",
        _ => $", server model {s.ExternalModel ?? "(none)"}",
    };

    private void AppendLog(StringBuilder sb, string title, string path)
    {
        if (!File.Exists(path)) return;
        if (sb.Length > 0) sb.AppendLine();
        sb.AppendLine($"===== {title} (last {logLines} lines) =====");
        foreach (var line in TailLines(path, logLines)) sb.AppendLine(Trim(line, 600));
    }

    /// <summary>Last <paramref name="count"/> lines; opens with sharing so the live log can be read while it is written.</summary>
    public static IReadOnlyList<string> TailLines(string path, int count)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            // Read at most the last 1 MB: enough for 200 lines, and a huge log never loads whole.
            const int max = 1 << 20;
            if (fs.Length > max) fs.Seek(-max, SeekOrigin.End);
            using var r = new StreamReader(fs, Encoding.UTF8);
            var q = new Queue<string>(count + 1);
            string? line;
            while ((line = r.ReadLine()) is not null) { q.Enqueue(line); if (q.Count > count) q.Dequeue(); }
            return [.. q];
        }
        catch (IOException) { return [$"(could not read {Path.GetFileName(path)})"]; }
        catch (UnauthorizedAccessException) { return [$"(could not read {Path.GetFileName(path)})"]; }
    }

    private static string Gb(long bytes) => $"{bytes / (1024.0 * 1024 * 1024):0.#} GB";
    private static string Trim(string s, int max) => s.Length <= max ? s : s[..max] + "…";
}
