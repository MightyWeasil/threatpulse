using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using ThreatPulse.Core.Ai;
using ThreatPulse.Core.LocalAi;
using ThreatPulse.Core.Models;
using Xunit;
using Xunit.Abstractions;

namespace ThreatPulse.Core.Tests.LocalAi;

public class ExternalLiveTests(ITestOutputHelper output)
{
    [Trait("Category", "Live")]
    [LiveFact]
    public async Task Summarise_through_ExternalEngine_against_a_server_we_started_ourselves()
    {
        var dir = Environment.GetEnvironmentVariable("THREATPULSE_LLAMA_DIR") ?? "/tmp/llama-linux";
        var model = Environment.GetEnvironmentVariable("THREATPULSE_LIVE_MODEL") ?? "/tmp/tp-smoke/models/Qwen3.5-0.8B-Q4_K_M.gguf";
        var l = new TcpListener(IPAddress.Loopback, 0); l.Start(); var port = ((IPEndPoint)l.LocalEndpoint).Port; l.Stop();

        var psi = new ProcessStartInfo(Path.Combine(dir, "llama-server"), $"--model {model} --host 127.0.0.1 --port {port} --ctx-size 4096 --jinja --reasoning off --reasoning-budget 0 --parallel 1 --no-webui")
        { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = dir };
        psi.Environment["LD_LIBRARY_PATH"] = dir;
        using var proc = Process.Start(psi)!;
        proc.OutputDataReceived += (_, _) => { }; proc.ErrorDataReceived += (_, _) => { };
        proc.BeginOutputReadLine(); proc.BeginErrorReadLine();
        try
        {
            var settings = new AppSettings { LocalEngineMode = LocalEngineMode.ExternalUrl, ExternalUrl = $"http://127.0.0.1:{port}/v1", ExternalModel = "whatever" };
            await using var engine = new ExternalEngine(settings);
            var sw = Stopwatch.StartNew();
            Exception? last = null;
            while (sw.Elapsed < TimeSpan.FromSeconds(90))
            {
                try { await engine.EnsureRunningAsync(); last = null; break; } catch (Exception ex) { last = ex; await Task.Delay(500); }
            }
            Assert.Null(last);
            output.WriteLine($"external server reachable after {sw.Elapsed.TotalSeconds:0.0}s, state={engine.State}, model={engine.ModelName}");

            using var http = new HttpClient { Timeout = TimeSpan.FromMinutes(5) };
            var summ = new LocalSummarizer(engine, http);
            sw.Restart();
            var r = await summ.SummarizeCveAsync(new CveRecord
            {
                CveId = "CVE-2025-0001", Severity = Severity.High, Vendors = "acme", Products = "widget",
                Description = "A buffer overflow in Acme Widget before 4.2.1 lets remote attackers execute arbitrary code. Fixed in 4.2.1.",
            });
            output.WriteLine($"summary in {sw.Elapsed.TotalSeconds:0.0}s: {r.Summary} | fixed_version={r.FixedVersion} kb={r.Kb} model={r.Model}");
            Assert.NotEmpty(r.Summary);
            sw.Restart();
            var t = await summ.TestConnectionAsync();
            output.WriteLine($"test connection: {t} in {sw.Elapsed.TotalSeconds:0.0}s");
            Assert.True(t.Ok);
        }
        finally { try { proc.Kill(true); } catch { } }
    }
}
