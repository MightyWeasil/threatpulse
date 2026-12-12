using System.Text.Json.Nodes;
using ThreatPulse.Core.Ai;
using ThreatPulse.Core.Models;
using ThreatPulse.Core.Secrets;
using Xunit;

namespace ThreatPulse.Core.Tests.Ai;

public class ClaudeSummarizerTests
{
    private static CveRecord Cve() => new() { CveId = "CVE-2025-1111", Description = "Desc" };
    private static string Reply(string text) =>
        new JsonObject { ["content"] = new JsonArray(new JsonObject { ["type"] = "text", ["text"] = text }) }.ToJsonString();

    [Fact]
    public async Task Request_headers_model_and_robust_parse()
    {
        var secrets = new MemorySecretStore(); secrets.Set(SecretNames.ClaudeApiKey, "sk-test");
        var h = new StubHandler((_, _) => StubHandler.Json(Reply("Sure! ```json\n{\"summary\": \"It is bad {really}. Patch.\"}\n``` hope that helps")));
        var settings = new AppSettings { ClaudeSummaryModel = "sum-model", ClaudeBriefingModel = "brief-model" };
        var s = new ClaudeApiSummarizer(new HttpClient(h), settings, secrets);

        Assert.True(await s.IsAvailableAsync());
        var r = await s.SummarizeCveAsync(Cve());
        Assert.Equal("It is bad {really}. Patch.", r.Summary);
        Assert.Equal("sum-model", r.Model);

        var (req, body) = h.Calls[0];
        Assert.Equal("https://api.anthropic.com/v1/messages", req.RequestUri!.ToString());
        Assert.Equal("sk-test", req.Headers.GetValues("x-api-key").Single());
        Assert.Equal("2023-06-01", req.Headers.GetValues("anthropic-version").Single());
        var j = JsonNode.Parse(body!)!;
        Assert.Equal("sum-model", j["model"]!.GetValue<string>());
        Assert.Contains("JSON", j["messages"]![0]!["content"]!.GetValue<string>());
        Assert.Contains("untrusted", j["system"]!.GetValue<string>());

        h = new StubHandler((_, _) => StubHandler.Json(Reply("## Top 5")));
        s = new ClaudeApiSummarizer(new HttpClient(h), settings, secrets);
        await s.WriteBriefingAsync([], [], new DateOnly(2026, 1, 1));
        Assert.Equal("brief-model", JsonNode.Parse(h.Calls[0].Body!)!["model"]!.GetValue<string>());
    }

    [Fact]
    public async Task Unavailable_without_key_and_error_status_throws()
    {
        var secrets = new MemorySecretStore();
        var h = new StubHandler((_, _) => StubHandler.Json("{}", System.Net.HttpStatusCode.Unauthorized));
        var s = new ClaudeApiSummarizer(new HttpClient(h), new AppSettings(), secrets);
        Assert.False(await s.IsAvailableAsync());
        await Assert.ThrowsAsync<InvalidOperationException>(() => s.SummarizeCveAsync(Cve()));
        secrets.Set(SecretNames.ClaudeApiKey, "k");
        await Assert.ThrowsAsync<HttpRequestException>(() => s.SummarizeCveAsync(Cve()));
    }

    [Fact]
    public async Task ClaudeCode_parses_result_field_and_checks_version()
    {
        var calls = new List<(string Args, string? Stdin)>();
        var s = new ClaudeCodeSummarizer(new AppSettings(), "claude", (args, stdin, _, _) =>
        {
            calls.Add((string.Join(' ', args), stdin));
            return Task.FromResult(args[0] == "--version"
                ? new CommandResult(0, "1.0.0", "")
                : new CommandResult(0, "{\"type\":\"result\",\"is_error\":false,\"result\":\"{\\\"summary\\\":\\\"Fine. Patch.\\\"}\"}", ""));
        });
        Assert.True(await s.IsAvailableAsync());
        var r = await s.SummarizeCveAsync(Cve());
        Assert.Equal("Fine. Patch.", r.Summary);
        Assert.Equal("-p --output-format json", calls[1].Args);
        Assert.Contains("<data>", calls[1].Stdin);

        var bad = new ClaudeCodeSummarizer(new AppSettings(), "claude", (_, _, _, _) => Task.FromResult(new CommandResult(1, "", "nope")));
        Assert.False(await bad.IsAvailableAsync());
        await Assert.ThrowsAsync<InvalidOperationException>(() => bad.SummarizeCveAsync(Cve()));
    }
}
