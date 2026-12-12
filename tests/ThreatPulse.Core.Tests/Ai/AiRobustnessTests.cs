using System.Net;
using System.Text.Json.Nodes;
using ThreatPulse.Core.Ai;
using ThreatPulse.Core.LocalAi;
using ThreatPulse.Core.Tests.LocalAi;
using ThreatPulse.Core.Models;
using Xunit;
using Xunit.Abstractions;

namespace ThreatPulse.Core.Tests.Ai;

public class AiRobustnessTests(ITestOutputHelper output)
{
    private static CveRecord Cve() => new()
    {
        CveId = "CVE-2025-0001", Severity = Severity.High, Vendors = "acme", Products = "widget",
        Description = "A buffer overflow in Acme Widget before 4.2.1 lets remote attackers execute arbitrary code. Fixed in 4.2.1.",
    };

    private static string Ollama(string content, string? thinking = null, string done = "stop")
    {
        var m = new JsonObject { ["role"] = "assistant", ["content"] = content };
        if (thinking is not null) m["thinking"] = thinking;
        return new JsonObject { ["message"] = m, ["done"] = true, ["done_reason"] = done }.ToJsonString();
    }

    private static string OpenAi(string? content, string? reasoningField = null, string? reasoning = null, string finish = "stop")
    {
        var m = new JsonObject { ["role"] = "assistant", ["content"] = content };
        if (reasoning is not null) m[reasoningField ?? "reasoning_content"] = reasoning;
        return new JsonObject { ["choices"] = new JsonArray(new JsonObject { ["message"] = m, ["finish_reason"] = finish }) }.ToJsonString();
    }

    private const string Good = "{\"summary\":\"Acme Widget has an overflow. Attackers can run code. Update to 4.2.1.\",\"fixed_version\":\"4.2.1\",\"kb\":\"\"}";

    private static LocalSummarizer Ollama(StubHandler h, int idle = 2, FakeEngine? e = null) =>
        new(e ?? new FakeEngine { Ollama = true, Name = "qwen-uncensored-iq2:latest" }, new HttpClient(h), null,
            new AppSettings { LocalEngineMode = LocalEngineMode.Ollama, EngineIdleUnloadMinutes = idle });

    [Fact]
    public async Task Ollama_uses_native_chat_with_think_false_schema_options_and_keep_alive()
    {
        var h = new StubHandler((_, _) => StubHandler.Json(Ollama(Good)));
        var r = await Ollama(h, idle: 3).SummarizeCveAsync(Cve());
        Assert.Contains("Update to 4.2.1", r.Summary);
        Assert.Equal("4.2.1", r.FixedVersion);
        var (req, body) = Assert.Single(h.Calls);
        Assert.Equal("/api/chat", req.RequestUri!.AbsolutePath);
        var j = JsonNode.Parse(body!)!;
        Assert.False(j["stream"]!.GetValue<bool>());
        Assert.False(j["think"]!.GetValue<bool>());
        Assert.Equal("object", j["format"]!["type"]!.GetValue<string>());
        Assert.Equal(0.2, j["options"]!["temperature"]!.GetValue<double>(), 3);
        Assert.Equal(300, j["options"]!["num_predict"]!.GetValue<int>());
        Assert.Equal(8192, j["options"]!["num_ctx"]!.GetValue<int>());
        Assert.Equal("3m", j["keep_alive"]!.GetValue<string>());
        Assert.Equal("qwen-uncensored-iq2:latest", j["model"]!.GetValue<string>());
    }

    [Fact]
    public async Task Ollama_empty_content_with_thinking_retries_bigger_then_without_schema()
    {
        var n = 0;
        var h = new StubHandler((_, _) => ++n switch
        {
            1 or 2 => StubHandler.Json(Ollama("", "Okay, let me think about this...", "length")),
            _ => StubHandler.Json(Ollama("{'summary': 'Patched in 4.2.1.',}")),   // single quotes and a trailing comma
        });
        var r = await Ollama(h).SummarizeCveAsync(Cve());
        Assert.Equal("Patched in 4.2.1.", r.Summary);
        Assert.Equal(3, h.Calls.Count);
        var b = h.Calls.Select(c => JsonNode.Parse(c.Body!)!).ToList();
        Assert.True(b[1]["options"]!["num_predict"]!.GetValue<int>() > 300);
        Assert.NotNull(b[1]["format"]);
        Assert.Null(b[2]["format"]);
        Assert.Contains("ONLY a JSON object", b[2]["messages"]![1]!["content"]!.GetValue<string>());
    }

    [Fact]
    public async Task Ollama_only_reasoning_throws_a_named_error_with_details()
    {
        var h = new StubHandler((_, _) => StubHandler.Json(Ollama("", "thinking forever", "length")));
        var ex = await Assert.ThrowsAsync<AiCallException>(() => Ollama(h).SummarizeCveAsync(Cve()));
        Assert.Equal(LocalSummarizer.ThinkingOnlyMessage, ex.Message);
        Assert.Contains("hidden reasoning", ex.Message);
        Assert.Contains("qwen-uncensored-iq2:latest", ex.Details);
        Assert.Contains("Ollama", ex.Details);
        Assert.Contains("thinking forever", ex.Details);
        Assert.Equal(3, h.Calls.Count);
    }

    [Fact]
    public async Task Ollama_empty_without_reasoning_is_reported_as_empty_not_thinking()
    {
        var h = new StubHandler((_, _) => StubHandler.Json(Ollama("")));
        var ex = await Assert.ThrowsAsync<AiCallException>(() => Ollama(h).SummarizeCveAsync(Cve()));
        Assert.Equal(LocalSummarizer.EmptyMessage, ex.Message);
        Assert.Equal(2, h.Calls.Count); // schema, then without schema; a bigger budget would not help
    }

    [Fact]
    public async Task Ollama_that_rejects_think_is_retried_without_it()
    {
        var h = new StubHandler((_, body) => JsonNode.Parse(body!)!["think"] is not null
            ? StubHandler.Json("{\"error\":\"unknown field: think\"}", HttpStatusCode.BadRequest)
            : StubHandler.Json(Ollama(Good)));
        var r = await Ollama(h).SummarizeCveAsync(Cve());
        Assert.Contains("Acme", r.Summary);
        Assert.Equal(2, h.Calls.Count);
        Assert.Null(JsonNode.Parse(h.Calls[1].Body!)!["think"]);
    }

    [Fact]
    public async Task Ollama_missing_model_gives_a_pull_hint_and_http_status()
    {
        var h = new StubHandler((_, _) => StubHandler.Json("{\"error\":\"model 'x' not found\"}", HttpStatusCode.NotFound));
        var ex = await Assert.ThrowsAsync<AiCallException>(() => Ollama(h).SummarizeCveAsync(Cve()));
        Assert.Contains("ollama pull", ex.Message);
        Assert.Equal(404, ex.HttpStatus);
    }

    [Fact]
    public async Task Ollama_think_tags_in_content_are_stripped()
    {
        var h = new StubHandler((_, _) => StubHandler.Json(Ollama("<think>hmm</think>" + Good)));
        var r = await Ollama(h).SummarizeCveAsync(Cve());
        Assert.StartsWith("Acme Widget has an overflow", r.Summary);
    }

    [Fact]
    public async Task Unparseable_json_falls_back_to_plain_text_and_truncated_json_to_the_summary_field()
    {
        var plain = new StubHandler((_, _) => StubHandler.Json(Ollama("Acme Widget has a buffer overflow; update to 4.2.1.")));
        Assert.Equal("Acme Widget has a buffer overflow; update to 4.2.1.", (await Ollama(plain).SummarizeCveAsync(Cve())).Summary);

        var cut = new StubHandler((_, _) => StubHandler.Json(Ollama("{\"summary\": \"Acme Widget can be taken over remotely. Update now.\", \"fixed_ver")));
        Assert.Equal("Acme Widget can be taken over remotely. Update now.", (await Ollama(cut).SummarizeCveAsync(Cve())).Summary);

        var fenced = new StubHandler((_, _) => StubHandler.Json(Ollama("Here you go:\n```json\n{\"summary\": \"Fenced answer.\", \"tags\": [\"malware\",], \"cves\": [], \"vendors\": ['acme']}\n```")));
        var n = await Ollama(fenced).SummarizeNewsAsync(new NewsItem { Url = "https://x.test/a", Title = "t", Source = "s", Snippet = "x" });
        Assert.Equal("Fenced answer.", n.Summary);
        Assert.Equal(["malware"], n.Tags);
        Assert.Equal(["acme"], n.Vendors);

        var text = new StubHandler((_, _) => StubHandler.Json(Ollama("Attackers breached Acme and stole data.")));
        Assert.Equal("Attackers breached Acme and stole data.", (await Ollama(text).SummarizeNewsAsync(new NewsItem { Url = "https://x.test/a", Title = "t", Source = "s", Snippet = "x" })).Summary);
    }

    [Theory]
    [InlineData("{\"a\": 1,}", true)]
    [InlineData("{'a': 'it\\'s', 'b': [1, 2,],}", true)]
    [InlineData("noise {summary: \"x\"} noise", true)]
    [InlineData("no json here", false)]
    public void Json_extraction_is_tolerant(string text, bool found) => Assert.Equal(found, Prompts.ExtractJsonObject(text) is not null);

    [Fact]
    public void Json_extraction_keeps_apostrophes_in_double_quoted_text()
    {
        var o = Prompts.ExtractJsonObject("{\"summary\": \"Don't panic, it's {fine}.\"}")!;
        Assert.Equal("Don't panic, it's {fine}.", o["summary"]!.GetValue<string>());
    }

    // ---- generic OpenAI-compatible path ----

    private static LocalSummarizer External(StubHandler h) =>
        new(new FakeEngine { Name = "lm-model" }, new HttpClient(h), null, new AppSettings { LocalEngineMode = LocalEngineMode.ExternalUrl });

    [Theory]
    [InlineData("reasoning_content")]
    [InlineData("reasoning")]
    public async Task OpenAi_empty_content_with_reasoning_retries_with_more_tokens_and_thinking_off(string field)
    {
        var n = 0;
        var h = new StubHandler((_, _) => ++n == 1
            ? StubHandler.Json(OpenAi("", field, "long hidden thoughts", "length"))
            : StubHandler.Json(OpenAi(Good)));
        var r = await External(h).SummarizeCveAsync(Cve());
        Assert.Contains("Acme", r.Summary);
        Assert.Equal(2, h.Calls.Count);
        var second = JsonNode.Parse(h.Calls[1].Body!)!;
        Assert.True(second["max_tokens"]!.GetValue<int>() > 300);
        Assert.False(second["chat_template_kwargs"]!["enable_thinking"]!.GetValue<bool>());
        Assert.Equal("none", second["reasoning_effort"]!.GetValue<string>());
    }

    [Fact]
    public async Task OpenAi_strips_think_block_from_content_and_names_the_cause_when_still_empty()
    {
        var h = new StubHandler((_, _) => StubHandler.Json(OpenAi("<think>planning</think>" + Good)));
        Assert.Contains("Acme", (await External(h).SummarizeCveAsync(Cve())).Summary);

        var empty = new StubHandler((_, _) => StubHandler.Json(OpenAi("", "reasoning_content", "hmm", "length")));
        var ex = await Assert.ThrowsAsync<AiCallException>(() => External(empty).SummarizeCveAsync(Cve()));
        Assert.Equal(LocalSummarizer.ThinkingOnlyMessage, ex.Message);
        Assert.Equal(200, ex.HttpStatus);
    }

    [Fact]
    public async Task OpenAi_http_error_carries_status_and_raw_text_and_is_logged()
    {
        var h = new StubHandler((_, _) => StubHandler.Json("{\"error\":\"overloaded\"}", HttpStatusCode.ServiceUnavailable));
        var ex = await Assert.ThrowsAsync<AiCallException>(() => External(h).SummarizeCveAsync(Cve()));
        Assert.Equal(503, ex.HttpStatus);
        Assert.Contains("overloaded", ex.Details);
        Assert.Contains("lm-model", ex.Details);
    }

    [Fact]
    public async Task Connection_test_tolerates_an_empty_answer()
    {
        var h = new StubHandler((_, _) => StubHandler.Json(Ollama("", "thinking...", "length")));
        var (ok, _) = await Ollama(h).TestConnectionAsync();
        Assert.True(ok);
        Assert.Single(h.Calls);
    }

    // ---- live ----

    [Trait("Category", "Live")]
    [LiveFact]
    public async Task Live_ollama_thinking_model_summarises_through_ExternalEngine()
    {
        var model = Environment.GetEnvironmentVariable("THREATPULSE_OLLAMA_MODEL") ?? "qwen3:0.6b";
        var url = Environment.GetEnvironmentVariable("THREATPULSE_OLLAMA_URL") ?? "http://127.0.0.1:11434";
        var settings = new AppSettings { LocalEngineMode = LocalEngineMode.Ollama, OllamaUrl = url, OllamaModel = model };
        await using var engine = new ExternalEngine(settings);
        using var http = new HttpClient { Timeout = TimeSpan.FromMinutes(10) };
        var summ = new LocalSummarizer(engine, http, null, settings);
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var r = await summ.SummarizeCveAsync(Cve());
        output.WriteLine($"[{summ.BackendLabel}] CVE summary in {sw.Elapsed.TotalSeconds:0.0}s: {r.Summary} | fixed={r.FixedVersion} model={r.Model}");
        Assert.NotEmpty(r.Summary);
        sw.Restart();
        var n = await summ.SummarizeNewsAsync(new NewsItem { Url = "https://x.test/a", Title = "Acme patches widget RCE", Source = "Example", Snippet = "Acme released 4.2.1 fixing CVE-2025-0001, a remote code execution bug exploited by ransomware crews." });
        output.WriteLine($"news summary in {sw.Elapsed.TotalSeconds:0.0}s: {n.Summary} | tags={string.Join(",", n.Tags)} cves={string.Join(",", n.CveIds)}");
        Assert.NotEmpty(n.Summary);
        sw.Restart();
        var t = await summ.TestConnectionAsync();
        output.WriteLine($"test connection: {t} in {sw.Elapsed.TotalSeconds:0.0}s");
        Assert.True(t.Ok);
    }
}
