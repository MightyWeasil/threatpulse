using System.Text.Json.Nodes;

namespace ThreatPulse.Core.LocalAi;

public sealed record OllamaModel(string Name, long SizeBytes);

/// <summary>Talks to a user's Ollama (default http://127.0.0.1:11434).</summary>
public sealed class OllamaClient(HttpClient http)
{
    public const string DefaultUrl = "http://127.0.0.1:11434";

    private static Uri Root(string? baseUrl)
    {
        var t = string.IsNullOrWhiteSpace(baseUrl) ? DefaultUrl : baseUrl.Trim();
        if (!t.EndsWith('/')) t += "/";
        if (t.EndsWith("/v1/", StringComparison.OrdinalIgnoreCase)) t = t[..^3];
        return new Uri(t);
    }

    /// <summary>GET /api/tags. Throws HttpRequestException if Ollama is not reachable.</summary>
    public async Task<IReadOnlyList<OllamaModel>> ListModelsAsync(string? baseUrl = null, CancellationToken ct = default)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(5));
        using var resp = await http.GetAsync(new Uri(Root(baseUrl), "api/tags"), cts.Token).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        var node = JsonNode.Parse(await resp.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false));
        var list = new List<OllamaModel>();
        if (node?["models"] is JsonArray arr)
            foreach (var m in arr)
            {
                var name = m?["name"]?.GetValue<string>() ?? m?["model"]?.GetValue<string>();
                if (string.IsNullOrWhiteSpace(name)) continue;
                var size = m?["size"] is JsonValue v && v.TryGetValue<long>(out var l) ? l : 0;
                list.Add(new(name, size));
            }
        return list;
    }

    public async Task<bool> IsRunningAsync(string? baseUrl = null, CancellationToken ct = default)
    {
        try { await ListModelsAsync(baseUrl, ct).ConfigureAwait(false); return true; }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch { return false; }
    }

    /// <summary>Ask Ollama to drop the model from memory now (keep_alive 0). Best effort.</summary>
    public async Task UnloadAsync(string? baseUrl, string model, CancellationToken ct = default)
    {
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(5));
            var body = new JsonObject { ["model"] = model, ["keep_alive"] = 0 };
            using var content = new StringContent(body.ToJsonString(), System.Text.Encoding.UTF8, "application/json");
            using var resp = await http.PostAsync(new Uri(Root(baseUrl), "api/generate"), content, cts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch { }
    }
}
