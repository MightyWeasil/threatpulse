using System.Globalization;
using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using ThreatPulse.Core.Models;

namespace ThreatPulse.Core.Feeds;

public sealed class MsrcClient : IMsrcClient
{
    public const string UpdatesUrl = "https://api.msrc.microsoft.com/cvrf/v3.0/updates";
    private const int MaxFixesPerCve = 100;

    private readonly HttpClient _http;
    private readonly ILogger _log;
    private readonly TimeProvider _time;

    public MsrcClient(HttpClient http, ILogger<MsrcClient>? logger = null, TimeProvider? time = null)
    {
        _http = http;
        _log = (ILogger?)logger ?? NullLogger.Instance;
        _time = time ?? TimeProvider.System;
    }

    public async Task<IReadOnlyList<MsrcCveFixes>> GetFixesAsync(CancellationToken ct = default)
    {
        var updates = await GetStringAsync(UpdatesUrl, ct).ConfigureAwait(false);
        var docs = SelectDocuments(updates, _time.GetUtcNow(), 2);
        var merged = new Dictionary<string, (DateTimeOffset Released, List<FixedVersion> Fixes)>(StringComparer.OrdinalIgnoreCase);
        foreach (var (id, url, released) in docs)
        {
            // Documents are ~20 MB: stream into the parser rather than building a string first.
            using var req = FeedHttp.Get(url);
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            using var resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            resp.EnsureSuccessStatusCode();
            await using var stream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: ct).ConfigureAwait(false);
            foreach (var f in ParseDocument(doc.RootElement, released))
            {
                if (!merged.TryGetValue(f.CveId, out var cur)) merged[f.CveId] = (f.Released, [.. f.Fixes]);
                else
                {
                    foreach (var x in f.Fixes) if (!cur.Fixes.Contains(x) && cur.Fixes.Count < MaxFixesPerCve) cur.Fixes.Add(x);
                    merged[f.CveId] = (cur.Released < f.Released ? cur.Released : f.Released, cur.Fixes);
                }
            }
            _log.LogDebug("MSRC document {Id} parsed", id);
        }
        return merged.Select(kv => new MsrcCveFixes(kv.Key, kv.Value.Released, kv.Value.Fixes)).ToList();
    }

    private async Task<string> GetStringAsync(string url, CancellationToken ct)
    {
        using var req = FeedHttp.Get(url);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        return await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Picks the newest <paramref name="count"/> regular monthly security update documents released on or before <paramref name="now"/>.
    /// ("Early" documents and Mariner/Azure Linux release notes are ignored; the ID format varies: "2026-Dec" or "Dec-2026".)
    /// </summary>
    public static List<(string Id, string Url, DateTimeOffset Released)> SelectDocuments(string updatesJson, DateTimeOffset now, int count)
    {
        using var doc = JsonDocument.Parse(updatesJson);
        var list = new List<(string, string, DateTimeOffset)>();
        foreach (var u in doc.RootElement.Arr("value"))
        {
            var title = u.Str("DocumentTitle") ?? "";
            var url = u.Str("CvrfUrl");
            var id = u.Str("ID");
            if (url is null || id is null) continue;
            if (!title.Contains("Security Update", StringComparison.OrdinalIgnoreCase) || title.Contains("Early", StringComparison.OrdinalIgnoreCase)) continue;
            if (FeedHttp.Date(u.Str("InitialReleaseDate")) is not { } released || released > now) continue;
            list.Add((id, url, released));
        }
        return list.OrderByDescending(x => x.Item3).Take(count).ToList();
    }

    public static List<MsrcCveFixes> ParseDocument(string json, DateTimeOffset released)
    {
        using var doc = JsonDocument.Parse(json);
        return ParseDocument(doc.RootElement, released);
    }

    /// <summary>
    /// Remediations of Type 2 (Vendor Fix): Description = KB number (Windows/Office) or "Release Notes" (Edge etc., then FixedBuild is used),
    /// ProductID[] -> ProductTree.FullProductName. Azure Linux / Mariner entries are skipped (not Microsoft-installable KBs).
    /// </summary>
    public static List<MsrcCveFixes> ParseDocument(JsonElement root, DateTimeOffset released)
    {
        var products = new Dictionary<string, string>(StringComparer.Ordinal);
        if (root.Obj("ProductTree") is { } tree)
            foreach (var p in tree.Arr("FullProductName"))
                if (p.Str("ProductID") is { } pid && p.Str("Value") is { } name) products[pid] = name;

        var result = new List<MsrcCveFixes>();
        foreach (var v in root.Arr("Vulnerability"))
        {
            var cve = v.Str("CVE");
            if (string.IsNullOrWhiteSpace(cve)) continue;
            var fixes = new List<FixedVersion>();
            foreach (var r in v.Arr("Remediations"))
            {
                if (r.TryGetProperty("Type", out var t) && t.ValueKind == JsonValueKind.Number ? t.GetInt32() != 2 : true) continue;
                var desc = r.Obj("Description")?.Str("Value")?.Trim();
                var kb = desc is { Length: > 0 } && desc.All(char.IsDigit) ? "KB" + desc : null;
                var build = r.Str("FixedBuild");
                if (string.IsNullOrWhiteSpace(build)) build = null;
                if (kb is null && build is null) continue;
                foreach (var pidEl in r.Arr("ProductID"))
                {
                    if (pidEl.GetString() is not { } pid || !products.TryGetValue(pid, out var name)) continue;
                    if (name.Contains("Azure Linux", StringComparison.OrdinalIgnoreCase) || name.Contains("Mariner", StringComparison.OrdinalIgnoreCase)) continue;
                    if (kb is null && build is null) continue;
                    var fv = new FixedVersion("Microsoft", name, build, kb);
                    if (fixes.Count < MaxFixesPerCve && !fixes.Contains(fv)) fixes.Add(fv);
                }
            }
            if (fixes.Count > 0) result.Add(new MsrcCveFixes(cve.Trim().ToUpperInvariant(), released, fixes));
        }
        return result;
    }
}
