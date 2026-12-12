using System.Globalization;
using System.Net;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using ThreatPulse.Core.Models;

namespace ThreatPulse.Core.Feeds;

public sealed class NvdClient : INvdClient
{
    public const string BaseUrl = "https://services.nvd.nist.gov/rest/json/cves/2.0";
    public const int PageSize = 2000;
    public const int MaxTries = 4;
    private static readonly TimeSpan MaxWindow = TimeSpan.FromDays(119);

    private readonly HttpClient _http;
    private readonly Func<string?> _apiKey;
    private readonly ILogger _log;
    private readonly Func<TimeSpan, CancellationToken, Task> _delay;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private bool _requestedBefore;

    /// <param name="delay">Injectable pause (tests pass a no-op). Defaults to Task.Delay.</param>
    public NvdClient(HttpClient http, Func<string?> apiKey, ILogger<NvdClient>? logger = null,
        Func<TimeSpan, CancellationToken, Task>? delay = null)
    {
        _http = http;
        _apiKey = apiKey;
        _log = (ILogger?)logger ?? NullLogger.Instance;
        _delay = delay ?? ((t, ct) => Task.Delay(t, ct));
    }

    public async Task<IReadOnlyList<CveRecord>> GetModifiedAsync(DateTimeOffset start, DateTimeOffset end, CancellationToken ct = default)
    {
        var result = new Dictionary<string, CveRecord>(StringComparer.OrdinalIgnoreCase);
        var from = start.ToUniversalTime();
        end = end.ToUniversalTime();
        while (from < end)
        {
            var to = from + MaxWindow < end ? from + MaxWindow : end;
            var index = 0;
            while (true)
            {
                var url = $"{BaseUrl}?lastModStartDate={Uri.EscapeDataString(Fmt(from))}&lastModEndDate={Uri.EscapeDataString(Fmt(to))}" +
                          $"&startIndex={index}&resultsPerPage={PageSize}";
                var json = await GetWithRetryAsync(url, ct).ConfigureAwait(false);
                var (records, total, count) = ParsePage(json);
                foreach (var r in records) result[r.CveId] = r;
                index += count == 0 ? PageSize : Math.Max(count, 1);
                if (count == 0 || index >= total) break;
            }
            from = to;
        }
        return result.Values.ToList();
    }

    private static string Fmt(DateTimeOffset d) => d.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'+00:00'", CultureInfo.InvariantCulture);

    private async Task<string> GetWithRetryAsync(string url, CancellationToken ct)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            for (var attempt = 1; ; attempt++)
            {
                var key = _apiKey();
                var hasKey = !string.IsNullOrWhiteSpace(key);
                if (_requestedBefore)
                    await _delay(TimeSpan.FromSeconds(hasKey ? 0.6 : 6), ct).ConfigureAwait(false);
                _requestedBefore = true;

                using var req = FeedHttp.Get(url);
                if (hasKey) req.Headers.TryAddWithoutValidation("apiKey", key);
                using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
                if (resp.IsSuccessStatusCode)
                    return await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);

                var retryable = resp.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.TooManyRequests || (int)resp.StatusCode >= 500;
                if (!retryable || attempt >= MaxTries)
                    throw new HttpRequestException($"NVD returned {(int)resp.StatusCode} {resp.ReasonPhrase}", null, resp.StatusCode);

                var wait = TimeSpan.FromSeconds(Math.Pow(2, attempt) * 5); // 10 s, 20 s, 40 s
                if (resp.Headers.RetryAfter?.Delta is { } ra && ra > wait) wait = ra;
                _log.LogWarning("NVD {Status}; retry {Attempt}/{Max} in {Wait}", (int)resp.StatusCode, attempt, MaxTries, wait);
                await _delay(wait, ct).ConfigureAwait(false);
            }
        }
        finally { _gate.Release(); }
    }

    /// <summary>Parses one NVD 2.0 response page. Returns (records, totalResults, vulnerabilities on this page).</summary>
    public static (List<CveRecord> Records, int Total, int Count) ParsePage(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        var total = (int)(root.Num("totalResults") ?? 0);
        var list = new List<CveRecord>();
        var count = 0;
        foreach (var v in root.Arr("vulnerabilities"))
        {
            count++;
            if (v.Obj("cve") is { } cve && Map(cve) is { } rec) list.Add(rec);
        }
        return (list, total, count);
    }

    private static CveRecord? Map(JsonElement cve)
    {
        var id = cve.Str("id");
        if (string.IsNullOrEmpty(id)) return null;
        var status = cve.Str("vulnStatus");
        if (string.Equals(status, "Rejected", StringComparison.OrdinalIgnoreCase)) return null;

        var published = FeedHttp.Date(cve.Str("published"));
        var modified = FeedHttp.Date(cve.Str("lastModified")) ?? published;
        var rec = new CveRecord
        {
            CveId = id.ToUpperInvariant(),
            Published = published ?? modified ?? DateTimeOffset.UtcNow,
            LastModified = modified ?? published ?? DateTimeOffset.UtcNow,
        };

        string? desc = null;
        foreach (var d in cve.Arr("descriptions"))
        {
            var lang = d.Str("lang") ?? "";
            if (lang.StartsWith("en", StringComparison.OrdinalIgnoreCase)) { desc = d.Str("value"); break; }
        }
        rec.Description = desc?.Trim() ?? "";

        if (PickMetric(cve) is { } m)
        {
            rec.CvssScore = m.Score;
            rec.CvssVector = m.Vector;
            rec.Severity = SeverityExtensions.FromCvss(m.Score);
        }

        rec.Cwe = PickCwe(cve);

        var vendors = new List<string>();
        var products = new List<string>();
        var fixes = new List<FixedVersion>();
        foreach (var cfg in cve.Arr("configurations"))
            foreach (var node in cfg.Arr("nodes"))
                foreach (var match in node.Arr("cpeMatch"))
                    if (ParseCpe(match.Str("criteria")) is { } vp)
                    {
                        if (!vendors.Contains(vp.Vendor)) vendors.Add(vp.Vendor);
                        if (!products.Contains(vp.Product)) products.Add(vp.Product);
                        if (fixes.Count < 50 && match.TryGetProperty("vulnerable", out var vuln) && vuln.ValueKind == JsonValueKind.True)
                        {
                            var excl = match.Str("versionEndExcluding");
                            var incl = match.Str("versionEndIncluding");
                            FixedVersion? fv = !string.IsNullOrWhiteSpace(excl) ? new FixedVersion(vp.Vendor, vp.Product, excl.Trim())
                                : !string.IsNullOrWhiteSpace(incl) ? new FixedVersion(vp.Vendor, vp.Product, null, null, RecommendedActions.UpToNote(incl.Trim()))
                                : null;
                            if (fv is not null && !fixes.Contains(fv)) fixes.Add(fv);
                        }
                    }
        // A product with an explicit fixed version does not also need an "up to X" note.
        fixes.RemoveAll(f => f.FixedIn is null && fixes.Any(o => o.FixedIn is not null && o.Product == f.Product && o.Vendor == f.Vendor));
        rec.FixedVersions = fixes;
        RecommendedActions.Apply(rec, ActionSources.Nvd);
        rec.Vendors = string.Join(',', vendors);
        rec.Products = string.Join(',', products);

        rec.References = string.Join('\n', cve.Arr("references").Select(r => r.Str("url")).Where(u => !string.IsNullOrEmpty(u)).Distinct()!);
        return rec;
    }

    private static (double Score, string? Vector)? PickMetric(JsonElement cve)
    {
        var metrics = cve.Obj("metrics");
        if (metrics is null) return null;
        foreach (var key in new[] { "cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2" })
        {
            var entries = metrics.Value.Arr(key).ToList();
            if (entries.Count == 0) continue;
            var chosen = entries.FirstOrDefault(e => string.Equals(e.Str("type"), "Primary", StringComparison.OrdinalIgnoreCase));
            if (chosen.ValueKind != JsonValueKind.Object) chosen = entries[0];
            if (chosen.Obj("cvssData") is { } data && data.Num("baseScore") is { } score)
                return (score, data.Str("vectorString"));
        }
        return null;
    }

    private static string? PickCwe(JsonElement cve)
    {
        var weaknesses = cve.Arr("weaknesses").ToList();
        foreach (var primaryOnly in new[] { true, false })
            foreach (var w in weaknesses)
            {
                if (primaryOnly && !string.Equals(w.Str("type"), "Primary", StringComparison.OrdinalIgnoreCase)) continue;
                foreach (var d in w.Arr("description"))
                    if (d.Str("value") is { } v && v.StartsWith("CWE-", StringComparison.OrdinalIgnoreCase)) return v.ToUpperInvariant();
            }
        return null;
    }

    /// <summary>cpe:2.3:a:vendor:product:version:... -> (vendor, product); null for wildcards.</summary>
    public static (string Vendor, string Product)? ParseCpe(string? cpe)
    {
        if (string.IsNullOrEmpty(cpe) || !cpe.StartsWith("cpe:2.3:", StringComparison.OrdinalIgnoreCase)) return null;
        var parts = cpe.Split(':');
        if (parts.Length < 5) return null;
        string Clean(string s) => s.Replace("\\", "").ToLowerInvariant().Replace(",", " ");
        var vendor = Clean(parts[3]);
        var product = Clean(parts[4]);
        if (vendor is "*" or "-" or "" || product is "*" or "-" or "") return null;
        return (vendor, product);
    }
}
