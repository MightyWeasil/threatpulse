using System.Globalization;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using ThreatPulse.Core.Models;

namespace ThreatPulse.Core.Feeds;

public sealed class CveListClient : ICveListClient
{
    public const string DeltaLogUrl = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json";
    public const string RawBase = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves";

    private readonly HttpClient _http;
    private readonly ILogger _log;

    public CveListClient(HttpClient http, ILogger<CveListClient>? logger = null)
    {
        _http = http;
        _log = (ILogger?)logger ?? NullLogger.Instance;
    }

    /// <summary>CVE-2024-12345 -> cves/2024/12xxx/CVE-2024-12345.json</summary>
    public static string RecordUrl(string cveId)
    {
        var parts = cveId.Trim().ToUpperInvariant().Split('-');
        if (parts.Length != 3 || !int.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out var n))
            throw new ArgumentException($"Not a CVE id: {cveId}", nameof(cveId));
        return $"{RawBase}/{parts[1]}/{n / 1000}xxx/CVE-{parts[1]}-{parts[2]}.json";
    }

    public async Task<IReadOnlyList<string>> GetChangedSinceAsync(DateTimeOffset since, CancellationToken ct = default)
    {
        // deltaLog.json is large (tens of MB, newest entry first), so stream it and stop once we are past `since`.
        using var req = FeedHttp.Get(DeltaLogUrl);
        using var resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        await using var stream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);

        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var consecutiveOld = 0;
        await foreach (var entry in JsonSerializer.DeserializeAsyncEnumerable<JsonElement>(stream, cancellationToken: ct).ConfigureAwait(false))
        {
            var fetched = FeedHttp.Date(entry.Str("fetchTime"));
            if (fetched is null) continue;
            if (fetched <= since)
            {
                // Tolerate odd ordering: only stop after several consecutive old entries.
                if (++consecutiveOld >= 5) break;
                continue;
            }
            consecutiveOld = 0;
            foreach (var key in new[] { "new", "updated" })
                foreach (var c in entry.Arr(key))
                    if (c.Str("cveId") is { Length: > 0 } id) ids.Add(id.ToUpperInvariant());
        }
        return ids.OrderBy(i => i, StringComparer.Ordinal).ToList();
    }

    public async Task<CveRecord?> GetRecordAsync(string cveId, CancellationToken ct = default)
    {
        using var req = FeedHttp.Get(RecordUrl(cveId));
        using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
        if (resp.StatusCode == System.Net.HttpStatusCode.NotFound) return null;
        resp.EnsureSuccessStatusCode();
        var json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        try { return CveJson5.Parse(json); }
        catch (JsonException ex)
        {
            _log.LogWarning(ex, "Bad CVE JSON for {Id}", cveId);
            return null;
        }
    }
}
