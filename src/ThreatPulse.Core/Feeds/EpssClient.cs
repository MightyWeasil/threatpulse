using System.Globalization;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using ThreatPulse.Core.Data;

namespace ThreatPulse.Core.Feeds;

public sealed class EpssClient : IEpssClient
{
    public const string BaseUrl = "https://api.first.org/data/v1/epss";
    public const int BatchSize = 100;
    private readonly HttpClient _http;
    private readonly ILogger _log;

    public EpssClient(HttpClient http, ILogger<EpssClient>? logger = null)
    {
        _http = http;
        _log = (ILogger?)logger ?? NullLogger.Instance;
    }

    public async Task<IReadOnlyList<EpssScore>> GetScoresAsync(IEnumerable<string> cveIds, CancellationToken ct = default)
    {
        var ids = cveIds.Where(i => !string.IsNullOrWhiteSpace(i)).Select(i => i.Trim().ToUpperInvariant()).Distinct().ToList();
        var all = new List<EpssScore>();
        foreach (var batch in ids.Chunk(BatchSize))
        {
            var json = await FeedHttp.GetStringAsync(_http, $"{BaseUrl}?cve={string.Join(',', batch)}", ct).ConfigureAwait(false);
            all.AddRange(Parse(json));
        }
        return all;
    }

    public static IReadOnlyList<EpssScore> Parse(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var list = new List<EpssScore>();
        foreach (var row in doc.RootElement.Arr("data"))
        {
            var id = row.Str("cve");
            if (id is null || row.Num("epss") is not { } epss) continue;
            var pct = row.Num("percentile") ?? 0;
            var date = row.Str("date") is { Length: >= 10 } ds
                       && DateOnly.TryParseExact(ds[..10], "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var dd)
                ? dd : DateOnly.FromDateTime(DateTime.UtcNow);
            list.Add(new EpssScore(id.ToUpperInvariant(), epss, pct, date));
        }
        return list;
    }
}
