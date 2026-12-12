using System.Globalization;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using ThreatPulse.Core.Data;

namespace ThreatPulse.Core.Feeds;

public sealed class KevClient : IKevClient
{
    public const string Url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
    private readonly HttpClient _http;
    private readonly ILogger _log;

    public KevClient(HttpClient http, ILogger<KevClient>? logger = null)
    {
        _http = http;
        _log = (ILogger?)logger ?? NullLogger.Instance;
    }

    public async Task<(string CatalogVersion, IReadOnlyList<KevEntry> Entries)> GetCatalogAsync(CancellationToken ct = default) =>
        Parse(await FeedHttp.GetStringAsync(_http, Url, ct).ConfigureAwait(false));

    public static (string CatalogVersion, IReadOnlyList<KevEntry> Entries) Parse(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        var version = root.Str("catalogVersion") ?? "";
        var list = new List<KevEntry>();
        foreach (var v in root.Arr("vulnerabilities"))
        {
            var id = v.Str("cveID");
            if (string.IsNullOrWhiteSpace(id) || !TryDate(v.Str("dateAdded"), out var added)) continue;
            DateOnly? due = TryDate(v.Str("dueDate"), out var d) ? d : null;
            list.Add(new KevEntry(
                id.Trim().ToUpperInvariant(), added, due,
                string.Equals(v.Str("knownRansomwareCampaignUse"), "Known", StringComparison.OrdinalIgnoreCase),
                v.Str("requiredAction"), v.Str("vendorProject"), v.Str("product"), v.Str("vulnerabilityName")));
        }
        return (version, list);
    }

    private static bool TryDate(string? s, out DateOnly d)
    {
        d = default;
        return s is { Length: >= 10 } && DateOnly.TryParseExact(s[..10], "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out d);
    }
}
