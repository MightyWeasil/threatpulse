using Xunit;
using ThreatPulse.Core.Feeds;

namespace ThreatPulse.Core.Tests;

/// <summary>Hits the real internet. Skipped unless THREATPULSE_LIVE=1.</summary>
[Trait("Category", "Live")]
public class LiveSmokeTests
{
    private static bool Enabled => Environment.GetEnvironmentVariable("THREATPULSE_LIVE") == "1";

    private sealed class LiveFactAttribute : FactAttribute
    {
        public LiveFactAttribute()
        {
            if (!Enabled) Skip = "Set THREATPULSE_LIVE=1 to run live feed tests.";
        }
    }

    private static HttpClient Http() => new() { Timeout = TimeSpan.FromSeconds(60) };

    [LiveFact]
    public async Task Kev_catalog_is_parseable()
    {
        var (version, entries) = await new KevClient(Http()).GetCatalogAsync();
        Assert.False(string.IsNullOrEmpty(version));
        Assert.True(entries.Count > 1000);
        Assert.Contains(entries, e => e.CveId == "CVE-2024-3400");
    }

    [LiveFact]
    public async Task Epss_returns_scores_for_known_cves()
    {
        var scores = await new EpssClient(Http()).GetScoresAsync(["CVE-2024-3400", "CVE-2023-4966"]);
        Assert.Equal(2, scores.Count);
        Assert.All(scores, s => Assert.InRange(s.Epss, 0.0, 1.0));
    }

    [LiveFact]
    public async Task Rss_feed_is_parseable()
    {
        var items = await new RssClient(Http()).FetchAsync(new FeedSource("Krebs on Security", "https://krebsonsecurity.com/feed/"));
        Assert.NotEmpty(items);
        Assert.All(items, i => Assert.StartsWith("http", i.Url));
    }

    [LiveFact]
    public async Task Cve_list_record_and_delta_log_are_parseable()
    {
        var c = new CveListClient(Http());
        var rec = await c.GetRecordAsync("CVE-2024-3400");
        Assert.NotNull(rec);
        var ids = await c.GetChangedSinceAsync(DateTimeOffset.UtcNow.AddHours(-3));
        Assert.NotEmpty(ids);
    }
}
