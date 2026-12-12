using Xunit;
using System.Net;
using ThreatPulse.Core.Feeds;

namespace ThreatPulse.Core.Tests;

public class KevTests
{
    [Fact]
    public void Parses_catalog()
    {
        var (version, entries) = KevClient.Parse(Fixture.Read("kev-sample.json"));
        Assert.Equal("2026.12.11", version);
        Assert.Equal(3, entries.Count);
        var pan = entries.Single(e => e.CveId == "CVE-2024-3400");
        Assert.Equal(new DateOnly(2024, 4, 12), pan.DateAdded);
        Assert.NotNull(pan.DueDate);
        Assert.Equal("Palo Alto Networks", pan.VendorProject);
        Assert.Equal("PAN-OS", pan.Product);
        Assert.Contains("Command Injection", pan.VulnerabilityName);
        Assert.False(string.IsNullOrEmpty(pan.RequiredAction));
        Assert.Contains(entries, e => e.RansomwareUse);
    }

    [Fact]
    public async Task Client_fetches_and_sends_user_agent()
    {
        var h = new FakeHandler(_ => FakeHandler.Json(Fixture.Read("kev-sample.json")));
        var (v, e) = await new KevClient(h.Client()).GetCatalogAsync();
        Assert.Equal("2026.12.11", v);
        Assert.Equal(3, e.Count);
        Assert.Equal(KevClient.Url, h.Requests[0].RequestUri!.AbsoluteUri);
        Assert.Contains("ThreatPulse", h.Requests[0].Headers.UserAgent.ToString());
    }

    [Fact]
    public void Ignores_malformed_entries()
    {
        var (_, e) = KevClient.Parse("""{"catalogVersion":"x","vulnerabilities":[{"cveID":"CVE-1-1"},{"vendorProject":"v","dateAdded":"2024-01-01"}]}""");
        Assert.Empty(e);
    }
}

public class EpssTests
{
    [Fact]
    public void Parses_string_numbers()
    {
        var scores = EpssClient.Parse(Fixture.Read("epss-sample.json"));
        Assert.Equal(2, scores.Count);
        Assert.Equal("CVE-2024-3400", scores[0].CveId);
        Assert.Equal(0.99999, scores[0].Epss, 5);
        Assert.Equal(0.99995, scores[1].Percentile, 5);
        Assert.Equal(new DateOnly(2026, 12, 11), scores[0].Date);
    }

    [Fact]
    public async Task Batches_100_per_request()
    {
        var h = new FakeHandler(_ => FakeHandler.Json("""{"data":[{"cve":"CVE-2024-1","epss":"0.5","percentile":0.7,"date":"2024-05-01"}]}"""));
        var ids = Enumerable.Range(1, 250).Select(i => $"CVE-2024-{i}");
        var res = await new EpssClient(h.Client()).GetScoresAsync(ids);
        Assert.Equal(3, h.Requests.Count);
        Assert.Equal(100, h.Requests[0].RequestUri!.Query.Split(',').Length);
        Assert.Equal(50, h.Requests[2].RequestUri!.Query.Split(',').Length);
        Assert.Equal(3, res.Count);
        Assert.Equal(0.5, res[0].Epss);
        Assert.Equal(0.7, res[0].Percentile);
    }

    [Fact]
    public async Task No_ids_no_requests()
    {
        var h = new FakeHandler(_ => FakeHandler.Json("{}"));
        Assert.Empty(await new EpssClient(h.Client()).GetScoresAsync([]));
        Assert.Empty(h.Requests);
    }
}

public class RssTests
{
    private const string Atom = """
        <?xml version="1.0" encoding="utf-8"?>
        <feed xmlns="http://www.w3.org/2005/Atom">
          <title>Atom Feed</title><id>urn:feed</id><updated>2024-05-02T10:00:00Z</updated>
          <entry>
            <title>Atom &amp; Story</title>
            <link rel="alternate" href="https://example.com/atom-1"/>
            <id>urn:1</id><updated>2024-05-02T09:00:00Z</updated>
            <summary type="html">&lt;p&gt;Hello &lt;b&gt;world&lt;/b&gt; &amp;amp; friends&lt;/p&gt;&lt;script&gt;evil()&lt;/script&gt;</summary>
          </entry>
          <entry>
            <title>No link</title><id>urn:2</id><updated>2024-05-02T09:00:00Z</updated><summary>x</summary>
          </entry>
        </feed>
        """;

    [Fact]
    public void Parses_real_rss_sample()
    {
        var items = RssClient.Parse(Fixture.Read("rss-sample.xml"), "Krebs on Security");
        Assert.Equal(3, items.Count);
        Assert.All(items, i =>
        {
            Assert.Equal("Krebs on Security", i.Source);
            Assert.StartsWith("https://krebsonsecurity.com/", i.Url);
            Assert.NotEmpty(i.Title);
            Assert.True(i.Snippet.Length <= RssClient.SnippetMax);
            Assert.DoesNotContain('<', i.Snippet);
            Assert.True(i.Published.Year >= 2025);
        });
    }

    [Fact]
    public void Parses_atom_strips_html_and_skips_items_without_link()
    {
        var items = RssClient.Parse(Atom, "Atom Src");
        var one = Assert.Single(items);
        Assert.Equal("Atom & Story", one.Title);
        Assert.Equal("https://example.com/atom-1", one.Url);
        Assert.Equal("Hello world & friends", one.Snippet);
        Assert.Equal(new DateTimeOffset(2024, 5, 2, 9, 0, 0, TimeSpan.Zero), one.Published);
    }

    [Fact]
    public void Rss2_html_and_cap()
    {
        var longText = new string('a', 900);
        var xml = $"""
            <rss version="2.0"><channel><title>t</title>
            <item><title>T1</title><link>https://e.com/1</link><pubDate>Wed, 01 May 2024 10:00:00 GMT</pubDate>
            <description><![CDATA[<div class="x">Some <a href="/u">link</a><br/>text &nbsp;{longText}</div>]]></description></item>
            <item><title>no link</title><description>d</description></item>
            </channel></rss>
            """;
        var items = RssClient.Parse(xml, "S");
        var i = Assert.Single(items);
        Assert.Equal(500, i.Snippet.Length);
        Assert.StartsWith("Some link text", i.Snippet);
    }

    [Fact]
    public async Task Malformed_xml_returns_empty_but_http_error_throws()
    {
        var bad = new FakeHandler(_ => FakeHandler.Xml("<rss><channel><item>oops"));
        Assert.Empty(await new RssClient(bad.Client()).FetchAsync(new FeedSource("Bad", "https://bad.example/feed")));

        var html = new FakeHandler(_ => FakeHandler.Xml("<html><body>Not a feed</body></html>"));
        Assert.Empty(await new RssClient(html.Client()).FetchAsync(new FeedSource("Html", "https://html.example/feed")));

        var err = new FakeHandler(_ => new HttpResponseMessage(HttpStatusCode.InternalServerError));
        await Assert.ThrowsAsync<HttpRequestException>(() => new RssClient(err.Client()).FetchAsync(new FeedSource("E", "https://e.example/feed")));
    }

    [Fact]
    public async Task Sends_browser_like_user_agent()
    {
        var h = new FakeHandler(_ => FakeHandler.Xml(Atom));
        var items = await new RssClient(h.Client()).FetchAsync(new FeedSource("A", "https://a.example/feed"));
        Assert.Single(items);
        Assert.Equal("ThreatPulse/0.1 (+desktop app)", h.Requests[0].Headers.UserAgent.ToString());
    }
}
