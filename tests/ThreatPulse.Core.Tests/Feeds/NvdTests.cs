using Xunit;
using System.Net;
using ThreatPulse.Core.Feeds;
using ThreatPulse.Core.Models;

namespace ThreatPulse.Core.Tests;

public class NvdTests
{
    private static string Vuln(string id, string metrics = "", string extra = "") =>
        "{\"cve\":{\"id\":\"" + id + "\",\"published\":\"2024-05-01T10:00:00.000\",\"lastModified\":\"2024-05-02T10:00:00.000\",\"vulnStatus\":\"Analyzed\"," +
        "\"descriptions\":[{\"lang\":\"es\",\"value\":\"hola\"},{\"lang\":\"en\",\"value\":\"English " + id + "\"}]," +
        "\"metrics\":{" + metrics + "},\"references\":[{\"url\":\"https://a.example/1\"}]" + extra + "}}";

    private static string Page(int total, int start, params string[] vulns) =>
        $$"""{"resultsPerPage":2000,"startIndex":{{start}},"totalResults":{{total}},"vulnerabilities":[{{string.Join(',', vulns)}}]}""";

    [Fact]
    public void Parses_real_record()
    {
        var (recs, total, count) = NvdClient.ParsePage(Fixture.Read("nvd-CVE-2024-3400.json"));
        Assert.Equal(1, total);
        Assert.Equal(1, count);
        var r = recs.Single();
        Assert.Equal("CVE-2024-3400", r.CveId);
        Assert.Equal(10.0, r.CvssScore);
        Assert.Equal(Severity.Critical, r.Severity);
        Assert.Equal("CWE-77", r.Cwe); // primary weakness
        Assert.Contains("paloaltonetworks", r.Vendors.Split(','));
        Assert.Contains("pan-os", r.Products.Split(','));
        Assert.Contains("command injection", r.Description, StringComparison.OrdinalIgnoreCase);
        Assert.NotEmpty(r.References);
    }

    [Fact]
    public void Metric_preference_v40_then_v31_then_v30_then_v2()
    {
        const string v40 = """
        "cvssMetricV40":[{"type":"Primary","cvssData":{"baseScore":9.3,"vectorString":"CVSS:4.0/x"}}],"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":5.0,"vectorString":"v31"}}]
        """;
        Assert.Equal(9.3, NvdClient.ParsePage(Page(1, 0, Vuln("CVE-2024-1", v40))).Records[0].CvssScore);

        const string v31 = """
        "cvssMetricV30":[{"type":"Primary","cvssData":{"baseScore":6.0,"vectorString":"v30"}}],"cvssMetricV31":[{"type":"Secondary","cvssData":{"baseScore":4.0,"vectorString":"sec"}},{"type":"Primary","cvssData":{"baseScore":8.1,"vectorString":"prim"}}]
        """;
        var r = NvdClient.ParsePage(Page(1, 0, Vuln("CVE-2024-2", v31))).Records[0];
        Assert.Equal(8.1, r.CvssScore); // primary preferred over secondary within V31
        Assert.Equal("prim", r.CvssVector);

        const string v30 = """
        "cvssMetricV30":[{"type":"Primary","cvssData":{"baseScore":6.0,"vectorString":"v30"}}],"cvssMetricV2":[{"type":"Primary","cvssData":{"baseScore":9.0,"vectorString":"v2"}}]
        """;
        Assert.Equal(6.0, NvdClient.ParsePage(Page(1, 0, Vuln("CVE-2024-3", v30))).Records[0].CvssScore);

        const string v2 = """
        "cvssMetricV2":[{"type":"Primary","cvssData":{"baseScore":7.5,"vectorString":"AV:N"}}]
        """;
        Assert.Equal(7.5, NvdClient.ParsePage(Page(1, 0, Vuln("CVE-2024-4", v2))).Records[0].CvssScore);

        Assert.Null(NvdClient.ParsePage(Page(1, 0, Vuln("CVE-2024-5"))).Records[0].CvssScore);
    }

    [Fact]
    public void Cpe_parsing()
    {
        Assert.Equal(("microsoft", "windows_10"), NvdClient.ParseCpe("cpe:2.3:a:Microsoft:windows_10:1809:*:*:*:*:*:*:*"));
        Assert.Null(NvdClient.ParseCpe("cpe:2.3:a:*:*:*:*:*:*:*:*:*:*"));
        Assert.Null(NvdClient.ParseCpe("garbage"));
    }

    [Fact]
    public void Rejected_status_skipped()
    {
        var json = Page(1, 0, Vuln("CVE-2024-9").Replace("Analyzed", "Rejected"));
        Assert.Empty(NvdClient.ParsePage(json).Records);
    }

    [Fact]
    public async Task Pages_through_total_results_with_pacing_and_api_key()
    {
        var delays = new List<TimeSpan>();
        var h = new FakeHandler(req =>
        {
            var q = req.RequestUri!.Query;
            return q.Contains("startIndex=0")
                ? FakeHandler.Json(Page(3, 0, Vuln("CVE-2024-10"), Vuln("CVE-2024-11")))
                : FakeHandler.Json(Page(3, 2, Vuln("CVE-2024-12")));
        });
        var nvd = new NvdClient(h.Client(), () => "KEY123", null, (t, _) => { delays.Add(t); return Task.CompletedTask; });
        var res = await nvd.GetModifiedAsync(DateTimeOffset.Parse("2024-05-01T00:00:00Z"), DateTimeOffset.Parse("2024-05-02T00:00:00Z"));
        Assert.Equal(3, res.Count);
        Assert.Equal(2, h.Requests.Count);
        Assert.Contains("startIndex=2", h.Requests[1].RequestUri!.Query);
        Assert.Contains("resultsPerPage=2000", h.Requests[0].RequestUri!.Query);
        Assert.Contains("lastModStartDate=2024-05-01T00%3A00%3A00.000%2B00%3A00", h.Requests[0].RequestUri!.Query);
        Assert.Equal("KEY123", h.Requests[0].Headers.GetValues("apiKey").Single());
        Assert.Equal([TimeSpan.FromSeconds(0.6)], delays);
    }

    [Fact]
    public async Task Paces_six_seconds_without_key()
    {
        var delays = new List<TimeSpan>();
        var h = new FakeHandler(req => FakeHandler.Json(req.RequestUri!.Query.Contains("startIndex=0")
            ? Page(2, 0, Vuln("CVE-2024-20")) : Page(2, 1, Vuln("CVE-2024-21"))));
        var nvd = new NvdClient(h.Client(), () => null, null, (t, _) => { delays.Add(t); return Task.CompletedTask; });
        await nvd.GetModifiedAsync(DateTimeOffset.Parse("2024-05-01T00:00:00Z"), DateTimeOffset.Parse("2024-05-02T00:00:00Z"));
        Assert.Equal([TimeSpan.FromSeconds(6)], delays);
        Assert.False(h.Requests[0].Headers.Contains("apiKey"));
    }

    [Fact]
    public async Task Retries_with_backoff_on_429_then_succeeds()
    {
        var delays = new List<TimeSpan>();
        var n = 0;
        var h = new FakeHandler(_ => ++n <= 2 ? new HttpResponseMessage(HttpStatusCode.TooManyRequests) : FakeHandler.Json(Page(1, 0, Vuln("CVE-2024-30"))));
        var nvd = new NvdClient(h.Client(), () => null, null, (t, _) => { delays.Add(t); return Task.CompletedTask; });
        var res = await nvd.GetModifiedAsync(DateTimeOffset.Parse("2024-05-01T00:00:00Z"), DateTimeOffset.Parse("2024-05-02T00:00:00Z"));
        Assert.Single(res);
        Assert.Equal(3, h.Requests.Count);
        var backoffs = delays.Where(d => d > TimeSpan.FromSeconds(6)).ToList();
        Assert.Equal(2, backoffs.Count);
        Assert.True(backoffs[1] > backoffs[0]);
    }

    [Fact]
    public async Task Gives_up_after_four_tries()
    {
        var h = new FakeHandler(_ => new HttpResponseMessage(HttpStatusCode.Forbidden));
        var nvd = new NvdClient(h.Client(), () => null, null, (_, _) => Task.CompletedTask);
        await Assert.ThrowsAsync<HttpRequestException>(() =>
            nvd.GetModifiedAsync(DateTimeOffset.Parse("2024-05-01T00:00:00Z"), DateTimeOffset.Parse("2024-05-02T00:00:00Z")));
        Assert.Equal(4, h.Requests.Count);
    }

    [Fact]
    public async Task Does_not_retry_on_400()
    {
        var h = new FakeHandler(_ => new HttpResponseMessage(HttpStatusCode.BadRequest));
        var nvd = new NvdClient(h.Client(), () => null, null, (_, _) => Task.CompletedTask);
        await Assert.ThrowsAsync<HttpRequestException>(() =>
            nvd.GetModifiedAsync(DateTimeOffset.Parse("2024-05-01T00:00:00Z"), DateTimeOffset.Parse("2024-05-02T00:00:00Z")));
        Assert.Single(h.Requests);
    }

    [Fact]
    public async Task Splits_windows_longer_than_120_days()
    {
        var h = new FakeHandler(_ => FakeHandler.Json(Page(0, 0)));
        var nvd = new NvdClient(h.Client(), () => null, null, (_, _) => Task.CompletedTask);
        await nvd.GetModifiedAsync(DateTimeOffset.Parse("2024-01-01T00:00:00Z"), DateTimeOffset.Parse("2024-08-01T00:00:00Z"));
        Assert.Equal(2, h.Requests.Count);
        Assert.Equal(2, h.Requests.Select(r => r.RequestUri!.Query).Distinct().Count());
    }
}
