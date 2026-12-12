using Xunit;
using System.Net;
using ThreatPulse.Core.Feeds;
using ThreatPulse.Core.Models;

namespace ThreatPulse.Core.Tests;

public class CveListTests
{
    [Fact]
    public void Parses_real_record_with_cna_metrics_cwe_and_vendors()
    {
        var r = CveJson5.Parse(Fixture.Read("cvelist-CVE-2024-3400.json"))!;
        Assert.Equal("CVE-2024-3400", r.CveId);
        Assert.Equal(10.0, r.CvssScore);
        Assert.StartsWith("CVSS:3.1/", r.CvssVector);
        Assert.Equal(Severity.Critical, r.Severity);
        Assert.Equal("CWE-77", r.Cwe);
        Assert.Contains("palo alto networks", r.Vendors.Split(','));
        Assert.Contains("pan-os", r.Products.Split(','));
        Assert.Contains("paloaltonetworks", r.Vendors.Split(',')); // from the CISA ADP container
        Assert.NotEmpty(r.Description);
        Assert.NotEmpty(r.Title!);
        Assert.Contains('\n', r.References);
        Assert.Equal(new DateTimeOffset(2024, 4, 12, 7, 20, 0, 0, TimeSpan.Zero).Date, r.Published.UtcDateTime.Date);
    }

    [Fact]
    public void Rejected_record_is_skipped()
    {
        const string json = """
            {"dataType":"CVE_RECORD","dataVersion":"5.1","cveMetadata":{"cveId":"CVE-2024-0001","state":"REJECTED","datePublished":"2024-01-01T00:00:00.000Z"},
             "containers":{"cna":{"rejectedReasons":[{"lang":"en","value":"duplicate"}]}}}
            """;
        Assert.Null(CveJson5.Parse(json));
    }

    [Fact]
    public void Falls_back_to_adp_metrics_and_prefers_v4()
    {
        const string adpOnly = """
            {"cveMetadata":{"cveId":"CVE-2024-1111","state":"PUBLISHED","datePublished":"2024-02-01T10:00:00"},
             "containers":{"cna":{"descriptions":[{"lang":"en","value":"cna text"}],"affected":[{"vendor":"N/A","product":"Thing"}]},
              "adp":[{"metrics":[{"cvssV3_1":{"baseScore":7.5,"vectorString":"CVSS:3.1/AV:N"}}],
                      "problemTypes":[{"descriptions":[{"cweId":"CWE-79","lang":"en","type":"CWE"}]}]}]}}
            """;
        var r = CveJson5.Parse(adpOnly)!;
        Assert.Equal(7.5, r.CvssScore);
        Assert.Equal(Severity.High, r.Severity);
        Assert.Equal("CWE-79", r.Cwe);
        Assert.Equal("thing", r.Products);
        Assert.Equal("", r.Vendors); // "n/a" dropped

        const string both = """
            {"cveMetadata":{"cveId":"CVE-2024-2222","state":"PUBLISHED"},
             "containers":{"cna":{"metrics":[{"cvssV3_1":{"baseScore":5.0,"vectorString":"v31"}},{"cvssV4_0":{"baseScore":9.3,"vectorString":"CVSS:4.0/AV:N"}}]}}}
            """;
        var r2 = CveJson5.Parse(both)!;
        Assert.Equal(9.3, r2.CvssScore);
        Assert.Equal("CVSS:4.0/AV:N", r2.CvssVector);
    }

    [Theory]
    [InlineData("CVE-2024-12345", "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2024/12xxx/CVE-2024-12345.json")]
    [InlineData("CVE-2021-1234", "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2021/1xxx/CVE-2021-1234.json")]
    [InlineData("cve-2026-140097", "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/140xxx/CVE-2026-140097.json")]
    public void Builds_record_url(string id, string expected) => Assert.Equal(expected, CveListClient.RecordUrl(id));

    [Fact]
    public async Task Delta_log_returns_ids_changed_after_since()
    {
        var h = new FakeHandler(_ => FakeHandler.Json(Fixture.Read("cvelist-deltalog.json")));
        var client = new CveListClient(h.Client());
        // Entries are newest first; take only the first (newest) fetch.
        var all = await client.GetChangedSinceAsync(DateTimeOffset.Parse("2000-01-01Z"));
        var newest = await client.GetChangedSinceAsync(DateTimeOffset.Parse("2026-12-12T10:10:00Z"));
        Assert.True(all.Count >= newest.Count);
        Assert.NotEmpty(newest);
        Assert.All(newest, id => Assert.StartsWith("CVE-", id));
        Assert.Contains("CVE-2026-150116", newest);
        Assert.Empty(await client.GetChangedSinceAsync(DateTimeOffset.Parse("2030-01-01Z")));
        Assert.Contains("ThreatPulse", h.Requests[0].Headers.UserAgent.ToString());
    }

    [Fact]
    public async Task GetRecord_returns_null_on_404_and_skips_rejected()
    {
        var h = new FakeHandler(req => req.RequestUri!.AbsoluteUri.Contains("0001")
            ? new HttpResponseMessage(HttpStatusCode.NotFound)
            : FakeHandler.Json("""{"cveMetadata":{"cveId":"CVE-2024-0002","state":"REJECTED"}}"""));
        var c = new CveListClient(h.Client());
        Assert.Null(await c.GetRecordAsync("CVE-2024-0001"));
        Assert.Null(await c.GetRecordAsync("CVE-2024-0002"));
    }

    [Fact]
    public async Task GetRecord_parses_fixture()
    {
        var h = new FakeHandler(_ => FakeHandler.Json(Fixture.Read("cvelist-CVE-2024-3400.json")));
        var r = await new CveListClient(h.Client()).GetRecordAsync("CVE-2024-3400");
        Assert.Equal("CVE-2024-3400", r!.CveId);
        Assert.EndsWith("/2024/3xxx/CVE-2024-3400.json", h.Requests[0].RequestUri!.AbsolutePath);
    }
}
