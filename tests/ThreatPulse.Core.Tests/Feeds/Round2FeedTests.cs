using System.Text.Json;
using Xunit;
using ThreatPulse.Core.Feeds;
using ThreatPulse.Core.Models;

namespace ThreatPulse.Core.Tests;

public class RecommendedActionsTests
{
    private static FixedVersion Kb(string product, string kb, string? build = null) => new("Microsoft", product, build, kb);
    private static readonly DateTimeOffset Dec = new(2026, 12, 8, 0, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Single_kb() => Assert.Equal("Install update KB5071234",
        RecommendedActions.Build([Kb("Windows 11", "KB5071234"), Kb("Windows 11 ARM", "KB5071234")], Dec));

    [Fact]
    public void Several_kbs_name_month_and_stay_short()
    {
        var fixes = new[] { Kb("A", "KB5071234"), Kb("B", "5071100"), Kb("C", "KB5070001"), Kb("D", "KB5070002") };
        var s = RecommendedActions.Build(fixes, Dec)!;
        Assert.Equal("Install the December 2026 security update (KB5071234 and 3 more)", s);
        Assert.True(s.Length < 90);
    }

    [Fact]
    public void One_product_with_fixed_version_keeps_stored_casing() =>
        Assert.Equal("Install PAN-OS 10.2.9-h1 or later", RecommendedActions.Build([new("Palo Alto Networks", "PAN-OS", "10.2.9-h1"), new("Palo Alto Networks", "PAN-OS", "10.2.9-h1")]));

    [Fact]
    public void Several_products_listed()
    {
        var s = RecommendedActions.Build([new("v", "PAN-OS", "10.2.9-h1"), new("v", "PAN-OS", "11.0.4-h1"), new("v", "Panorama", "11.1.2")])!;
        Assert.Equal("Install the fixed versions: PAN-OS 10.2.9-h1, PAN-OS 11.0.4-h1, Panorama 11.1.2", s);
    }

    [Fact]
    public void Many_products_truncate_with_and_n_more()
    {
        var fixes = Enumerable.Range(1, 12).Select(i => new FixedVersion("v", $"Product{i}", $"{i}.0.0")).ToList();
        var s = RecommendedActions.Build(fixes)!;
        Assert.True(s.Length <= 90, s);
        Assert.StartsWith("Install the fixed versions: Product1 1.0.0", s);
        Assert.Matches(@"and \d+ more$", s);
    }

    [Fact]
    public void Note_only_says_upgrade_past_version() =>
        Assert.Equal("Upgrade to a version later than 2.4.1", RecommendedActions.Build([new("v", "Widget", null, null, RecommendedActions.UpToNote("2.4.1"))]));

    [Fact]
    public void Nothing_actionable_is_null()
    {
        Assert.Null(RecommendedActions.Build([]));
        Assert.Null(RecommendedActions.Build([new("v", "p", null)]));
    }

    [Fact]
    public void Kev_text_is_first_sentence_and_capped()
    {
        Assert.Equal("Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.",
            RecommendedActions.FromKev("Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable. Extra."));
        Assert.Null(RecommendedActions.FromKev("  "));
        Assert.True(RecommendedActions.FromKev(new string('x', 400))!.Length <= 160);
    }
}

public class FixedVersionParsingTests
{
    private static string Cve(string affectedJson, string adp = "") => $$$"""
        {"dataType":"CVE_RECORD","dataVersion":"5.1","cveMetadata":{"cveId":"CVE-2026-1000","state":"PUBLISHED","datePublished":"2026-12-05T10:00:00Z"},
         "containers":{"cna":{"descriptions":[{"lang":"en","value":"d"}],"affected":{{{affectedJson}}} }{{{adp}}} }}
        """;

    [Fact]
    public void Real_pan_os_record_yields_three_fixed_versions()
    {
        var rec = CveJson5.Parse(Fixture.Read("cvelist-CVE-2024-3400.json"))!;
        Assert.Equal(["10.2.9-h1", "11.0.4-h1", "11.1.2-h3"], rec.FixedVersions.Select(f => f.FixedIn));
        Assert.All(rec.FixedVersions, f => { Assert.Equal("PAN-OS", f.Product); Assert.Equal("Palo Alto Networks", f.Vendor); });
        Assert.Equal("Install the fixed versions: PAN-OS 10.2.9-h1, PAN-OS 11.0.4-h1, PAN-OS 11.1.2-h3", rec.RecommendedAction);
        Assert.Equal("cna", rec.RecommendedActionSource);
    }

    [Fact]
    public void LessThan_gives_single_install_line_and_skips_placeholders()
    {
        var rec = CveJson5.Parse(Cve("""
            [{"vendor":"Acme","product":"Widget","versions":[{"version":"0","status":"affected","lessThan":"16.1.1","versionType":"semver"},
                                                              {"version":"*","status":"affected","lessThan":"*"}]},
             {"vendor":"n/a","product":"n/a","versions":[{"version":"n/a","status":"affected"}]}]
            """))!;
        Assert.Equal([new FixedVersion("Acme", "Widget", "16.1.1")], rec.FixedVersions);
        Assert.Equal("Install Widget 16.1.1 or later", rec.RecommendedAction);
    }

    [Fact]
    public void LessThanOrEqual_without_unaffected_becomes_note()
    {
        var rec = CveJson5.Parse(Cve("""[{"vendor":"Acme","product":"Widget","versions":[{"version":"1.0","status":"affected","lessThanOrEqual":"2.4.1"}]}]"""))!;
        var f = Assert.Single(rec.FixedVersions);
        Assert.Null(f.FixedIn);
        Assert.Equal("versions up to 2.4.1 are affected", f.Note);
        Assert.Equal("Upgrade to a version later than 2.4.1", rec.RecommendedAction);
    }

    [Fact]
    public void Unaffected_version_above_range_is_the_fix()
    {
        var rec = CveJson5.Parse(Cve("""
            [{"vendor":"Acme","product":"Widget","versions":[{"version":"1.0","status":"affected","lessThanOrEqual":"2.4.1"},
                {"version":"1.5","status":"unaffected"},{"version":"2.5.0","status":"unaffected"},{"version":"2.4.2","status":"unaffected"}]}]
            """))!;
        Assert.Equal([new FixedVersion("Acme", "Widget", "2.4.2")], rec.FixedVersions);
    }

    [Fact]
    public void Git_version_types_are_ignored_and_adp_containers_are_read()
    {
        var rec = CveJson5.Parse(Cve("""[{"vendor":"Linux","product":"Linux","versions":[{"version":"abc123","status":"affected","lessThan":"def456","versionType":"git"}]}]""",
            ""","adp":[{"providerMetadata":{"orgId":"x"},"affected":[{"vendor":"Other","product":"Thing","versions":[{"version":"1","status":"affected","lessThan":"3.2"}]}]}]"""))!;
        Assert.Equal([new FixedVersion("Other", "Thing", "3.2")], rec.FixedVersions);
    }

    [Fact]
    public void No_version_data_leaves_action_empty()
    {
        var rec = CveJson5.Parse(Cve("""[{"vendor":"Acme","product":"Widget","defaultStatus":"affected"}]"""))!;
        Assert.Empty(rec.FixedVersions);
        Assert.Null(rec.RecommendedAction);
    }

    private static string Nvd(string matches) => $$$"""
        {"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2026-2000","published":"2026-12-01T00:00:00.000","lastModified":"2026-12-02T00:00:00.000",
         "descriptions":[{"lang":"en","value":"x"}],
         "configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[{{{matches}}}]}]}]}}]}
        """;

    [Fact]
    public void Nvd_versionEndExcluding_becomes_fixed_version()
    {
        var (recs, _, _) = NvdClient.ParsePage(Nvd("""
            {"vulnerable":true,"criteria":"cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*","versionEndExcluding":"3.1.4"},
            {"vulnerable":false,"criteria":"cpe:2.3:o:acme:os:*:*:*:*:*:*:*:*","versionEndExcluding":"9.9"}
            """));
        var r = Assert.Single(recs);
        Assert.Equal([new FixedVersion("acme", "widget", "3.1.4")], r.FixedVersions);
        Assert.Equal(("Install widget 3.1.4 or later", "nvd"), (r.RecommendedAction, r.RecommendedActionSource));
    }

    [Fact]
    public void Nvd_versionEndIncluding_becomes_note()
    {
        var (recs, _, _) = NvdClient.ParsePage(Nvd("""{"vulnerable":true,"criteria":"cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*","versionEndIncluding":"2.0"}"""));
        var r = recs.Single();
        Assert.Equal("versions up to 2.0 are affected", r.FixedVersions.Single().Note);
        Assert.Equal("Upgrade to a version later than 2.0", r.RecommendedAction);
    }

    [Fact]
    public void Existing_nvd_fixture_still_parses() =>
        Assert.NotEmpty(NvdClient.ParsePage(Fixture.Read("nvd-CVE-2024-3400.json")).Records);
}

public class MsrcTests
{
    private static readonly DateTimeOffset Nov = new(2026, 11, 10, 8, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Parses_kb_fixes_per_product_and_skips_linux()
    {
        var docs = MsrcClient.ParseDocument(Fixture.Read("msrc-cvrf-trimmed.json"), Nov);
        var win = docs.Single(d => d.CveId == "CVE-2026-102868");
        Assert.Equal(["KB5124008", "KB5131087", "KB5132059"], win.Fixes.Select(f => f.Kb).Distinct().OrderBy(x => x));
        Assert.All(win.Fixes, f => { Assert.Equal("Microsoft", f.Vendor); Assert.False(string.IsNullOrEmpty(f.Product)); });
        Assert.Contains(win.Fixes, f => f.FixedIn is { Length: > 0 } && f.Product.Contains("Windows"));
        Assert.Equal("Install the November 2026 security update (KB5132059 and 2 more)", RecommendedActions.Build(win.Fixes, win.Released));

        var one = docs.Single(d => d.CveId == "CVE-2026-105509");
        Assert.Equal("Install update KB5132059", RecommendedActions.Build(one.Fixes, one.Released));

        Assert.DoesNotContain(docs, d => d.CveId == "CVE-2024-58407"); // Azure Linux only
    }

    [Fact]
    public void Edge_style_release_notes_remediation_uses_fixed_build()
    {
        var edge = MsrcClient.ParseDocument(Fixture.Read("msrc-cvrf-trimmed.json"), Nov).SingleOrDefault(d => d.CveId == "CVE-2026-125350");
        Assert.NotNull(edge);
        Assert.All(edge!.Fixes, f => { Assert.Null(f.Kb); Assert.False(string.IsNullOrEmpty(f.FixedIn)); });
        Assert.StartsWith("Install", RecommendedActions.Build(edge.Fixes, edge.Released));
    }

    [Fact]
    public void Selects_current_and_previous_month_documents_only()
    {
        var picked = MsrcClient.SelectDocuments(Fixture.Read("msrc-updates-trimmed.json"), new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero), 2);
        Assert.Equal(["2026-Dec", "2026-Nov"], picked.Select(p => p.Id));   // "Dec-2026 Early Security Updates" and Mariner notes skipped
        Assert.EndsWith("/cvrf/2026-Dec", picked[0].Url);
    }

    [Fact]
    public async Task Client_fetches_updates_then_documents_with_json_accept_and_merges()
    {
        var h = new FakeHandler(req =>
        {
            var url = req.RequestUri!.ToString();
            return url.EndsWith("/updates") ? FakeHandler.Json(Fixture.Read("msrc-updates-trimmed.json"))
                : FakeHandler.Json(Fixture.Read("msrc-cvrf-trimmed.json"));
        });
        var client = new MsrcClient(h.Client(), time: new FixedTime(new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero)));
        var fixes = await client.GetFixesAsync();
        Assert.Equal(3, h.Requests.Count); // updates + 2 documents
        Assert.All(h.Requests, r => Assert.Contains(r.Headers.Accept, a => a.MediaType == "application/json"));
        var win = fixes.Single(f => f.CveId == "CVE-2026-102868");
        Assert.Equal(win.Fixes.Count, win.Fixes.Distinct().Count());   // same doc twice -> deduped
        Assert.Equal(new DateTimeOffset(2026, 11, 10, 8, 0, 0, TimeSpan.Zero), win.Released);
    }

    private sealed class FixedTime(DateTimeOffset now) : TimeProvider { public override DateTimeOffset GetUtcNow() => now; }
}
