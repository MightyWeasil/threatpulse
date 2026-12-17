using Xunit;
using ThreatPulse.Core.Alerts;
using ThreatPulse.Core.Models;

namespace ThreatPulse.Core.Tests;

public class ChangeAlertTests
{
    private static readonly DateTimeOffset Noon = new(2026, 12, 14, 12, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset Night = new(2026, 12, 14, 23, 30, 0, TimeSpan.Zero);
    private static AlertEngine Engine() => new(new AppSettings());
    private static readonly WatchItem[] Microsoft = [new() { Kind = WatchKind.Vendor, Value = "microsoft" }];

    private static CveRecord Cve(string id = "CVE-2026-1234", double? score = 7.5, bool kev = false, double? epss = null, Severity? sev = null) => new()
    {
        CveId = id, Description = "d", CvssScore = score, Severity = sev ?? SeverityExtensions.FromCvss(score), InKev = kev, Epss = epss,
        Vendors = "microsoft", Products = "windows 11", Published = Noon, LastModified = Noon,
    };

    private static CveChange Ch(CveChangeKind k, string field, string? o, string? n, string id = "CVE-2026-1234") => new(id, k, field, o, n, "test", Noon) { Id = 1 };

    private static IReadOnlyDictionary<string, IReadOnlyList<CveChange>> Map(string id, params CveChange[] c) =>
        new Dictionary<string, IReadOnlyList<CveChange>> { [id] = c };

    [Fact]
    public void Newly_exploited_names_the_reason_even_in_quiet_hours()
    {
        var cve = Cve(kev: true);
        var a = Assert.Single(Engine().Evaluate([cve], [], Microsoft, Night, Map(cve.CveId, Ch(CveChangeKind.AddedToKev, "CISA KEV", "Not listed", "2026-12-14"))));
        Assert.Equal(AlertKind.ExploitedWatchlist, a.Kind);
        Assert.Equal("CVE-2026-1234 is now actively exploited", a.Title);
        Assert.Equal("Added to CISA KEV: 2026-12-14", a.Body);
        Assert.Single(a.Changes);
        Assert.Equal(CveChangeKind.AddedToKev, a.Changes[0].Kind);
    }

    [Fact]
    public void Severity_raised_title_has_old_new_and_band()
    {
        var cve = Cve(score: 9.8);
        var a = Assert.Single(Engine().Evaluate([cve], [], Microsoft, Noon, Map(cve.CveId, Ch(CveChangeKind.SeverityRaised, "CVSS", "7.5", "9.8"))));
        Assert.Equal("CVE-2026-1234: severity raised 7.5 \u2192 9.8 (Critical)", a.Title);
        Assert.Equal(AlertKind.CriticalWatchlist, a.Kind);
        Assert.Equal("CVSS: 7.5 \u2192 9.8 (Critical)", a.Body);
    }

    [Fact]
    public void Fix_and_epss_wording()
    {
        var fix = Assert.Single(Engine().Evaluate([Cve()], [], Microsoft, Noon, Map("CVE-2026-1234", Ch(CveChangeKind.FixAvailable, "Fix", null, "KB5071234"))));
        Assert.Equal("CVE-2026-1234: fix available \u2013 KB5071234", fix.Title);
        var cve = Cve(epss: 0.62);
        var epss = Assert.Single(Engine().Evaluate([cve], [], Microsoft, Noon, Map(cve.CveId, Ch(CveChangeKind.EpssRose, "EPSS", "31%", "62%"))));
        Assert.Equal("CVE-2026-1234: EPSS up to 62%", epss.Title);
        Assert.Equal("EPSS: 31% \u2192 62%", epss.Body);
    }

    [Fact]
    public void Several_changes_lead_with_the_most_important_and_count_the_rest_body_one_per_line()
    {
        var cve = Cve(score: 9.8, kev: true);
        var changes = Map(cve.CveId,
            Ch(CveChangeKind.DescriptionChanged, "Description", "a", "b"),
            Ch(CveChangeKind.SeverityRaised, "CVSS", "7.5", "9.8"),
            Ch(CveChangeKind.AddedToKev, "CISA KEV", "Not listed", "2026-12-14, ransomware use: known"));
        var a = Assert.Single(Engine().Evaluate([cve], [], Microsoft, Noon, changes));
        Assert.Equal("CVE-2026-1234 is now actively exploited and 2 more changes", a.Title);
        Assert.Equal([CveChangeKind.AddedToKev, CveChangeKind.SeverityRaised, CveChangeKind.DescriptionChanged], a.Changes.Select(c => c.Kind));
        Assert.Equal(["Added to CISA KEV: 2026-12-14, ransomware use: known", "CVSS: 7.5 \u2192 9.8 (Critical)", "Description updated"], a.Body.Split('\n'));
        Assert.EndsWith("and 1 more change", ChangeText.Title("CVE-1", [Ch(CveChangeKind.AddedToKev, "k", null, null), Ch(CveChangeKind.Other, "x", null, null)]));
    }

    [Fact]
    public void Unimportant_changes_do_not_alert_and_a_changed_kev_cve_is_not_re_announced_as_new()
    {
        var kevCve = Cve(kev: true);
        Assert.Empty(Engine().Evaluate([kevCve], [], Microsoft, Noon, Map(kevCve.CveId, Ch(CveChangeKind.DescriptionChanged, "Description", "a", "b"))));
        Assert.Empty(Engine().Evaluate([Cve(score: 5.0)], [], Microsoft, Noon, Map("CVE-2026-1234", Ch(CveChangeKind.FixAvailable, "Fix", null, "KB1")))); // medium, not exploited
        Assert.Empty(Engine().Evaluate([Cve(score: 6.0)], [], Microsoft, Noon, Map("CVE-2026-1234", Ch(CveChangeKind.SeverityRaised, "CVSS", "5.0", "6.0")))); // same band family, below High
        Assert.Empty(Engine().Evaluate([Cve(score: 7.5)], [], Microsoft, Noon, Map("CVE-2026-1234", Ch(CveChangeKind.SeverityRaised, "CVSS", "7.0", "7.5")))); // within High
        Assert.Empty(Engine().Evaluate([Cve()], [], Microsoft, Night, Map("CVE-2026-1234", Ch(CveChangeKind.FixAvailable, "Fix", null, "KB1")))); // quiet hours
    }

    [Fact]
    public void Non_watchlist_cves_and_hidden_cves_do_not_alert()
    {
        var other = new WatchItem { Kind = WatchKind.Vendor, Value = "cisco" };
        Assert.Empty(Engine().Evaluate([Cve(kev: true)], [], [other], Noon, Map("CVE-2026-1234", Ch(CveChangeKind.AddedToKev, "k", null, "x"))));
        var hidden = Cve(kev: true); hidden.IsHidden = true;
        Assert.Empty(Engine().Evaluate([hidden], [], Microsoft, Noon, Map(hidden.CveId, Ch(CveChangeKind.AddedToKev, "k", null, "x"))));
    }

    [Fact]
    public void New_product_alerts_only_when_it_matches_a_watch_item()
    {
        var cve = Cve();
        var change = Map(cve.CveId, Ch(CveChangeKind.NewWatchlistProduct, "Affected vendors/products", null, "globex, windows 11"));
        var product = new WatchItem { Kind = WatchKind.Product, Value = "Windows 11" };
        var a = Assert.Single(Engine().Evaluate([cve], [], [product], Noon, change));
        Assert.Equal("CVE-2026-1234: now affects globex, windows 11", a.Title);
        Assert.Empty(Engine().Evaluate([cve], [], Microsoft, Noon, change)); // vendor watch; only products were added
    }

    [Fact]
    public void Cve_without_recorded_changes_keeps_the_generic_wording()
    {
        var a = Assert.Single(Engine().Evaluate([Cve(kev: true)], [], Microsoft, Noon, new Dictionary<string, IReadOnlyList<CveChange>>()));
        Assert.StartsWith("Actively exploited:", a.Title);
        Assert.Empty(a.Changes);
    }

    [Fact]
    public void Epss_alert_for_a_non_watchlist_cve_carries_its_change_and_unrelated_edits_do_not_trigger_it()
    {
        var cve = Cve(epss: 0.7);
        var withChange = Map(cve.CveId, Ch(CveChangeKind.EpssRose, "EPSS", "40%", "70%"));
        var a = Assert.Single(Engine().Evaluate([cve], [], [], Noon, withChange));
        Assert.Equal(AlertKind.HighEpss, a.Kind);
        Assert.Equal("CVE-2026-1234: EPSS up to 70%", a.Title);
        Assert.Single(a.Changes);
        var edit = Map(cve.CveId, Ch(CveChangeKind.DescriptionChanged, "Description", "a", "b"));
        Assert.Empty(Engine().Evaluate([cve], [], [], Noon, edit));
    }
}
