using Xunit;
using ThreatPulse.Core.Alerts;
using ThreatPulse.Core.Models;

namespace ThreatPulse.Core.Tests;

public class AlertEngineTests
{
    private static readonly DateTimeOffset Noon = new(2024, 6, 15, 12, 0, 0, TimeSpan.FromHours(2));
    private static readonly DateTimeOffset Night = new(2024, 6, 15, 23, 30, 0, TimeSpan.FromHours(2));
    private static readonly DateTimeOffset EarlyMorning = new(2024, 6, 16, 5, 59, 0, TimeSpan.FromHours(2));

    private static AlertEngine Engine() => new(new AppSettings()); // quiet 22:00-06:00

    private static CveRecord Cve(string id, double? score = null, bool kev = false, double? epss = null, string vendors = "microsoft", string products = "exchange server", string desc = "d") =>
        new() { CveId = id, Description = desc, CvssScore = score, InKev = kev, Epss = epss, Vendors = vendors, Products = products, Published = Noon, LastModified = Noon };

    private static WatchItem W(WatchKind k, string v) => new() { Kind = k, Value = v };
    private static readonly WatchItem[] Microsoft = [W(WatchKind.Vendor, "Microsoft")];

    [Fact]
    public void Exploited_watchlist_fires_even_during_quiet_hours()
    {
        var alerts = Engine().Evaluate([Cve("CVE-1", 7.0, kev: true)], [], Microsoft, Night);
        var a = Assert.Single(alerts);
        Assert.Equal(AlertKind.ExploitedWatchlist, a.Kind);
        Assert.Equal("CVE-1", a.CveId);
    }

    [Fact]
    public void Critical_watchlist_fires_by_day_but_not_in_quiet_hours()
    {
        var cve = Cve("CVE-2", 9.8);
        var day = Engine().Evaluate([cve], [], Microsoft, Noon);
        Assert.Equal(AlertKind.CriticalWatchlist, Assert.Single(day).Kind);
        Assert.Empty(Engine().Evaluate([cve], [], Microsoft, Night));
        Assert.Empty(Engine().Evaluate([cve], [], Microsoft, EarlyMorning));
    }

    [Fact]
    public void Kev_and_critical_produces_single_exploited_alert()
    {
        var alerts = Engine().Evaluate([Cve("CVE-3", 9.9, kev: true)], [], Microsoft, Noon);
        Assert.Equal(AlertKind.ExploitedWatchlist, Assert.Single(alerts).Kind);
    }

    [Fact]
    public void Watchlist_required_for_kev_and_critical_rules()
    {
        Assert.Empty(Engine().Evaluate([Cve("CVE-4", 9.9, kev: true)], [], [], Noon));
        Assert.Empty(Engine().Evaluate([Cve("CVE-4", 9.9, kev: true)], [], [W(WatchKind.Vendor, "cisco")], Noon));
        Assert.Empty(Engine().Evaluate([Cve("CVE-5", 8.9)], [], Microsoft, Noon)); // below 9.0
    }

    [Theory]
    [InlineData(WatchKind.Vendor, "MICROSOFT", true)]
    [InlineData(WatchKind.Vendor, "micro", false)]            // CSV tokens match whole values
    [InlineData(WatchKind.Product, "Exchange Server", true)]
    [InlineData(WatchKind.Product, "microsoft", false)]       // kinds don't cross
    [InlineData(WatchKind.Keyword, "PROXYSHELL", true)]
    [InlineData(WatchKind.Keyword, "nothing", false)]
    public void Matching_is_case_insensitive_and_kind_aware(WatchKind kind, string value, bool expected)
    {
        var cve = Cve("CVE-6", 9.5, vendors: "microsoft,other", desc: "ProxyShell remote code execution");
        Assert.Equal(expected, AlertEngine.MatchesWatchlist(cve, [W(kind, value)]));
    }

    [Fact]
    public void Keyword_matches_title()
    {
        var cve = Cve("CVE-7", 9.5, vendors: "x", desc: "plain");
        cve.Title = "Log4Shell strikes";
        Assert.True(AlertEngine.MatchesWatchlist(cve, [W(WatchKind.Keyword, "log4shell")]));
    }

    [Fact]
    public void High_epss_is_grouped_and_limited_to_one_per_hour()
    {
        var engine = Engine();
        var batch = new[] { Cve("CVE-10", epss: 0.6), Cve("CVE-11", epss: 0.9), Cve("CVE-12", epss: 0.1) };
        var first = engine.Evaluate(batch, [], [], Noon);
        var a = Assert.Single(first);
        Assert.Equal(AlertKind.HighEpss, a.Kind);
        Assert.Contains("CVE-10", a.Body);
        Assert.Contains("CVE-11", a.Body);
        Assert.DoesNotContain("CVE-12", a.Body);

        Assert.Empty(engine.Evaluate([Cve("CVE-13", epss: 0.7)], [], [], Noon.AddMinutes(30)));
        Assert.Single(engine.Evaluate([Cve("CVE-14", epss: 0.7)], [], [], Noon.AddMinutes(61)));
    }

    [Fact]
    public void High_epss_suppressed_in_quiet_hours_without_consuming_the_hourly_slot()
    {
        var engine = Engine();
        Assert.Empty(engine.Evaluate([Cve("CVE-20", epss: 0.9)], [], [], Night));
        Assert.Single(engine.Evaluate([Cve("CVE-20", epss: 0.9)], [], [], Noon.AddDays(1)));
    }

    [Fact]
    public void Major_news_is_grouped_and_quiet_hours_suppress_it()
    {
        var news = new[]
        {
            new NewsItem { Id = 1, Url = "u1", Source = "S", Title = "Giant breach", Tags = "breach,major" },
            new NewsItem { Id = 2, Url = "u2", Source = "S", Title = "Another", Tags = "MAJOR" },
            new NewsItem { Id = 3, Url = "u3", Source = "S", Title = "Minor", Tags = "phishing" },
        };
        var alerts = Engine().Evaluate([], news, [], Noon);
        var a = Assert.Single(alerts);
        Assert.Equal(AlertKind.BigNews, a.Kind);
        Assert.Contains("Giant breach", a.Body);
        Assert.Contains("Another", a.Body);
        Assert.DoesNotContain("Minor", a.Body);
        Assert.Empty(Engine().Evaluate([], news, [], Night));

        var single = Assert.Single(Engine().Evaluate([], [news[0]], [], Noon));
        Assert.Equal(1, single.NewsId);
    }

    [Theory]
    [InlineData(22, 0, true)]
    [InlineData(23, 59, true)]
    [InlineData(0, 0, true)]
    [InlineData(5, 59, true)]
    [InlineData(6, 0, false)]
    [InlineData(12, 0, false)]
    [InlineData(21, 59, false)]
    public void Quiet_hours_wrap_midnight(int h, int m, bool quiet) =>
        Assert.Equal(quiet, AlertEngine.IsQuietHours(new TimeSpan(h, m, 0), new TimeOnly(22, 0), new TimeOnly(6, 0)));

    [Fact]
    public void Quiet_hours_same_day_window_and_empty_window()
    {
        Assert.True(AlertEngine.IsQuietHours(new TimeSpan(13, 0, 0), new TimeOnly(12, 0), new TimeOnly(14, 0)));
        Assert.False(AlertEngine.IsQuietHours(new TimeSpan(15, 0, 0), new TimeOnly(12, 0), new TimeOnly(14, 0)));
        Assert.False(AlertEngine.IsQuietHours(new TimeSpan(3, 0, 0), new TimeOnly(0, 0), new TimeOnly(0, 0)));
    }

    [Fact]
    public void Uses_custom_quiet_settings_from_provider()
    {
        var settings = new AppSettings { QuietStart = new TimeOnly(11, 0), QuietEnd = new TimeOnly(13, 0) };
        var engine = new AlertEngine(() => settings);
        Assert.Empty(engine.Evaluate([Cve("CVE-30", 9.9)], [], Microsoft, Noon));
        Assert.Single(engine.Evaluate([Cve("CVE-30", 9.9)], [], Microsoft, Night));
    }
}
