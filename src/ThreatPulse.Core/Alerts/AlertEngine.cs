using ThreatPulse.Core.Models;

namespace ThreatPulse.Core.Alerts;

/// <summary>
/// Turns new/changed CVEs and news into user alerts. Pass the user's LOCAL time as <c>now</c>
/// (quiet hours compare against its time of day).
/// </summary>
public sealed class AlertEngine
{
    public const double CriticalCvss = 9.0;
    public const double HighEpssThreshold = 0.5;
    public static readonly TimeSpan HighEpssCooldown = TimeSpan.FromHours(1);

    private readonly Func<AppSettings> _settings;
    private readonly object _lock = new();
    private DateTimeOffset? _lastHighEpss;

    public AlertEngine(Func<AppSettings> settings) => _settings = settings;
    public AlertEngine(AppSettings settings) : this(() => settings) { }

    /// <param name="changes">
    /// What the sync recorded per CVE (SyncResult.Changes). A CVE with entries is an existing CVE that changed: its alert names the reason
    /// and carries the changes. A CVE without entries is treated as new (generic wording).
    /// </param>
    public IReadOnlyList<Alert> Evaluate(IReadOnlyList<CveRecord> newOrChanged, IReadOnlyList<NewsItem> newNews,
        IReadOnlyList<WatchItem> watchlist, DateTimeOffset now, IReadOnlyDictionary<string, IReadOnlyList<CveChange>>? changes = null)
    {
        var settings = _settings();
        var quiet = IsQuietHours(now.TimeOfDay, settings.QuietStart, settings.QuietEnd);
        var alerts = new List<Alert>();
        var handled = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var cve in newOrChanged)
        {
            if (cve.IsHidden) continue;
            var match = MatchesWatchlist(cve, watchlist);
            if (!match) continue;
            var ch = changes is not null && changes.TryGetValue(cve.CveId, out var l) ? ChangeText.Ordered(l) : [];
            if (ch.Count > 0)
            {
                var alert = ChangeAlert(cve, ch, watchlist, quiet);
                if (alert is not null) alerts.Add(alert);
                handled.Add(cve.CveId); // an existing CVE is alerted for what changed, never with the generic wording
                continue;
            }
            if (cve.InKev)
            {
                alerts.Add(new Alert(AlertKind.ExploitedWatchlist,
                    $"Actively exploited: {cve.CveId}",
                    $"{Headline(cve)} is in the CISA KEV catalog and matches your watchlist." +
                    (cve.KevRansomwareUse ? " Known ransomware use." : ""),
                    cve.CveId));
                handled.Add(cve.CveId);
            }
            else if (!quiet && cve.CvssScore >= CriticalCvss)
            {
                alerts.Add(new Alert(AlertKind.CriticalWatchlist,
                    $"Critical CVE: {cve.CveId} (CVSS {cve.CvssScore:0.0})",
                    $"{Headline(cve)} matches your watchlist.", cve.CveId));
                handled.Add(cve.CveId);
            }
        }

        if (!quiet)
        {
            var epss = newOrChanged.Where(c => c.Epss >= HighEpssThreshold && !handled.Contains(c.CveId) && !c.IsHidden
                                               && !(changes is not null && changes.TryGetValue(c.CveId, out var cc) && cc.Count > 0 && !cc.Any(x => x.Kind == CveChangeKind.EpssRose)))
                .OrderByDescending(c => c.Epss).ToList();
            if (epss.Count > 0)
            {
                lock (_lock)
                {
                    if (_lastHighEpss is null || now - _lastHighEpss >= HighEpssCooldown)
                    {
                        _lastHighEpss = now;
                        var top = epss.Take(5).Select(c => $"{c.CveId} ({c.Epss:P0})");
                        var oneChanges = epss.Count == 1 && changes is not null && changes.TryGetValue(epss[0].CveId, out var ol) ? ChangeText.Ordered(ol) : [];
                        alerts.Add(new Alert(AlertKind.HighEpss,
                            oneChanges.Count > 0 ? ChangeText.Title(epss[0].CveId, oneChanges)
                                : epss.Count == 1 ? $"High exploit probability: {epss[0].CveId}" : $"{epss.Count} CVEs with high exploit probability",
                            oneChanges.Count > 0 ? ChangeText.Body(oneChanges)
                                : "EPSS >= 50%: " + string.Join(", ", top) + (epss.Count > 5 ? ", ..." : ""),
                            epss.Count == 1 ? epss[0].CveId : null) { Changes = oneChanges });
                    }
                }
            }

            var major = newNews.Where(n => HasTag(n.Tags, "major")).ToList();
            if (major.Count > 0)
            {
                alerts.Add(new Alert(AlertKind.BigNews,
                    major.Count == 1 ? major[0].Title : $"{major.Count} major security stories",
                    string.Join("; ", major.Take(5).Select(n => $"{n.Title} ({n.Source})")),
                    NewsId: major.Count == 1 && major[0].Id != 0 ? major[0].Id : null));
            }
        }
        return alerts;
    }

    /// <summary>Alert for an existing watchlist CVE that changed; null when nothing important changed (or quiet hours).</summary>
    private static Alert? ChangeAlert(CveRecord cve, IReadOnlyList<CveChange> ch, IReadOnlyList<WatchItem> watchlist, bool quiet)
    {
        var exploited = ch.Any(c => c.Kind is CveChangeKind.AddedToKev or CveChangeKind.RansomwareUse) && cve.InKev;
        if (!exploited)
        {
            if (quiet) return null;
            if (!ch.Any(c => IsWorthAlerting(cve, c, watchlist))) return null;
        }
        return new Alert(exploited ? AlertKind.ExploitedWatchlist : AlertKind.CriticalWatchlist,
            ChangeText.Title(cve.CveId, ch), ChangeText.Body(ch), cve.CveId) { Changes = ch };
    }

    private static bool IsWorthAlerting(CveRecord cve, CveChange c, IReadOnlyList<WatchItem> watchlist)
    {
        var important = cve.InKev || cve.Severity >= Severity.High;
        switch (c.Kind)
        {
            case CveChangeKind.Rejected: return true;
            case CveChangeKind.SeverityRaised:
                return double.TryParse(c.OldValue, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var o)
                       && double.TryParse(c.NewValue, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var n)
                       && SeverityExtensions.FromCvss(n) > SeverityExtensions.FromCvss(o) && SeverityExtensions.FromCvss(n) >= Severity.High;
            case CveChangeKind.FixAvailable:
            case CveChangeKind.RecommendedActionChanged:
            case CveChangeKind.ExploitReference: return important;
            case CveChangeKind.EpssRose: return cve.Epss >= HighEpssThreshold;
            case CveChangeKind.NewWatchlistProduct:
                var added = (c.NewValue ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                return watchlist.Any(w => w.Kind is WatchKind.Vendor or WatchKind.Product
                                          && added.Any(a => string.Equals(a, w.Value.Trim(), StringComparison.OrdinalIgnoreCase)));
            default: return false;
        }
    }

    public static bool IsQuietHours(TimeSpan t, TimeOnly start, TimeOnly end)
    {
        var s = start.ToTimeSpan();
        var e = end.ToTimeSpan();
        if (s == e) return false;
        return s < e ? t >= s && t < e : t >= s || t < e;
    }

    public static bool MatchesWatchlist(CveRecord cve, IEnumerable<WatchItem> watchlist)
    {
        foreach (var w in watchlist)
        {
            var v = w.Value.Trim();
            if (v.Length == 0) continue;
            switch (w.Kind)
            {
                case WatchKind.Vendor when CsvContains(cve.Vendors, v):
                case WatchKind.Product when CsvContains(cve.Products, v):
                case WatchKind.Keyword when Has(cve.Title, v) || Has(cve.Description, v):
                    return true;
            }
        }
        return false;
    }

    private static bool CsvContains(string csv, string value) =>
        csv.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
           .Any(x => string.Equals(x, value, StringComparison.OrdinalIgnoreCase));

    private static bool Has(string? text, string value) =>
        text is not null && text.Contains(value, StringComparison.OrdinalIgnoreCase);

    private static bool HasTag(string tags, string tag) => CsvContains(tags, tag);

    private static string Headline(CveRecord c)
    {
        var what = !string.IsNullOrWhiteSpace(c.Title) ? c.Title! : c.Description;
        if (what.Length > 160) what = what[..160] + "...";
        return what.Length == 0 ? c.CveId : what;
    }
}
