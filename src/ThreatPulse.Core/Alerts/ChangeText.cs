using System.Globalization;
using ThreatPulse.Core.Models;

namespace ThreatPulse.Core.Alerts;

/// <summary>Wording for recorded CVE changes. Shared by alert titles/bodies, toasts, the bell panel and emails.</summary>
public static class ChangeText
{
    /// <summary>Most important first (CveChangeKind order).</summary>
    public static IReadOnlyList<CveChange> Ordered(IEnumerable<CveChange> changes) =>
        changes.OrderBy(c => (int)c.Kind).ThenBy(c => c.Id).ToList();

    /// <summary>Alert title: the most important change, plus "and N more changes".</summary>
    public static string Title(string cveId, IReadOnlyList<CveChange> changes)
    {
        var ordered = Ordered(changes);
        if (ordered.Count == 0) return cveId;
        var t = Headline(cveId, ordered[0]);
        var more = ordered.Count - 1;
        return more == 0 ? t : $"{t} and {more} more change{(more == 1 ? "" : "s")}";
    }

    public static string Headline(string id, CveChange c) => c.Kind switch
    {
        CveChangeKind.AddedToKev => $"{id} is now actively exploited",
        CveChangeKind.RansomwareUse => $"{id}: now linked to ransomware campaigns",
        CveChangeKind.Rejected => $"{id} was rejected",
        CveChangeKind.SeverityRaised => $"{id}: severity raised {c.OldValue} \u2192 {Score(c.NewValue)}",
        CveChangeKind.SeverityLowered => $"{id}: severity lowered {c.OldValue} \u2192 {Score(c.NewValue)}",
        CveChangeKind.FixAvailable => $"{id}: fix available \u2013 {c.NewValue}",
        CveChangeKind.RecommendedActionChanged => $"{id}: recommended action changed \u2013 {c.NewValue}",
        CveChangeKind.NewWatchlistProduct => $"{id}: now affects {Short(c.NewValue, 60)}",
        CveChangeKind.EpssRose => $"{id}: EPSS up to {c.NewValue}",
        CveChangeKind.ExploitReference => $"{id}: exploit or proof-of-concept published",
        CveChangeKind.DescriptionChanged => $"{id}: description updated",
        CveChangeKind.NewReferences => $"{id}: new references added",
        CveChangeKind.RelatedNews => $"{id}: new related news",
        _ => $"{id}: {c.Field} changed",
    };

    /// <summary>One line for alert bodies and emails, e.g. "CVSS: 7.5 → 9.8 (Critical)".</summary>
    public static string Line(CveChange c)
    {
        switch (c.Kind)
        {
            case CveChangeKind.AddedToKev: return $"Added to CISA KEV: {c.NewValue}";
            case CveChangeKind.SeverityRaised:
            case CveChangeKind.SeverityLowered: return $"CVSS: {c.OldValue} \u2192 {Score(c.NewValue)}";
            case CveChangeKind.DescriptionChanged: return "Description updated";
            case CveChangeKind.Rejected: return "Status: rejected";
            case CveChangeKind.ExploitReference:
            case CveChangeKind.NewReferences:
            {
                var urls = (c.NewValue ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries);
                var label = c.Kind == CveChangeKind.ExploitReference ? "Exploit/PoC reference" : "New reference";
                return urls.Length == 0 ? label : urls.Length == 1 ? $"{label}: {urls[0]}" : $"{label}s: {urls[0]} (+{urls.Length - 1} more)";
            }
            case CveChangeKind.RelatedNews: return $"Related news: {c.NewValue}";
        }
        return string.IsNullOrEmpty(c.OldValue) ? $"{c.Field}: {c.NewValue}" : $"{c.Field}: {c.OldValue} \u2192 {c.NewValue}";
    }

    public static string Body(IReadOnlyList<CveChange> changes) => string.Join("\n", Ordered(changes).Select(Line));

    /// <summary>"9.8 (Critical)" for a score string; unchanged text if it isn't a number.</summary>
    public static string Score(string? score)
    {
        if (!double.TryParse(score, NumberStyles.Float, CultureInfo.InvariantCulture, out var d)) return score ?? "";
        var band = SeverityExtensions.FromCvss(d);
        return band == Severity.None ? score! : $"{score} ({band})";
    }

    private static string Short(string? s, int max) => s is null ? "" : s.Length <= max ? s : s[..max] + "...";
}
