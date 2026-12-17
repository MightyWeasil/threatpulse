using System.Globalization;
using ThreatPulse.Core.Models;

namespace ThreatPulse.App.ViewModels;

/// <summary>Which part of the CVE page a change touches (drives the accent outline + NEW tag).</summary>
[Flags]
public enum ChangeTarget
{
    None = 0, Kev = 1, Severity = 2, Epss = 4, Fix = 8, Description = 16, References = 32, Related = 64, Details = 128,
}

/// <summary>Plain-English wording for recorded CVE changes: banner lines, short "Updated" reasons and highlight targets.</summary>
public static class ChangeFormat
{
    /// <summary>Short reason for the "Updated" tag on a card: "now exploited", "severity raised", ...</summary>
    public static string ShortReason(CveChange c) => c.Kind switch
    {
        CveChangeKind.AddedToKev => "now exploited",
        CveChangeKind.RansomwareUse => "ransomware use",
        CveChangeKind.Rejected => "rejected",
        CveChangeKind.SeverityRaised => "severity raised",
        CveChangeKind.SeverityLowered => "severity lowered",
        CveChangeKind.FixAvailable => "fix available",
        CveChangeKind.RecommendedActionChanged => "action changed",
        CveChangeKind.NewWatchlistProduct => "new affected product",
        CveChangeKind.EpssRose => "EPSS up",
        CveChangeKind.ExploitReference => "exploit reference",
        CveChangeKind.DescriptionChanged => "description changed",
        CveChangeKind.NewReferences => "new references",
        CveChangeKind.RelatedNews => "in the news",
        _ => "updated",
    };

    /// <summary>Headline for a change, e.g. "Added to CISA KEV" or "Severity raised".</summary>
    public static string Label(CveChange c) => c.Kind switch
    {
        CveChangeKind.AddedToKev => "Added to CISA KEV",
        CveChangeKind.RansomwareUse => "Now used in ransomware campaigns",
        CveChangeKind.Rejected => "Rejected or withdrawn",
        CveChangeKind.SeverityRaised => "Severity raised",
        CveChangeKind.SeverityLowered => "Severity lowered",
        CveChangeKind.FixAvailable => "Fix available",
        CveChangeKind.RecommendedActionChanged => "Recommended action changed",
        CveChangeKind.NewWatchlistProduct => "New affected product",
        CveChangeKind.EpssRose => "EPSS rose",
        CveChangeKind.ExploitReference => "Exploit or PoC reference added",
        CveChangeKind.DescriptionChanged => "Description changed",
        CveChangeKind.NewReferences => "New references",
        CveChangeKind.RelatedNews => "New related news story",
        _ => string.IsNullOrWhiteSpace(c.Field) ? "Updated" : c.Field,
    };

    /// <summary>"old → new" (or just the new value) for the change, "" when nothing useful is stored.</summary>
    public static string Delta(CveChange c)
    {
        var o = Clip(c.OldValue); var n = Clip(c.NewValue);
        if (c.Kind is CveChangeKind.DescriptionChanged or CveChangeKind.NewReferences or CveChangeKind.RelatedNews or CveChangeKind.ExploitReference)
            return n.Length > 0 && c.Kind != CveChangeKind.DescriptionChanged ? n : "";
        if (o.Length > 0 && n.Length > 0) return $"{o} → {n}";
        return n.Length > 0 ? n : "";
    }

    /// <summary>One line for lists: "Severity raised: 7.5 → 9.8".</summary>
    public static string Line(CveChange c) => ThreatPulse.Core.Alerts.ChangeText.Line(c);

    public static string When(CveChange c) => Format.Relative(c.ChangedAt);

    /// <summary>Icon resource key (see Styles/Icons).</summary>
    public static string IconKey(CveChange c) => c.Kind switch
    {
        CveChangeKind.AddedToKev or CveChangeKind.RansomwareUse or CveChangeKind.ExploitReference => "IconWarning",
        CveChangeKind.FixAvailable or CveChangeKind.RecommendedActionChanged => "IconCheck",
        CveChangeKind.RelatedNews => "IconFeed",
        CveChangeKind.DescriptionChanged or CveChangeKind.NewReferences => "IconDoc",
        _ => "IconShield",
    };

    public static ChangeTarget TargetOf(CveChange c) => c.Kind switch
    {
        CveChangeKind.AddedToKev or CveChangeKind.RansomwareUse => ChangeTarget.Kev,
        CveChangeKind.SeverityRaised or CveChangeKind.SeverityLowered => ChangeTarget.Severity,
        CveChangeKind.EpssRose => ChangeTarget.Epss,
        CveChangeKind.FixAvailable or CveChangeKind.RecommendedActionChanged => ChangeTarget.Fix,
        CveChangeKind.DescriptionChanged => ChangeTarget.Description,
        CveChangeKind.NewReferences or CveChangeKind.ExploitReference => ChangeTarget.References,
        CveChangeKind.RelatedNews => ChangeTarget.Related,
        CveChangeKind.NewWatchlistProduct => ChangeTarget.Details,
        _ => ChangeTarget.None,
    };

    /// <summary>Order the page scrolls to: first highlighted block from the top of the page.</summary>
    public static readonly ChangeTarget[] PageOrder =
        [ChangeTarget.Kev, ChangeTarget.Severity, ChangeTarget.Epss, ChangeTarget.Fix, ChangeTarget.Description, ChangeTarget.Details, ChangeTarget.References, ChangeTarget.Related];

    private static string Clip(string? s)
    {
        if (string.IsNullOrWhiteSpace(s)) return "";
        s = s.Trim().Replace('\n', ' ');
        return s.Length > 120 ? s[..119] + "…" : s;
    }

    public static string DateText(DateTimeOffset d) => d.ToLocalTime().ToString("d MMM yyyy", CultureInfo.CurrentCulture);
}
