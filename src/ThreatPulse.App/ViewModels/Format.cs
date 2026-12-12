using System.Globalization;
using Avalonia.Media;
using Avalonia.Media.Immutable;
using ThreatPulse.App.Services;
using ThreatPulse.Core.Models;

namespace ThreatPulse.App.ViewModels;

/// <summary>Display helpers shared by view models.</summary>
public static class Format
{
    public static string Relative(DateTimeOffset when, DateTimeOffset? now = null)
    {
        var d = (now ?? DateTimeOffset.Now) - when;
        if (d < TimeSpan.Zero) d = TimeSpan.Zero;
        if (d.TotalMinutes < 1) return "just now";
        if (d.TotalMinutes < 60) return $"{(int)d.TotalMinutes} min ago";
        if (d.TotalHours < 48) return $"{(int)d.TotalHours} h ago";
        if (d.TotalDays < 60) return $"{(int)d.TotalDays} d ago";
        return when.ToLocalTime().ToString("d MMM yyyy", CultureInfo.CurrentCulture);
    }

    public static string Exact(DateTimeOffset when) =>
        when.ToLocalTime().ToString("dddd, d MMMM yyyy 'at' HH:mm", CultureInfo.CurrentCulture);

    public static string ShortDate(DateOnly d) => d.ToString("d MMM", CultureInfo.CurrentCulture);
    public static string ShortDate(DateOnly? d) => d is null ? "-" : ShortDate(d.Value);

    private static readonly Dictionary<string, string> Special = new(StringComparer.OrdinalIgnoreCase)
    {
        ["ios"] = "IOS", ["xe"] = "XE", ["asa"] = "ASA", ["pan-os"] = "PAN-OS", ["esxi"] = "ESXi", ["fortios"] = "FortiOS",
        ["ce/ee"] = "CE/EE", ["idrac"] = "iDRAC", ["idrac9"] = "iDRAC9", ["macos"] = "macOS", ["netscaler"] = "NetScaler",
        ["moveit"] = "MOVEit", ["mysql"] = "MySQL", ["sonicos"] = "SonicOS", ["gitlab"] = "GitLab", ["sharepoint"] = "SharePoint",
        ["fortimanager"] = "FortiManager", ["ivanti"] = "Ivanti", ["vmware"] = "VMware", ["ios"] = "IOS", ["webkit"] = "WebKit",
        ["adc"] = "ADC", ["sap"] = "SAP", ["ibm"] = "IBM", ["hp"] = "HP", ["tp-link"] = "TP-Link", ["d-link"] = "D-Link",
    };

    public static string TitleCase(string s) =>
        string.Join(' ', s.Split(' ', StringSplitOptions.RemoveEmptyEntries).Select(w =>
            Special.TryGetValue(w, out var sp) ? sp : char.ToUpperInvariant(w[0]) + w[1..]));

    /// <summary>Comma-separated lower-case names -> "Palo Alto Networks, Cisco".</summary>
    public static IReadOnlyList<string> Names(string commaSeparated) =>
        commaSeparated.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(TitleCase).Distinct().ToList();

    public static string VendorProduct(CveRecord c)
    {
        var v = Names(c.Vendors).Take(2);
        var p = Names(c.Products).Take(2);
        var vs = string.Join(", ", v);
        var ps = string.Join(", ", p);
        return vs.Length > 0 && ps.Length > 0 ? $"{vs} · {ps}" : vs.Length > 0 ? vs : ps.Length > 0 ? ps : "Unknown vendor";
    }

    public static string Epss(double? e) => e is null ? "-" : e.Value >= 0.1 ? $"{e.Value * 100:0}%" : $"{e.Value * 100:0.0}%";

    public static string Bytes(long b) => b switch
    {
        >= 1L << 30 => $"{b / (double)(1L << 30):0.0} GB",
        >= 1L << 20 => $"{b / (double)(1L << 20):0} MB",
        _ => $"{b / 1024.0:0} KB",
    };

    public static string Gb(long b) => $"{Math.Round(b / (double)(1L << 30)):0} GB";

    private static readonly IBrush Crit = new ImmutableSolidColorBrush(Color.Parse("#B91C1C"));
    private static readonly IBrush High = new ImmutableSolidColorBrush(Color.Parse("#C2410C"));
    private static readonly IBrush Med = new ImmutableSolidColorBrush(Color.Parse("#A16207"));
    private static readonly IBrush Low = new ImmutableSolidColorBrush(Color.Parse("#15803D"));
    private static readonly IBrush None = new ImmutableSolidColorBrush(Color.Parse("#6B7280"));

    public static IBrush SeverityBrush(Severity s) => s switch
    {
        Severity.Critical => Crit,
        Severity.High => High,
        Severity.Medium => Med,
        Severity.Low => Low,
        _ => None,
    };

    public static string SeverityLabel(CveRecord c) =>
        c.Severity == Severity.None ? "No score" : c.CvssScore is { } s ? $"{c.Severity} {s:0.0}" : c.Severity.ToString();

    public static string SeverityTip(Severity s) => Glossary.Get("Glossary.Severity." + s);

    /// <summary>
    /// True for CVEs the background worker summarises on its own (mirrors CveRepository.GetNeedingSummaryAsync):
    /// KEV additions of the last 30 days, or High/Critical CVEs published in the last 3 days.
    /// </summary>
    public static bool IsAutoSummarized(CveRecord c, DateTimeOffset? now = null)
    {
        var t = now ?? DateTimeOffset.Now;
        if (c.InKev && c.KevDateAdded is { } added && added >= DateOnly.FromDateTime(t.AddDays(-30).Date)) return true;
        return c.Severity >= Severity.High && c.Published >= t.AddDays(-3);
    }

    public static bool ShowsRecommendedAction(CveRecord c) =>
        !string.IsNullOrWhiteSpace(c.RecommendedAction) && (c.Severity >= Severity.High || c.InKev);

    public static bool IsAiAction(CveRecord c) => string.Equals(c.RecommendedActionSource, "ai", StringComparison.OrdinalIgnoreCase);

    public static string ActionSourceText(string? source) => source?.ToLowerInvariant() switch
    {
        "cna" => "the vendor's CVE record",
        "nvd" => "NVD",
        "msrc" => "Microsoft Security Response Center",
        "kev" => "CISA's KEV catalog",
        "ai" => "AI-extracted from the description. Verify it in the vendor advisory",
        _ => "",
    };

    /// <summary>"KB5071234" -> support page URL.</summary>
    public static string? KbUrl(string? kb)
    {
        if (string.IsNullOrWhiteSpace(kb)) return null;
        var n = kb.Trim();
        if (n.StartsWith("KB", StringComparison.OrdinalIgnoreCase)) n = n[2..];
        return n.Length > 0 && n.All(char.IsDigit) ? $"https://support.microsoft.com/help/{n}" : null;
    }

    /// <summary>"Windows 11 24H2" + vendor "Microsoft" -> "Microsoft · Windows 11 24H2".</summary>
    public static string FixProduct(FixedVersion f)
    {
        var v = string.IsNullOrWhiteSpace(f.Vendor) ? "" : (f.Vendor.Any(char.IsUpper) ? f.Vendor : TitleCase(f.Vendor));
        var p = f.Product ?? "";
        return v.Length == 0 ? p : p.Length == 0 ? v : p.StartsWith(v, StringComparison.OrdinalIgnoreCase) ? p : $"{v} · {p}";
    }
}
