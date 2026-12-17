using System.Globalization;
using System.Text.RegularExpressions;
using ThreatPulse.Core.Models;

namespace ThreatPulse.Core.Sync;

/// <summary>Field names used in <see cref="CveChange.Field"/> (stable; the UI maps highlights by Kind and Field).</summary>
public static class ChangeFields
{
    public const string Kev = "CISA KEV";
    public const string Ransomware = "Ransomware use";
    public const string Cvss = "CVSS";
    public const string Epss = "EPSS";
    public const string Fix = "Fix";
    public const string RecommendedAction = "Recommended action";
    public const string Products = "Affected vendors/products";
    public const string Description = "Description";
    public const string References = "References";
    public const string RelatedNews = "Related news";
    public const string Status = "Status";
}

/// <summary>
/// Compares a stored CVE with its merged (post-upsert / post-KEV / post-EPSS) version and lists what really changed.
/// Cosmetic changes (lastModified bumps, whitespace-only description edits, first-time population of a field) produce nothing.
/// </summary>
public static partial class ChangeDetector
{
    public static readonly double[] EpssThresholds = [0.1, 0.5, 0.9];
    public const double EpssRiseDelta = 0.2;
    private const int MaxText = 2000;

    public static IReadOnlyList<CveChange> Detect(CveRecord old, CveRecord merged, string source, DateTimeOffset at)
    {
        var list = new List<CveChange>();
        var id = merged.CveId;
        void Add(CveChangeKind kind, string field, string? o, string? n) =>
            list.Add(new CveChange(id, kind, field, Trunc(o), Trunc(n), source, at));

        // Rejected / withdrawn.
        var wasRejected = IsRejected(old.Description);
        var nowRejected = IsRejected(merged.Description);
        if (nowRejected && !wasRejected) Add(CveChangeKind.Rejected, ChangeFields.Status, "Published", "Rejected");

        // CISA KEV.
        if (merged.InKev && !old.InKev)
        {
            var text = (merged.KevDateAdded ?? DateOnly.FromDateTime(at.UtcDateTime)).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            if (merged.KevRansomwareUse) text += ", ransomware use: known";
            if (merged.KevDueDate is { } due) text += ", due " + due.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            Add(CveChangeKind.AddedToKev, ChangeFields.Kev, "Not listed", text);
        }
        else if (merged.InKev && old.InKev && merged.KevRansomwareUse && !old.KevRansomwareUse)
            Add(CveChangeKind.RansomwareUse, ChangeFields.Ransomware, "Unknown", "Known");

        // CVSS.
        if (old.CvssScore is { } os && merged.CvssScore is { } ns && Math.Abs(os - ns) >= 0.05)
            Add(ns > os ? CveChangeKind.SeverityRaised : CveChangeKind.SeverityLowered, ChangeFields.Cvss,
                os.ToString("0.0", CultureInfo.InvariantCulture), ns.ToString("0.0", CultureInfo.InvariantCulture));

        // EPSS.
        if (old.Epss is { } oe && merged.Epss is { } ne && ne > oe
            && (EpssThresholds.Any(t => oe < t && ne >= t) || ne - oe >= EpssRiseDelta))
            Add(CveChangeKind.EpssRose, ChangeFields.Epss, Pct(oe), Pct(ne));

        // Fix available / recommended action.
        DetectFix(old, merged, Add);

        // New affected vendors / products (only once there was a baseline).
        var addedProducts = Added(old.Vendors, merged.Vendors, old.Vendors.Length > 0)
            .Concat(Added(old.Products, merged.Products, old.Products.Length > 0)).ToList();
        if (addedProducts.Count > 0)
            Add(CveChangeKind.NewWatchlistProduct, ChangeFields.Products, null, string.Join(", ", addedProducts));

        // Description (a KEV stub's description is just the vulnerability name: its replacement is not a change).
        if (!nowRejected && old.Description.Length > 0 && merged.Description.Length > 0
            && !string.Equals(old.Description, old.Title, StringComparison.Ordinal)
            && Norm(old.Description) != Norm(merged.Description))
            Add(CveChangeKind.DescriptionChanged, ChangeFields.Description, old.Description, merged.Description);

        // References.
        if (old.References.Length > 0)
        {
            var known = UrlSet(old.References);
            var fresh = UrlSet(merged.References).Where(u => !known.Contains(u)).ToList();
            var exploit = fresh.Where(IsExploitLike).ToList();
            var other = fresh.Except(exploit).ToList();
            if (exploit.Count > 0) Add(CveChangeKind.ExploitReference, ChangeFields.References, null, string.Join("\n", exploit.Take(10)));
            if (other.Count > 0) Add(CveChangeKind.NewReferences, ChangeFields.References, null, string.Join("\n", other.Take(10)));
        }

        return list.OrderBy(c => (int)c.Kind).ToList();
    }

    private static void DetectFix(CveRecord old, CveRecord merged, Action<CveChangeKind, string, string?, string?> add)
    {
        var oldKbs = Kbs(old);
        var newKbs = Kbs(merged).Except(oldKbs, StringComparer.OrdinalIgnoreCase).ToList();
        var fixGained = old.FixedVersions.Count == 0 && merged.FixedVersions.Count > 0;
        var actionText = merged.RecommendedAction;
        var weakSource = merged.RecommendedActionSource is "kev" or "ai";
        if (fixGained || newKbs.Count > 0)
        {
            var text = newKbs.Count > 0 ? string.Join(", ", newKbs) : actionText ?? Describe(merged.FixedVersions[0]);
            add(CveChangeKind.FixAvailable, ChangeFields.Fix, null, text);
        }
        else if (actionText is not null && !weakSource
                 && !string.Equals(old.RecommendedAction, actionText, StringComparison.Ordinal))
        {
            if (old.RecommendedAction is null) add(CveChangeKind.FixAvailable, ChangeFields.Fix, null, actionText);
            else add(CveChangeKind.RecommendedActionChanged, ChangeFields.RecommendedAction, old.RecommendedAction, actionText);
        }
    }

    private static string Describe(FixedVersion f) =>
        f.Kb ?? (f.FixedIn is null ? $"{f.Vendor} {f.Product}".Trim() : $"{f.Product} {f.FixedIn}".Trim());

    private static IEnumerable<string> Kbs(CveRecord r) =>
        r.FixedVersions.Where(f => !string.IsNullOrWhiteSpace(f.Kb)).Select(f => f.Kb!.Trim()).Distinct(StringComparer.OrdinalIgnoreCase);

    private static IEnumerable<string> Added(string oldCsv, string newCsv, bool hadBaseline)
    {
        if (!hadBaseline || newCsv.Length == 0) return [];
        // Sources spell names differently ("Veeam Service Provider Console" in KEV, "service provider console"
        // from the CNA): compare letters and digits only and treat containment either way as the same product.
        var known = Split(oldCsv).Select(Squash).Where(s => s.Length > 0).ToList();
        return Split(newCsv)
            .Where(x => Squash(x) is { Length: > 0 } n && !known.Any(k => k == n || k.Contains(n) || n.Contains(k)))
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static string Squash(string s) => new(s.Where(char.IsLetterOrDigit).Select(char.ToLowerInvariant).ToArray());

    private static IEnumerable<string> Split(string csv) =>
        csv.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    private static List<string> UrlSet(string refs) =>
        refs.Split(['\n', '\r'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    /// <summary>exploit-db, packetstorm, GitHub repos named like a PoC, or any URL mentioning "exploit".</summary>
    public static bool IsExploitLike(string url)
    {
        var u = url.ToLowerInvariant();
        if (u.Contains("exploit-db.com") || u.Contains("packetstormsecurity") || u.Contains("exploit")) return true;
        return Uri.TryCreate(url, UriKind.Absolute, out var uri)
               && uri.Host.EndsWith("github.com", StringComparison.OrdinalIgnoreCase)
               && uri.AbsolutePath.Contains("poc", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsRejected(string description) =>
        description.TrimStart().StartsWith("** REJECT **", StringComparison.OrdinalIgnoreCase);

    private static string Norm(string s) => Ws().Replace(s.Trim(), " ");
    private static string Pct(double d) => (d * 100).ToString("0", CultureInfo.InvariantCulture) + "%";
    private static string? Trunc(string? s) => s is { Length: > MaxText } ? s[..MaxText] + "..." : s;

    [GeneratedRegex(@"\s+")]
    private static partial Regex Ws();
}
