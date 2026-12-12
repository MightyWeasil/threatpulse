using System.Globalization;
using System.Text.RegularExpressions;
using ThreatPulse.Core.Models;

namespace ThreatPulse.Core.Feeds;

/// <summary>Source names + priority for <see cref="CveRecord.RecommendedActionSource"/>. msrc > cna > nvd > kev > ai.</summary>
public static class ActionSources
{
    public const string Msrc = "msrc", Cna = "cna", Nvd = "nvd", Kev = "kev", Ai = "ai";

    public static int Rank(string? source) => source?.ToLowerInvariant() switch
    {
        Msrc => 5, Cna => 4, Nvd => 3, Kev => 2, Ai => 1, _ => 0,
    };

    /// <summary>SQL expression with the same ordering as <see cref="Rank"/> (used by the repository merge rules).</summary>
    public static string RankSql(string column) =>
        $"(CASE {column} WHEN 'msrc' THEN 5 WHEN 'cna' THEN 4 WHEN 'nvd' THEN 3 WHEN 'kev' THEN 2 WHEN 'ai' THEN 1 ELSE 0 END)";
}

/// <summary>Builds the one-line "Recommended Action" text from structured fix data.</summary>
public static partial class RecommendedActions
{
    public const int MaxLength = 90;
    public const string NotePrefix = "versions up to ";
    public const string NoteSuffix = " are affected";

    /// <summary>Note text for a "lessThanOrEqual X" range.</summary>
    public static string UpToNote(string version) => $"{NotePrefix}{version}{NoteSuffix}";

    /// <summary>One short line, or null when the data holds nothing actionable. <paramref name="released"/> names the month for multi-KB updates.</summary>
    public static string? Build(IReadOnlyList<FixedVersion> fixes, DateTimeOffset? released = null)
    {
        if (fixes.Count == 0) return null;

        // 1. KB articles (Microsoft).
        var kbs = fixes.Select(f => NormalizeKb(f.Kb)).Where(k => k is not null).Select(k => k!)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderByDescending(k => long.TryParse(k.AsSpan(2), out var n) ? n : 0).ToList();
        if (kbs.Count == 1) return $"Install update {kbs[0]}";
        if (kbs.Count > 1)
        {
            var when = released is { } d ? d.UtcDateTime.ToString("MMMM yyyy", CultureInfo.InvariantCulture) : "latest";
            var line = $"Install the {when} security update ({kbs[0]} and {kbs.Count - 1} more)";
            return Clip(line);
        }

        // 2. Fixed versions per product.
        var pairs = fixes.Where(f => !string.IsNullOrWhiteSpace(f.FixedIn) && !string.IsNullOrWhiteSpace(f.Product))
            .Select(f => (Product: f.Product.Trim(), Version: f.FixedIn!.Trim()))
            .Distinct().ToList();
        if (pairs.Count == 1) return Clip($"Install {pairs[0].Product} {pairs[0].Version} or later");
        if (pairs.Count > 1)
        {
            const string prefix = "Install the fixed versions: ";
            var parts = new List<string>();
            foreach (var pr in pairs)
            {
                var items = parts.Append($"{pr.Product} {pr.Version}").ToList();
                var left = pairs.Count - items.Count;
                var candidate = prefix + string.Join(", ", items) + (left > 0 ? $" and {left} more" : "");
                if (candidate.Length > MaxLength && parts.Count > 0) break;
                parts = items;
            }
            var rest = pairs.Count - parts.Count;
            var text = prefix + string.Join(", ", parts) + (rest > 0 ? $" and {rest} more" : "");
            return Clip(text);
        }

        // 3. Only "up to X is affected".
        foreach (var f in fixes)
            if (f.Note is { } n && UpToRegex().Match(n) is { Success: true } m)
                return Clip($"Upgrade to a version later than {m.Groups[1].Value}");
        return null;
    }

    /// <summary>Builds the action from <paramref name="rec"/>.FixedVersions and stores it with <paramref name="source"/> (no-op when nothing actionable).</summary>
    public static void Apply(CveRecord rec, string source, DateTimeOffset? released = null)
    {
        var action = Build(rec.FixedVersions, released ?? rec.Published);
        if (action is null) return;
        rec.RecommendedAction = action;
        rec.RecommendedActionSource = source;
    }

    /// <summary>First sentence of CISA's generic requiredAction, capped at 160 chars. Used only when nothing better exists.</summary>
    public static string? FromKev(string? requiredAction)
    {
        if (string.IsNullOrWhiteSpace(requiredAction)) return null;
        var t = Regex.Replace(requiredAction.Trim(), @"\s+", " ");
        var dot = t.IndexOf(". ", StringComparison.Ordinal);
        if (dot > 20) t = t[..(dot + 1)];
        return t.Length > 160 ? t[..157].TrimEnd() + "..." : t;
    }

    private static string? NormalizeKb(string? kb)
    {
        if (string.IsNullOrWhiteSpace(kb)) return null;
        var digits = new string(kb.Where(char.IsDigit).ToArray());
        return digits.Length == 0 ? null : "KB" + digits;
    }

    private static string Clip(string s) => s.Length <= MaxLength ? s : s[..(MaxLength - 3)].TrimEnd() + "...";

    [GeneratedRegex(@"^versions up to (.+) are affected$")]
    private static partial Regex UpToRegex();
}
