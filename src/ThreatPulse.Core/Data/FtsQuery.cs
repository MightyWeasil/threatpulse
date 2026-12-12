using System.Text.RegularExpressions;

namespace ThreatPulse.Core.Data;

internal static partial class FtsQuery
{
    /// <summary>Turns free user text into a safe FTS5 query: every term quoted, prefix-matched, AND-ed.</summary>
    public static string? Build(string? search)
    {
        if (string.IsNullOrWhiteSpace(search)) return null;
        var terms = Splitter().Split(search.Trim())
            .Select(t => t.Replace("\"", ""))
            .Where(t => t.Length > 0)
            .Select(t => "\"" + t + "\"*")
            .ToList();
        return terms.Count == 0 ? null : string.Join(' ', terms);
    }

    [GeneratedRegex(@"\s+")]
    private static partial Regex Splitter();
}
