using System.Text.Json;
using ThreatPulse.Core.Models;

namespace ThreatPulse.Core.Feeds;

/// <summary>Parser for CVE JSON 5 records (cvelistV5).</summary>
public static class CveJson5
{
    private static readonly string[] MetricKeys = ["cvssV4_0", "cvssV3_1", "cvssV3_0"];

    /// <summary>Returns null for REJECTED (or malformed) records.</summary>
    public static CveRecord? Parse(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        var meta = root.Obj("cveMetadata");
        if (meta is null) return null;
        var id = meta.Value.Str("cveId");
        if (string.IsNullOrEmpty(id)) return null;
        if (string.Equals(meta.Value.Str("state"), "REJECTED", StringComparison.OrdinalIgnoreCase)) return null;

        var containers = root.Obj("containers");
        var cna = containers?.Obj("cna");
        var adps = containers is { } c ? c.Arr("adp").ToList() : [];

        var published = FeedHttp.Date(meta.Value.Str("datePublished"));
        var updated = FeedHttp.Date(meta.Value.Str("dateUpdated")) ?? published;
        var rec = new CveRecord
        {
            CveId = id.ToUpperInvariant(),
            Published = published ?? updated ?? DateTimeOffset.UtcNow,
            LastModified = updated ?? published ?? DateTimeOffset.UtcNow,
        };

        // Order of preference for containers: CNA first, then ADP (e.g. CISA).
        var all = new List<JsonElement>();
        if (cna is not null) all.Add(cna.Value);
        all.AddRange(adps);

        if (cna is not null)
        {
            rec.Title = cna.Value.Str("title");
            rec.Description = EnglishDescription(cna.Value) ?? "";
        }
        if (rec.Description.Length == 0)
            foreach (var a in adps)
                if (EnglishDescription(a) is { Length: > 0 } d) { rec.Description = d; break; }

        // CVSS: prefer v4.0 > v3.1 > v3.0 in the CNA container, otherwise in ADP containers.
        foreach (var container in all)
        {
            if (TryMetric(container, out var score, out var vector))
            {
                rec.CvssScore = score;
                rec.CvssVector = vector;
                rec.Severity = SeverityExtensions.FromCvss(score);
                break;
            }
        }

        foreach (var container in all)
        {
            var cwe = FirstCwe(container);
            if (cwe is not null) { rec.Cwe = cwe; break; }
        }

        var vendors = new List<string>();
        var products = new List<string>();
        foreach (var container in all)
            foreach (var aff in container.Arr("affected"))
            {
                AddClean(vendors, aff.Str("vendor"));
                AddClean(products, aff.Str("product"));
            }
        rec.Vendors = string.Join(',', vendors);
        rec.Products = string.Join(',', products);

        rec.FixedVersions = DeriveFixedVersions(all);
        RecommendedActions.Apply(rec, ActionSources.Cna);

        var refs = new List<string>();
        foreach (var container in all)
            foreach (var r in container.Arr("references"))
                if (r.Str("url") is { Length: > 0 } u && !refs.Contains(u)) refs.Add(u);
        rec.References = string.Join('\n', refs);
        return rec;
    }

    private const int MaxFixedVersions = 50;
    private static readonly HashSet<string> Placeholders = new(StringComparer.OrdinalIgnoreCase)
        { "*", "0", "n/a", "na", "unknown", "unspecified", "-", "all", "none", "" };

    private static string? Real(string? v) => v is null || Placeholders.Contains(v.Trim()) ? null : v.Trim();

    /// <summary>
    /// Derives per-product fixed versions from <c>affected[].versions[]</c> of the CNA and ADP containers.
    /// lessThan X -> FixedIn X; lessThanOrEqual X -> Note "versions up to X are affected" (unless an "unaffected" version above the range exists).
    /// </summary>
    internal static List<FixedVersion> DeriveFixedVersions(IEnumerable<JsonElement> containers)
    {
        var result = new List<FixedVersion>();
        static string Norm(string s) => new(s.Where(char.IsLetterOrDigit).Select(char.ToLowerInvariant).ToArray());
        var coveredByEarlier = new HashSet<string>();   // products already covered by a previous container (CNA before ADP)
        var coveredNow = new HashSet<string>();
        void Add(FixedVersion f)
        {
            if (result.Count >= MaxFixedVersions || coveredByEarlier.Contains(Norm(f.Product))) return;
            if (result.Any(x => Norm(x.Product) == Norm(f.Product) && x.FixedIn == f.FixedIn && x.Note == f.Note)) return;
            result.Add(f);
            coveredNow.Add(Norm(f.Product));
        }

        foreach (var container in containers)
        {
            coveredNow.Clear();
            foreach (var aff in container.Arr("affected"))
            {
                var vendor = Real(aff.Str("vendor")) ?? "";
                var product = Real(aff.Str("product")) ?? Real(aff.Str("packageName"));
                if (product is null) continue;

                var unaffected = new List<string>();
                var affectedMax = new List<string>();
                var directFixes = new List<string>();
                var upTo = new List<string>();
                foreach (var v in aff.Arr("versions"))
                {
                    var type = v.Str("versionType");
                    if (string.Equals(type, "git", StringComparison.OrdinalIgnoreCase)) continue; // commit hashes, not installable versions
                    var status = v.Str("status") ?? "";
                    var version = Real(v.Str("version"));
                    if (status.Equals("unaffected", StringComparison.OrdinalIgnoreCase))
                    {
                        if (version is not null && Real(v.Str("lessThan")) is null) unaffected.Add(version);
                        continue;
                    }
                    if (!status.Equals("affected", StringComparison.OrdinalIgnoreCase)) continue;

                    var lessThan = Real(v.Str("lessThan"));
                    var lessEq = Real(v.Str("lessThanOrEqual"));
                    var change = v.Arr("changes").Where(c => (c.Str("status") ?? "").Equals("unaffected", StringComparison.OrdinalIgnoreCase))
                        .Select(c => Real(c.Str("at"))).FirstOrDefault(x => x is not null);
                    if (lessThan is not null) directFixes.Add(lessThan);
                    else if (change is not null) directFixes.Add(change);
                    else if (lessEq is not null) { upTo.Add(lessEq); affectedMax.Add(lessEq); }
                    else if (version is not null) affectedMax.Add(version);
                }

                foreach (var fixedIn in directFixes) Add(new FixedVersion(vendor, product, fixedIn));
                if (directFixes.Count > 0) continue;

                // No explicit fix boundary: use the first "unaffected" version above everything affected, if any.
                string? above = null;
                if (affectedMax.Count > 0 && unaffected.Count > 0)
                {
                    var top = affectedMax.Aggregate((a, b) => CompareVersions(a, b) >= 0 ? a : b);
                    above = unaffected.Where(u => CompareVersions(u, top) > 0).OrderBy(u => u, Comparer<string>.Create(CompareVersions)).FirstOrDefault();
                }
                if (above is not null) Add(new FixedVersion(vendor, product, above));
                else if (upTo.Count > 0)
                    Add(new FixedVersion(vendor, product, null, null, RecommendedActions.UpToNote(upTo.Aggregate((a, b) => CompareVersions(a, b) >= 0 ? a : b))));
            }
            coveredByEarlier.UnionWith(coveredNow);
        }
        return result;
    }

    /// <summary>Lenient version comparison: numeric segments numerically, others ordinally; a longer matching prefix is greater.</summary>
    internal static int CompareVersions(string a, string b)
    {
        var x = System.Text.RegularExpressions.Regex.Matches(a, @"\d+|[A-Za-z]+").Select(m => m.Value).ToArray();
        var y = System.Text.RegularExpressions.Regex.Matches(b, @"\d+|[A-Za-z]+").Select(m => m.Value).ToArray();
        for (var i = 0; i < Math.Min(x.Length, y.Length); i++)
        {
            var xn = long.TryParse(x[i], out var nx);
            var yn = long.TryParse(y[i], out var ny);
            var c = xn && yn ? nx.CompareTo(ny) : string.Compare(x[i], y[i], StringComparison.OrdinalIgnoreCase);
            if (c != 0) return c;
        }
        return x.Length.CompareTo(y.Length);
    }

    private static string? EnglishDescription(JsonElement container)
    {
        string? fallback = null;
        foreach (var d in container.Arr("descriptions"))
        {
            var lang = d.Str("lang") ?? "";
            var value = d.Str("value");
            if (string.IsNullOrWhiteSpace(value)) continue;
            if (lang.StartsWith("en", StringComparison.OrdinalIgnoreCase)) return value.Trim();
            fallback ??= value.Trim();
        }
        return fallback;
    }

    private static bool TryMetric(JsonElement container, out double score, out string? vector)
    {
        foreach (var key in MetricKeys)
            foreach (var m in container.Arr("metrics"))
                if (m.Obj(key) is { } cv && cv.Num("baseScore") is { } s)
                {
                    score = s;
                    vector = cv.Str("vectorString");
                    return true;
                }
        score = 0; vector = null;
        return false;
    }

    private static string? FirstCwe(JsonElement container)
    {
        foreach (var pt in container.Arr("problemTypes"))
            foreach (var d in pt.Arr("descriptions"))
            {
                var cwe = d.Str("cweId");
                if (cwe is not null && cwe.StartsWith("CWE-", StringComparison.OrdinalIgnoreCase)) return cwe.ToUpperInvariant();
            }
        return null;
    }

    private static void AddClean(List<string> list, string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return;
        var v = value.Trim().ToLowerInvariant().Replace(",", " ");
        if (v is "n/a" or "unknown" or "-" or "*") return;
        if (!list.Contains(v)) list.Add(v);
    }
}
