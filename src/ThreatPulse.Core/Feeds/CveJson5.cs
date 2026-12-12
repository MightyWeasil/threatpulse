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

        var refs = new List<string>();
        foreach (var container in all)
            foreach (var r in container.Arr("references"))
                if (r.Str("url") is { Length: > 0 } u && !refs.Contains(u)) refs.Add(u);
        rec.References = string.Join('\n', refs);
        return rec;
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
