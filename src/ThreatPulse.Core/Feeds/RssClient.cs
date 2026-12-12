using System.Net;
using System.ServiceModel.Syndication;
using System.Text.RegularExpressions;
using System.Xml;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using ThreatPulse.Core.Models;

namespace ThreatPulse.Core.Feeds;

public sealed partial class RssClient : IRssClient
{
    public const int SnippetMax = 500;
    private readonly HttpClient _http;
    private readonly ILogger _log;

    public RssClient(HttpClient http, ILogger<RssClient>? logger = null)
    {
        _http = http;
        _log = (ILogger?)logger ?? NullLogger.Instance;
    }

    public async Task<IReadOnlyList<NewsItem>> FetchAsync(FeedSource source, CancellationToken ct = default)
    {
        string xml;
        using (var req = FeedHttp.Get(source.Url))
        {
            req.Headers.Accept.ParseAdd("application/rss+xml, application/atom+xml, application/xml;q=0.9, text/xml;q=0.8, */*;q=0.5");
            using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
            resp.EnsureSuccessStatusCode();
            xml = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        }
        try { return Parse(xml, source.Name); }
        catch (XmlException ex)
        {
            _log.LogWarning(ex, "Feed {Feed} is not valid XML; skipping", source.Name);
            return [];
        }
    }

    /// <summary>Parses RSS 2.0 or Atom. Throws XmlException on malformed XML (FetchAsync catches it).</summary>
    public static IReadOnlyList<NewsItem> Parse(string xml, string sourceName) => ParseWithTitle(xml, sourceName).Items;

    /// <summary>Like <see cref="Parse"/> but also returns the feed's own title (null if it has none).</summary>
    public static (string? Title, IReadOnlyList<NewsItem> Items) ParseWithTitle(string xml, string sourceName)
    {
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Ignore, XmlResolver = null, IgnoreWhitespace = true };
        using var sr = new StringReader(xml.TrimStart('﻿', ' ', '\r', '\n', '\t'));
        using var reader = XmlReader.Create(sr, settings);
        SyndicationFeed feed;
        try { feed = SyndicationFeed.Load(reader); }
        catch (XmlException) { throw; }
        catch (Exception ex) when (ex is not XmlException)
        {
            throw new XmlException("Unsupported feed format: " + ex.Message, ex);
        }

        var items = new List<NewsItem>();
        foreach (var it in feed.Items)
        {
            var link = it.Links.FirstOrDefault(l => l.Uri is { IsAbsoluteUri: true } && (l.RelationshipType is null or "" or "alternate"))
                       ?? it.Links.FirstOrDefault(l => l.Uri is { IsAbsoluteUri: true });
            var url = link?.Uri?.ToString();
            if (string.IsNullOrWhiteSpace(url) && Uri.TryCreate(it.Id, UriKind.Absolute, out var idUri) && idUri.Scheme.StartsWith("http"))
                url = idUri.ToString();
            if (string.IsNullOrWhiteSpace(url)) continue;

            var title = HtmlText.Strip(it.Title?.Text, 300);
            if (title.Length == 0) continue;
            var raw = it.Summary?.Text;
            if (string.IsNullOrWhiteSpace(raw) && it.Content is TextSyndicationContent tc) raw = tc.Text;
            var published = it.PublishDate != default ? it.PublishDate
                : it.LastUpdatedTime != default ? it.LastUpdatedTime
                : DateTimeOffset.UtcNow;
            items.Add(new NewsItem
            {
                Url = url!,
                Source = sourceName,
                Title = title,
                Published = published.ToUniversalTime(),
                Snippet = HtmlText.Strip(raw, SnippetMax),
            });
        }
        var title0 = HtmlText.Strip(feed.Title?.Text, 120);
        return (title0.Length == 0 ? null : title0, items);
    }
}

public static partial class HtmlText
{
    /// <summary>Removes tags/scripts, decodes entities, collapses whitespace, caps length (adds an ellipsis only if cut).</summary>
    public static string Strip(string? html, int max)
    {
        if (string.IsNullOrEmpty(html)) return "";
        var s = ScriptStyle().Replace(html, " ");
        s = Tags().Replace(s, " ");
        s = WebUtility.HtmlDecode(s);
        s = Ws().Replace(s, " ").Trim();
        return s.Length <= max ? s : s[..max];
    }

    [GeneratedRegex(@"<(script|style)\b.*?</\1\s*>", RegexOptions.IgnoreCase | RegexOptions.Singleline)]
    private static partial Regex ScriptStyle();
    [GeneratedRegex(@"<[^>]*>")]
    private static partial Regex Tags();
    [GeneratedRegex(@"\s+")]
    private static partial Regex Ws();
}
