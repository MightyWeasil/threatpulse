using System.Net;
using System.Text.RegularExpressions;
using System.Xml;

namespace ThreatPulse.Core.Feeds;

/// <summary>Result of checking a user-supplied feed URL. On success <see cref="Url"/> is the real feed URL (may differ from the input).</summary>
public sealed record FeedValidation(bool Ok, string? Name, int ItemCount, string? Url, string? Error)
{
    public static FeedValidation Fail(string error) => new(false, null, 0, null, error);
}

public interface IFeedValidator
{
    Task<FeedValidation> ValidateAsync(string url, CancellationToken ct = default);
}

/// <summary>Fetches a URL and checks that it is an RSS/Atom feed; if it is a website, tries feed autodiscovery and common feed paths.</summary>
public sealed partial class FeedValidator : IFeedValidator
{
    public static readonly string[] CommonPaths = ["/feed", "/rss", "/feed.xml", "/rss.xml", "/atom.xml"];
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(15);
    private readonly HttpClient _http;

    public FeedValidator(HttpClient http) => _http = http;

    public async Task<FeedValidation> ValidateAsync(string url, CancellationToken ct = default)
    {
        url = (url ?? "").Trim();
        if (url.Length > 0 && !url.Contains("://")) url = "https://" + url;
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https"))
            return FeedValidation.Fail("That is not a valid http(s) address.");

        var (first, body) = await TryFeedAsync(uri, ct);
        if (first.Ok) return first;
        if (first.Error is { } e0 && !e0.StartsWith(NotFeed, StringComparison.Ordinal)) return first; // network / HTTP problem: don't guess further

        // Looks like a website: autodiscovery links in the HTML, then common paths.
        var candidates = new List<Uri>();
        if (body is not null)
            foreach (Match m in AlternateLink().Matches(body))
            {
                var tag = m.Value;
                var type = Attr(tag, "type") ?? "";
                if (!type.Contains("rss", StringComparison.OrdinalIgnoreCase) && !type.Contains("atom", StringComparison.OrdinalIgnoreCase)) continue;
                var href = Attr(tag, "href");
                if (href is not null && Uri.TryCreate(uri, WebUtility.HtmlDecode(href), out var abs) && abs.Scheme is "http" or "https") candidates.Add(abs);
            }
        var root = new Uri(uri.GetLeftPart(UriPartial.Authority));
        foreach (var p in CommonPaths) candidates.Add(new Uri(root, p));
        if (uri.AbsolutePath.Length > 1)
            foreach (var p in CommonPaths) candidates.Add(new Uri(uri.GetLeftPart(UriPartial.Path).TrimEnd('/') + p));

        foreach (var c in candidates.DistinctBy(c => c.ToString()).Take(12))
        {
            ct.ThrowIfCancellationRequested();
            var (r, _) = await TryFeedAsync(c, ct);
            if (r.Ok) return r;
        }
        return FeedValidation.Fail(first.Error ?? NotFeed);
    }

    private const string NotFeed = "That address is not an RSS/Atom feed";

    private async Task<(FeedValidation Result, string? Body)> TryFeedAsync(Uri uri, CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(Timeout);
        try
        {
            using var req = FeedHttp.Get(uri.ToString());
            req.Headers.Accept.ParseAdd("application/rss+xml, application/atom+xml, application/xml;q=0.9, text/xml;q=0.8, text/html;q=0.7, */*;q=0.5");
            using var resp = await _http.SendAsync(req, cts.Token).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
                return (FeedValidation.Fail($"The server answered HTTP {(int)resp.StatusCode} {resp.ReasonPhrase}".Trim() + "."), null);
            var body = await resp.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
            try
            {
                var (title, items) = RssClient.ParseWithTitle(body, "");
                var finalUri = resp.RequestMessage?.RequestUri ?? uri;
                var name = title ?? finalUri.Host;
                return (new FeedValidation(true, name, items.Count, finalUri.ToString(), null), body);
            }
            catch (XmlException)
            {
                return (FeedValidation.Fail(NotFeed + " (no RSS/Atom content found)."), body);
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return (FeedValidation.Fail("The server did not answer in time (timeout)."), null);
        }
        catch (HttpRequestException ex)
        {
            return (FeedValidation.Fail("Could not connect: " + ex.Message), null);
        }
    }

    private static string? Attr(string tag, string name)
    {
        var m = Regex.Match(tag, name + @"\s*=\s*(?:""([^""]*)""|'([^']*)'|([^\s>]+))", RegexOptions.IgnoreCase);
        return m.Success ? (m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Success ? m.Groups[2].Value : m.Groups[3].Value) : null;
    }

    [GeneratedRegex(@"<link\b[^>]*rel\s*=\s*[""']?alternate[""']?[^>]*>", RegexOptions.IgnoreCase)]
    private static partial Regex AlternateLink();
}
