using System.Net;
using System.Text;
using ThreatPulse.Core.Feeds;
using Xunit;

namespace ThreatPulse.Core.Tests;

public class FeedValidatorTests
{
    private static HttpResponseMessage Html(string b) => new(HttpStatusCode.OK) { Content = new StringContent(b, Encoding.UTF8, "text/html") };
    private static HttpResponseMessage Status(HttpStatusCode c) => new(c);

    private static FeedValidator V(Func<HttpRequestMessage, HttpResponseMessage> f, out FakeHandler h)
    {
        h = new FakeHandler(f);
        return new FeedValidator(h.Client());
    }

    [Fact]
    public async Task Rss_feed_returns_title_and_count()
    {
        var v = V(_ => FakeHandler.Xml(Fixture.Read("rss-sample.xml")), out _);
        var r = await v.ValidateAsync("https://krebsonsecurity.com/feed/");
        Assert.True(r.Ok);
        Assert.Equal("Krebs on Security", r.Name);
        Assert.True(r.ItemCount > 0);
        Assert.Equal("https://krebsonsecurity.com/feed/", r.Url);
    }

    [Fact]
    public async Task Atom_feed_is_accepted()
    {
        var v = V(_ => FakeHandler.Xml(Fixture.Read("atom-sample.xml")), out _);
        var r = await v.ValidateAsync("https://ex.com/atom");
        Assert.True(r.Ok);
        Assert.Equal("Atom Example", r.Name);
        Assert.Equal(2, r.ItemCount);
    }

    [Fact]
    public async Task Url_without_scheme_gets_https()
    {
        var v = V(_ => FakeHandler.Xml(Fixture.Read("atom-sample.xml")), out var h);
        var r = await v.ValidateAsync("ex.com/atom");
        Assert.True(r.Ok);
        Assert.Equal("https://ex.com/atom", h.Requests[0].RequestUri!.ToString());
    }

    [Fact]
    public async Task Invalid_url_is_rejected_without_a_request()
    {
        var v = V(_ => throw new InvalidOperationException(), out var h);
        var r = await v.ValidateAsync("ftp://x/y");
        Assert.False(r.Ok);
        Assert.Empty(h.Requests);
    }

    [Fact]
    public async Task Website_uses_alternate_link_from_html()
    {
        var v = V(req => req.RequestUri!.AbsolutePath switch
        {
            "/" => Html(Fixture.Read("website-with-feed-link.html")),
            "/blog/posts.xml" => FakeHandler.Xml(Fixture.Read("atom-sample.xml")),
            _ => Status(HttpStatusCode.NotFound),
        }, out var h);
        var r = await v.ValidateAsync("https://blog.example/");
        Assert.True(r.Ok);
        Assert.Equal("https://blog.example/blog/posts.xml", r.Url);
        Assert.Equal(2, h.Requests.Count);
    }

    [Fact]
    public async Task Website_falls_back_to_common_paths()
    {
        var v = V(req => req.RequestUri!.AbsolutePath switch
        {
            "/rss.xml" => FakeHandler.Xml(Fixture.Read("rss-sample.xml")),
            "/" => Html("<html><body>no feed link</body></html>"),
            _ => Status(HttpStatusCode.NotFound),
        }, out var h);
        var r = await v.ValidateAsync("https://site.example");
        Assert.True(r.Ok);
        Assert.Equal("https://site.example/rss.xml", r.Url);
        Assert.Contains(h.Requests, q => q.RequestUri!.AbsolutePath == "/feed");
    }

    [Fact]
    public async Task Html_page_without_any_feed_says_not_a_feed()
    {
        var v = V(_ => Html("<html><body>hello</body></html>"), out _);
        var r = await v.ValidateAsync("https://site.example/about");
        Assert.False(r.Ok);
        Assert.Contains("not an RSS/Atom feed", r.Error);
    }

    [Fact]
    public async Task Http_error_status_is_reported_and_no_guessing()
    {
        var v = V(_ => Status(HttpStatusCode.Forbidden), out var h);
        var r = await v.ValidateAsync("https://site.example/feed");
        Assert.False(r.Ok);
        Assert.Contains("403", r.Error);
        Assert.Single(h.Requests);
    }

    [Fact]
    public async Task Timeout_is_reported()
    {
        var v = new FeedValidator(new HttpClient(new TimeoutHandler()));
        var r = await v.ValidateAsync("https://slow.example/feed");
        Assert.False(r.Ok);
        Assert.Contains("timeout", r.Error, StringComparison.OrdinalIgnoreCase);
    }

    private sealed class TimeoutHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            throw new TaskCanceledException("timeout", new TimeoutException());
    }

    [Fact]
    public async Task Connection_failure_is_reported()
    {
        var v = new FeedValidator(new HttpClient(new ThrowHandler()));
        var r = await v.ValidateAsync("https://gone.example/feed");
        Assert.False(r.Ok);
        Assert.Contains("connect", r.Error, StringComparison.OrdinalIgnoreCase);
    }

    private sealed class ThrowHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            throw new HttpRequestException("No such host is known");
    }
}
