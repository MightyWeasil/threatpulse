using ThreatPulse.Core.Feeds;
using ThreatPulse.Core.Models;
using ThreatPulse.Core.Sync;
using Xunit;

namespace ThreatPulse.Core.Tests;

public class CustomFeedSyncTests : IDisposable
{
    private readonly TestDb _db = TestDb.CreateAsync().GetAwaiter().GetResult();
    private readonly FakeRss _rss = new();
    private readonly AppSettings _settings = new();
    public void Dispose() => _db.Dispose();

    private SyncEngine Engine(IReadOnlyList<FeedSource>? feeds = null) =>
        new(new FakeCveList(), new FakeNvd(), new FakeKev(), new FakeEpss(), _rss, _db.Cves, _db.News, _db.Kv, () => _settings, null, null, feeds ?? [new("Default A", "https://a/feed")]);

    [Fact]
    public async Task Custom_feeds_are_fetched_with_the_defaults()
    {
        _settings.CustomFeeds.Add(new CustomFeed { Name = "Mine", Url = "https://mine/feed" });
        await Engine().RunOnceAsync();
        Assert.Contains("Default A", _rss.Fetched);
        Assert.Contains("Mine", _rss.Fetched);
    }

    [Fact]
    public async Task Disabled_custom_feed_is_skipped()
    {
        _settings.CustomFeeds.Add(new CustomFeed { Name = "Mine", Url = "https://mine/feed" });
        _settings.DisabledFeeds.Add("mine");
        await Engine().RunOnceAsync();
        Assert.DoesNotContain("Mine", _rss.Fetched);
        Assert.Contains("Default A", _rss.Fetched);
    }

    [Fact]
    public async Task Custom_feed_failure_is_isolated_and_reported()
    {
        _settings.CustomFeeds.Add(new CustomFeed { Name = "Mine", Url = "https://mine/feed" });
        _rss.Failing.Add("Mine");
        var res = await Engine().RunOnceAsync();
        Assert.Contains("Default A", _rss.Fetched);
        Assert.Contains(res.Errors, e => e.StartsWith("Mine:"));
    }

    [Fact]
    public async Task Custom_feed_duplicating_a_default_is_fetched_once()
    {
        _settings.CustomFeeds.Add(new CustomFeed { Name = "Other name", Url = "https://a/feed" });
        await Engine().RunOnceAsync();
        Assert.Single(_rss.Fetched);
    }

    [Fact]
    public async Task Uses_default_news_list_when_none_injected()
    {
        _settings.CustomFeeds.Add(new CustomFeed { Name = "Mine", Url = "https://mine/feed" });
        var e = new SyncEngine(new FakeCveList(), new FakeNvd(), new FakeKev(), new FakeEpss(), _rss, _db.Cves, _db.News, _db.Kv, () => _settings);
        await e.RunOnceAsync();
        Assert.Equal(DefaultFeeds.News.Count + 1, _rss.Fetched.Count);
    }
}
