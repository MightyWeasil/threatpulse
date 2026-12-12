using System.Net;
using System.Text;
using ThreatPulse.Core.Ai;
using ThreatPulse.Core.Data;
using ThreatPulse.Core.LocalAi;
using ThreatPulse.Core.Models;

namespace ThreatPulse.Core.Tests.Ai;

public sealed class StubHandler(Func<HttpRequestMessage, string?, HttpResponseMessage> respond) : HttpMessageHandler
{
    public List<(HttpRequestMessage Request, string? Body)> Calls { get; } = [];
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        var body = request.Content is null ? null : await request.Content.ReadAsStringAsync(ct);
        Calls.Add((request, body));
        return respond(request, body);
    }

    public static HttpResponseMessage Json(string json, HttpStatusCode code = HttpStatusCode.OK) =>
        new(code) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
}

public sealed class FakeEngine : ILocalEngine
{
    public EngineState State { get; set; } = EngineState.Ready;
    public Uri? BaseUrl { get; set; } = new("http://127.0.0.1:9/");
    public ModelInfo? LoadedModel { get; set; } = ModelCatalog.Tiny;
    public int EnsureCalls, Begins, Drained, Stops;
    public bool Paused;
    public bool Ollama;
    public bool IsOllama => Ollama;
    public string? Name;
    public string? ModelName => Name ?? LoadedModel?.Id;
    public void SetPaused(bool paused) => Paused = paused;
    public void QueueDrained() => Drained++;
    public event EventHandler<EngineState>? StateChanged { add { } remove { } }
    public Task StartAsync(ModelInfo model, CancellationToken ct = default) => Task.CompletedTask;
    public Task StopAsync() { Stops++; return Task.CompletedTask; }
    public Task EnsureRunningAsync(CancellationToken ct = default) { if (Paused) throw new EnginePausedException(); EnsureCalls++; return Task.CompletedTask; }
    public IDisposable BeginRequest() { Begins++; return new Noop(); }
    public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    private sealed class Noop : IDisposable { public void Dispose() { } }
}

public sealed class FakeSummarizer(AiProviderKind kind, string name = "fake") : ISummarizer
{
    public AiProviderKind Kind { get; } = kind;
    public string DisplayName { get; } = name;
    public bool Available = true;
    public Exception? Throw;
    public int Calls;
    public string? FixedVersion, Kb;
    public IReadOnlyList<CveRecord>? BriefingCves;
    public IReadOnlyList<NewsItem>? BriefingNews;
    public Task<bool> IsAvailableAsync(CancellationToken ct = default) => Task.FromResult(Available);
    private void Check() { Calls++; if (Throw is not null) throw Throw; }
    public Task<CveSummaryResult> SummarizeCveAsync(CveRecord cve, CancellationToken ct = default) { Check(); return Task.FromResult(new CveSummaryResult("sum " + cve.CveId, DisplayName, FixedVersion, Kb)); }
    public Task<NewsSummaryResult> SummarizeNewsAsync(NewsItem item, CancellationToken ct = default) { Check(); return Task.FromResult(new NewsSummaryResult("news " + item.Id, ["malware"], ["CVE-2024-0001"], [], DisplayName)); }
    public Task<string> WriteBriefingAsync(IReadOnlyList<CveRecord> cves, IReadOnlyList<NewsItem> news, DateOnly date, CancellationToken ct = default)
    { Check(); BriefingCves = cves; BriefingNews = news; return Task.FromResult("## Top 5\n1. x"); }
    public Task<string> AskAsync(CveRecord cve, IReadOnlyList<NewsItem> related, string question, CancellationToken ct = default) { Check(); return Task.FromResult("answer"); }
}

public sealed class FakeCves : ICveRepository
{
    public List<CveRecord> Pending = [];
    public List<CveRecord> Kev = [];
    public List<CveRecord> Recent = [];
    public Dictionary<string, (string Summary, string Model)> Saved = [];
    public Dictionary<string, (string Action, string Source)> Actions = [];
    public Task SetRecommendedActionAsync(string cveId, string action, string source, CancellationToken ct = default) { Actions[cveId] = (action, source); return Task.CompletedTask; }
    public Task<IReadOnlyList<CveRecord>> GetNeedingSummaryAsync(int limit, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<CveRecord>>(Pending.Where(c => !Saved.ContainsKey(c.CveId)).Take(limit).ToList());
    public Task SetSummaryAsync(string cveId, string summary, string model, CancellationToken ct = default) { Saved[cveId] = (summary, model); return Task.CompletedTask; }
    public Task<IReadOnlyList<CveRecord>> GetKevAsync(int limit = 500, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<CveRecord>>(Kev);
    public Task<IReadOnlyList<CveRecord>> QueryAsync(FeedQuery query, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<CveRecord>>(Recent.Where(c => query.Since is null || c.Published >= query.Since).ToList());
    public Task UpsertAsync(IEnumerable<CveRecord> cves, CancellationToken ct = default) => throw new NotImplementedException();
    public Task<CveRecord?> GetAsync(string cveId, CancellationToken ct = default) => throw new NotImplementedException();
    public Task<IReadOnlyList<CveRecord>> GetManyAsync(IEnumerable<string> cveIds, CancellationToken ct = default) => throw new NotImplementedException();
    public Task<IReadOnlyList<string>> GetRecentIdsAsync(TimeSpan window, CancellationToken ct = default) => throw new NotImplementedException();
    public Task SetKevAsync(IEnumerable<KevEntry> entries, CancellationToken ct = default) => throw new NotImplementedException();
    public Task SetEpssAsync(IEnumerable<EpssScore> scores, CancellationToken ct = default) => throw new NotImplementedException();
    public Task MarkReadAsync(string cveId, bool read, CancellationToken ct = default) => throw new NotImplementedException();
    public Task SetPinnedAsync(string cveId, bool pinned, CancellationToken ct = default) => throw new NotImplementedException();
    public Task<int> CountUnreadCriticalAsync(CancellationToken ct = default) => throw new NotImplementedException();
}

public sealed class FakeNews : INewsRepository
{
    public List<NewsItem> Pending = [];
    public List<NewsItem> Recent = [];
    public Dictionary<long, (string Summary, string Tags, string Model, string[] Cves)> Saved = [];
    public Task<IReadOnlyList<NewsItem>> GetNeedingSummaryAsync(int limit, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<NewsItem>>(Pending.Where(n => !Saved.ContainsKey(n.Id)).Take(limit).ToList());
    public Task SetSummaryAsync(long id, string summary, string tags, string model, IEnumerable<string> linkedCves, CancellationToken ct = default)
    { Saved[id] = (summary, tags, model, linkedCves.ToArray()); return Task.CompletedTask; }
    public Task<IReadOnlyList<NewsItem>> QueryAsync(FeedQuery query, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<NewsItem>>(Recent.Where(n => query.Since is null || n.Published >= query.Since).ToList());
    public Task<IReadOnlyList<NewsItem>> InsertNewAsync(IEnumerable<NewsItem> items, CancellationToken ct = default) => throw new NotImplementedException();
    public Task<NewsItem?> GetAsync(long id, CancellationToken ct = default) => throw new NotImplementedException();
    public Task<IReadOnlyList<NewsItem>> GetForCveAsync(string cveId, CancellationToken ct = default) => throw new NotImplementedException();
    public Task MarkReadAsync(long id, bool read, CancellationToken ct = default) => throw new NotImplementedException();
}

public sealed class FakeBriefings : IBriefingRepository
{
    public List<Briefing> Saved = [];
    public Task SaveAsync(Briefing briefing, CancellationToken ct = default) { Saved.Add(briefing); return Task.CompletedTask; }
    public Task<Briefing?> GetAsync(DateOnly date, CancellationToken ct = default) => Task.FromResult(Saved.FirstOrDefault(b => b.Date == date));
    public Task<IReadOnlyList<Briefing>> GetRecentAsync(int count, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<Briefing>>(Saved);
}
