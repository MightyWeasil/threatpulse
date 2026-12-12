using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using ThreatPulse.Core.Data;
using ThreatPulse.Core.Models;

namespace ThreatPulse.Core.Ai;

public sealed class BriefingService
{
    private readonly ICveRepository _cves;
    private readonly INewsRepository _news;
    private readonly IBriefingRepository _briefings;
    private readonly ISummarizerRouter _router;
    private readonly TimeProvider _time;
    private readonly ILogger _log;
    private readonly Func<bool>? _isBusy;

    public BriefingService(ICveRepository cves, INewsRepository news, IBriefingRepository briefings, ISummarizerRouter router,
        TimeProvider? time = null, ILogger<BriefingService>? logger = null, Func<bool>? isBusy = null)
    {
        _isBusy = isBusy;
        _cves = cves; _news = news; _briefings = briefings; _router = router;
        _time = time ?? TimeProvider.System;
        _log = (ILogger?)logger ?? NullLogger.Instance;
    }

    public async Task<Briefing> GenerateAsync(DateOnly date, CancellationToken ct = default)
    {
        // Gaming / full screen: don't touch the GPU or the DB-heavy path; the caller retries later.
        if (_isBusy?.Invoke() == true) throw new LocalAi.EnginePausedException("Briefing postponed while a game or full-screen app is in front.");
        var now = _time.GetUtcNow();
        var since = now.AddHours(-24);

        var kev = (await _cves.GetKevAsync(500, ct).ConfigureAwait(false))
            .Where(c => c.KevDateAdded is { } d && d >= date.AddDays(-1)).ToList();
        var recent = await _cves.QueryAsync(new FeedQuery(IncludeNews: false, MinSeverity: Severity.High, Since: since, Limit: 200), ct).ConfigureAwait(false);

        var cves = kev.Concat(recent)
            .GroupBy(c => c.CveId, StringComparer.OrdinalIgnoreCase).Select(g => g.First())
            .OrderByDescending(c => c.InKev).ThenByDescending(c => c.Severity).ThenByDescending(c => c.Epss ?? 0).ThenByDescending(c => c.CvssScore ?? 0)
            .Take(15).ToList();

        var news = (await _news.QueryAsync(new FeedQuery(IncludeCves: false, Since: since, Limit: 100), ct).ConfigureAwait(false))
            .OrderByDescending(n => n.Tags.Contains("major") ? 1 : 0).ThenByDescending(n => n.Tags.Length > 0 ? 1 : 0).ThenByDescending(n => n.Published)
            .Take(15).ToList();

        Briefing briefing;
        if (cves.Count == 0 && news.Count == 0)
        {
            briefing = new Briefing { Date = date, Content = "## Top 5\n\nNothing notable was reported in the last 24 hours.", Model = "", CreatedAt = now };
        }
        else
        {
            var (text, model) = await _router.RunAsync(AiJob.Briefing, async s =>
            {
                var t = await s.WriteBriefingAsync(cves, news, date, ct).ConfigureAwait(false);
                return (t, s.DisplayName);
            }, ct).ConfigureAwait(false);
            briefing = new Briefing { Date = date, Content = text, Model = model, CreatedAt = now };
        }
        await _briefings.SaveAsync(briefing, ct).ConfigureAwait(false);
        _log.LogInformation("Briefing for {Date} saved ({Cves} CVEs, {News} news)", date, cves.Count, news.Count);
        return briefing;
    }
}
