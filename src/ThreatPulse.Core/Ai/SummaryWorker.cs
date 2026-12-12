using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using ThreatPulse.Core.Data;
using ThreatPulse.Core.LocalAi;

namespace ThreatPulse.Core.Ai;

/// <summary>Summarises pending CVEs and news sequentially through the router.</summary>
public sealed class SummaryWorker
{
    private readonly ICveRepository _cves;
    private readonly INewsRepository _news;
    private readonly ISummarizerRouter _router;
    private readonly AppSettings _settings;
    private readonly Func<bool> _isOnBattery;
    private readonly ILogger _log;

    public int BatchSize { get; set; } = 8;
    public int MaxConsecutiveFailures { get; set; } = 3;

    public SummaryWorker(ICveRepository cves, INewsRepository news, ISummarizerRouter router, AppSettings settings,
        Func<bool>? isOnBattery = null, ILogger<SummaryWorker>? logger = null)
    {
        _cves = cves; _news = news; _router = router; _settings = settings;
        _isOnBattery = isOnBattery ?? PowerStatus.IsOnBattery;
        _log = (ILogger?)logger ?? NullLogger.Instance;
    }

    private bool Paused => _settings.PauseAiOnBattery && _isOnBattery();

    public async Task<int> ProcessPendingAsync(CancellationToken ct = default)
    {
        var done = 0;
        var failures = 0;
        var failedCves = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var failedNews = new HashSet<long>();

        for (var pass = 0; pass < 1; pass++) // one batch of each per call, so callers can refresh the UI between batches
        {
            if (ct.IsCancellationRequested || Paused) return done;
            var batch = (await _cves.GetNeedingSummaryAsync(BatchSize, ct).ConfigureAwait(false))
                .Where(c => !failedCves.Contains(c.CveId)).ToList();
            if (batch.Count == 0) break;
            foreach (var cve in batch)
            {
                if (ct.IsCancellationRequested || Paused) return done;
                try
                {
                    var r = await _router.RunAsync(AiJob.CveSummary, s => s.SummarizeCveAsync(cve, ct), ct).ConfigureAwait(false);
                    await _cves.SetSummaryAsync(cve.CveId, r.Summary, r.Model, ct).ConfigureAwait(false);
                    done++; failures = 0;
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { return done; }
                catch (Exception ex)
                {
                    _log.LogWarning(ex, "Summary failed for {Cve}", cve.CveId);
                    failedCves.Add(cve.CveId);
                    if (++failures >= MaxConsecutiveFailures) return done;
                }
            }
        }

        for (var pass = 0; pass < 1; pass++) // one batch of each per call, so callers can refresh the UI between batches
        {
            if (ct.IsCancellationRequested || Paused) return done;
            var batch = (await _news.GetNeedingSummaryAsync(BatchSize, ct).ConfigureAwait(false))
                .Where(n => !failedNews.Contains(n.Id)).ToList();
            if (batch.Count == 0) break;
            foreach (var item in batch)
            {
                if (ct.IsCancellationRequested || Paused) return done;
                try
                {
                    var r = await _router.RunAsync(AiJob.NewsSummary, s => s.SummarizeNewsAsync(item, ct), ct).ConfigureAwait(false);
                    await _news.SetSummaryAsync(item.Id, r.Summary, string.Join(',', r.Tags), r.Model, r.CveIds, ct).ConfigureAwait(false);
                    done++; failures = 0;
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { return done; }
                catch (Exception ex)
                {
                    _log.LogWarning(ex, "Summary failed for news {Id}", item.Id);
                    failedNews.Add(item.Id);
                    if (++failures >= MaxConsecutiveFailures) return done;
                }
            }
        }
        return done;
    }
}
