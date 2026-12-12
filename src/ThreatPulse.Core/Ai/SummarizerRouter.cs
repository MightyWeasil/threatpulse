using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace ThreatPulse.Core.Ai;

public sealed class SummarizerRouter : ISummarizerRouter
{
    private readonly AppSettings _settings;
    private readonly IReadOnlyList<ISummarizer> _all;
    private readonly ILogger _log;

    public SummarizerRouter(AppSettings settings, IEnumerable<ISummarizer> summarizers, ILogger<SummarizerRouter>? logger = null)
    {
        _settings = settings;
        _all = summarizers.ToList();
        _log = (ILogger?)logger ?? NullLogger.Instance;
        if (!_all.Any(s => s.Kind == AiProviderKind.Local)) throw new ArgumentException("A Local summarizer is required.", nameof(summarizers));
    }

    private ISummarizer Local => _all.First(s => s.Kind == AiProviderKind.Local);

    private AiProviderKind Preferred(AiJob job) =>
        _settings.AiRouting.TryGetValue(job, out var k) ? k : AiProviderKind.Local;

    public ISummarizer For(AiJob job) => _all.FirstOrDefault(s => s.Kind == Preferred(job)) ?? Local;

    public async Task<T> RunAsync<T>(AiJob job, Func<ISummarizer, Task<T>> work, CancellationToken ct = default)
    {
        var preferred = For(job);
        if (preferred.Kind != AiProviderKind.Local)
        {
            try
            {
                if (await preferred.IsAvailableAsync(ct).ConfigureAwait(false))
                    return await work(preferred).ConfigureAwait(false);
                _log.LogWarning("{Provider} unavailable for {Job}; falling back to local model", preferred.DisplayName, job);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (LocalAi.EnginePausedException) { throw; }
            catch (Exception ex)
            {
                _log.LogWarning(ex, "{Provider} failed for {Job}; falling back to local model", preferred.DisplayName, job);
            }
        }
        return await work(Local).ConfigureAwait(false);
    }
}
