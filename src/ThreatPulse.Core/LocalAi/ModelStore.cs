using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;

namespace ThreatPulse.Core.LocalAi;

public sealed class ModelStore : IModelStore
{
    private readonly ModelCatalog _catalog;
    private readonly HttpClient _http;
    private readonly AppSettings _settings;
    private readonly Action<AppSettings>? _persist;

    /// <param name="persist">Called after ActiveModelId changes so the caller can save settings.</param>
    public ModelStore(string modelsDirectory, ModelCatalog catalog, HttpClient http, AppSettings settings, Action<AppSettings>? persist = null)
    {
        ModelsDirectory = modelsDirectory;
        _catalog = catalog;
        _http = http;
        _settings = settings;
        _persist = persist;
        Directory.CreateDirectory(modelsDirectory);
    }

    public ModelStore(AppPaths paths, ModelCatalog catalog, HttpClient http, AppSettings settings)
        : this(paths.ModelsDirectory, catalog, http, settings, s => s.Save(paths.SettingsPath)) { }

    public string ModelsDirectory { get; }

    public string PathFor(ModelInfo model) => Path.Combine(ModelsDirectory, model.FileName);
    private string PartPath(ModelInfo model) => PathFor(model) + ".part";

    public bool IsInstalled(ModelInfo model)
    {
        var fi = new FileInfo(PathFor(model));
        return fi.Exists && fi.Length == model.SizeBytes;
    }

    public ModelInfo? ActiveModel
    {
        get
        {
            var m = _catalog.FindById(_settings.ActiveModelId);
            return m is not null && IsInstalled(m) ? m : null;
        }
    }

    public void SetActive(ModelInfo model)
    {
        _settings.ActiveModelId = model.Id;
        _persist?.Invoke(_settings);
    }

    public void Delete(ModelInfo model)
    {
        TryDelete(PathFor(model));
        TryDelete(PartPath(model));
        if (string.Equals(_settings.ActiveModelId, model.Id, StringComparison.OrdinalIgnoreCase))
        {
            _settings.ActiveModelId = null;
            _persist?.Invoke(_settings);
        }
    }

    private static void TryDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    public async Task DownloadAsync(ModelInfo model, IProgress<DownloadProgress>? progress, CancellationToken ct = default)
    {
        if (IsInstalled(model)) { progress?.Report(new(model.SizeBytes, model.SizeBytes, 0)); return; }

        var final = PathFor(model);
        var part = PartPath(model);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

        long have = 0;
        if (File.Exists(part))
        {
            var len = new FileInfo(part).Length;
            if (len > model.SizeBytes) { File.Delete(part); }
            else have = await HashExistingAsync(part, hash, ct).ConfigureAwait(false);
        }

        for (var attempt = 0; ; attempt++)
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, model.DownloadUrl);
            if (have > 0) req.Headers.Range = new RangeHeaderValue(have, null);
            using var resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);

            if (resp.StatusCode == HttpStatusCode.RequestedRangeNotSatisfiable && have > 0)
            {
                if (have == model.SizeBytes) break; // already complete, verify below
                File.Delete(part); have = 0; hash.GetHashAndReset();
                if (attempt > 2) throw new HttpRequestException("Server rejected range request repeatedly.");
                continue;
            }
            resp.EnsureSuccessStatusCode();

            FileMode mode;
            if (have > 0 && resp.StatusCode == HttpStatusCode.PartialContent)
            {
                mode = FileMode.Append;
            }
            else
            {
                // Server ignored Range (200) or fresh start: restart from zero.
                have = 0;
                hash.GetHashAndReset();
                mode = FileMode.Create;
            }

            await using (var fs = new FileStream(part, mode, FileAccess.Write, FileShare.Read, 1 << 16, useAsync: true))
            await using (var body = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false))
            {
                var buf = new byte[1 << 17];
                var sw = Stopwatch.StartNew();
                long windowBytes = 0; var windowStart = sw.Elapsed; double speed = 0;
                var lastReport = TimeSpan.Zero;
                int n;
                while ((n = await body.ReadAsync(buf, ct).ConfigureAwait(false)) > 0)
                {
                    await fs.WriteAsync(buf.AsMemory(0, n), ct).ConfigureAwait(false);
                    hash.AppendData(buf, 0, n);
                    have += n; windowBytes += n;
                    var now = sw.Elapsed;
                    if (now - windowStart >= TimeSpan.FromSeconds(1))
                    {
                        speed = windowBytes / (now - windowStart).TotalSeconds;
                        windowBytes = 0; windowStart = now;
                    }
                    if (progress is not null && now - lastReport >= TimeSpan.FromMilliseconds(200))
                    {
                        lastReport = now;
                        progress.Report(new(have, model.SizeBytes, speed));
                    }
                }
                await fs.FlushAsync(ct).ConfigureAwait(false);
            }
            break;
        }

        if (have != model.SizeBytes)
        {
            // Truncated transfer: keep the part for a later resume, but report failure.
            throw new IOException($"Download incomplete: got {have} of {model.SizeBytes} bytes. Retry to resume.");
        }

        var actual = Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
        if (!string.Equals(actual, model.Sha256, StringComparison.OrdinalIgnoreCase))
        {
            TryDelete(part);
            throw new InvalidDataException($"SHA-256 mismatch for {model.FileName}: expected {model.Sha256}, got {actual}.");
        }

        File.Move(part, final, overwrite: true);
        progress?.Report(new(model.SizeBytes, model.SizeBytes, 0));
    }

    private static async Task<long> HashExistingAsync(string path, IncrementalHash hash, CancellationToken ct)
    {
        await using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16, useAsync: true);
        var buf = new byte[1 << 17];
        long total = 0; int n;
        while ((n = await fs.ReadAsync(buf, ct).ConfigureAwait(false)) > 0)
        {
            hash.AppendData(buf, 0, n);
            total += n;
        }
        return total;
    }
}
