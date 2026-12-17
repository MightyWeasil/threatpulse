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

    private readonly string _defaultDirectory;

    /// <param name="modelsDirectory">The default folder. <see cref="AppSettings.ModelsDirectory"/>, when set, takes precedence.</param>
    /// <param name="persist">Called after ActiveModelId / ModelsDirectory change so the caller can save settings.</param>
    public ModelStore(string modelsDirectory, ModelCatalog catalog, HttpClient http, AppSettings settings, Action<AppSettings>? persist = null)
    {
        _defaultDirectory = modelsDirectory;
        _catalog = catalog;
        _http = http;
        _settings = settings;
        _persist = persist;
        if (string.IsNullOrWhiteSpace(settings.ModelsDirectory))
        {
            ModelsDirectory = modelsDirectory;
            Directory.CreateDirectory(modelsDirectory);
        }
        else
        {
            // A configured folder is never created at startup: if its drive is unplugged it stays missing (DirectoryMissing)
            // instead of silently creating a stray folder, and the user is asked to choose again.
            ModelsDirectory = settings.ModelsDirectory;
        }
    }

    public ModelStore(AppPaths paths, ModelCatalog catalog, HttpClient http, AppSettings settings)
        : this(paths.ModelsDirectory, catalog, http, settings, s => s.Save(paths.SettingsPath)) { }

    public string ModelsDirectory { get; private set; }

    /// <summary>True when a custom model folder is configured but does not exist (drive unplugged, folder deleted).</summary>
    public bool DirectoryMissing => !Directory.Exists(ModelsDirectory);

    /// <summary>Free bytes on the volume of a folder; null when unknown (UNC paths). Tests replace it.</summary>
    internal Func<string, long?> FreeSpace { get; set; } = DefaultFreeSpace;

    private static long? DefaultFreeSpace(string dir)
    {
        try
        {
            var root = Path.GetPathRoot(Path.GetFullPath(dir));
            return string.IsNullOrEmpty(root) ? null : new DriveInfo(root).AvailableFreeSpace;
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException or NotSupportedException) { return null; }
    }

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
        if (DirectoryMissing) throw new ModelFolderException($"The model folder was not found: {ModelsDirectory}. Choose the folder again in Settings.");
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

    private static readonly StringComparison PathComparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

    private static string Normalize(string path) =>
        Path.GetFullPath(path.Trim()).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

    /// <inheritdoc />
    public async Task ChangeDirectoryAsync(string newDirectory, bool moveExisting, IProgress<DownloadProgress>? progress, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(newDirectory)) throw new ModelFolderException("Choose a folder.");
        var target = Normalize(newDirectory);
        if (string.Equals(target, Normalize(ModelsDirectory), PathComparison)) return; // same folder: nothing to do

        ValidateWritable(target);

        if (moveExisting && !DirectoryMissing)
            await MoveModelsAsync(target, progress, ct).ConfigureAwait(false);

        ModelsDirectory = target;
        _settings.ModelsDirectory = string.Equals(target, Normalize(_defaultDirectory), PathComparison) ? null : target;
        _persist?.Invoke(_settings);
    }

    /// <summary>Creates the folder if needed and proves it is writable by writing and deleting a probe file.</summary>
    private static void ValidateWritable(string dir)
    {
        try
        {
            Directory.CreateDirectory(dir);
            var probe = Path.Combine(dir, ".threatpulse-write-test-" + Guid.NewGuid().ToString("N"));
            File.WriteAllText(probe, "ok");
            File.Delete(probe);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException)
        {
            throw new ModelFolderException($"ThreatPulse cannot write to this folder: {dir}. Choose another folder. ({ex.Message})", ex);
        }
    }

    private sealed record Source(string Path, string Name, long Size, string? ExpectedSha256);

    private async Task MoveModelsAsync(string target, IProgress<DownloadProgress>? progress, CancellationToken ct)
    {
        var sources = Directory.EnumerateFiles(ModelsDirectory, "*.gguf").Select(f =>
        {
            var fi = new FileInfo(f);
            var known = _catalog.AllIncludingHidden.FirstOrDefault(m => string.Equals(m.FileName, fi.Name, StringComparison.OrdinalIgnoreCase) && m.SizeBytes == fi.Length);
            return new Source(f, fi.Name, fi.Length, known?.Sha256);
        }).ToList();
        if (sources.Count == 0) return;

        var needed = sources.Sum(x => x.Size);
        if (FreeSpace(target) is { } free && free < needed + needed / 10)
            throw new ModelFolderException($"Not enough free space on the new drive: {Gb(needed + needed / 10)} needed, {Gb(free)} free.");

        var staged = new List<(string Part, string Final)>();
        var total = needed * 2; // copy + verify pass
        long done = 0;
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var lastReport = TimeSpan.Zero;
        void Report(long delta, bool force = false)
        {
            done += delta;
            if (progress is null || (!force && sw.Elapsed - lastReport < TimeSpan.FromMilliseconds(200))) return;
            lastReport = sw.Elapsed;
            progress.Report(new DownloadProgress(done, total, done / Math.Max(0.001, sw.Elapsed.TotalSeconds)));
        }

        try
        {
            foreach (var src in sources)
            {
                var final = Path.Combine(target, src.Name);
                var part = final + ".part";
                var sourceHash = await CopyAsync(src.Path, part, n => Report(n), ct).ConfigureAwait(false);
                staged.Add((part, final));
                var targetHash = await HashFileAsync(part, n => Report(n), ct).ConfigureAwait(false);
                var expected = src.ExpectedSha256 ?? sourceHash; // catalog hash when known, else the source's own
                if (!string.Equals(targetHash, expected, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException($"The copy of {src.Name} failed its SHA-256 check (expected {expected}, got {targetHash}). Your original files were not touched.");
            }

            // Commit: only now do files appear under their final names.
            var committed = new List<string>();
            try
            {
                foreach (var (part, final) in staged) { File.Move(part, final, overwrite: true); committed.Add(final); }
            }
            catch
            {
                foreach (var f in committed) TryDelete(f);
                throw;
            }
            Report(0, force: true);
        }
        catch
        {
            foreach (var (part, _) in staged) TryDelete(part);
            foreach (var src in sources) TryDelete(Path.Combine(target, src.Name) + ".part");
            throw;
        }

        // All copies verified and in place: remove the originals.
        foreach (var src in sources) TryDelete(src.Path);
    }

    private static async Task<string> CopyAsync(string from, string to, Action<long> onBytes, CancellationToken ct)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        await using var input = new FileStream(from, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16, useAsync: true);
        await using var output = new FileStream(to, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 16, useAsync: true);
        var buf = new byte[1 << 20];
        int n;
        while ((n = await input.ReadAsync(buf, ct).ConfigureAwait(false)) > 0)
        {
            hash.AppendData(buf, 0, n);
            await output.WriteAsync(buf.AsMemory(0, n), ct).ConfigureAwait(false);
            onBytes(n);
        }
        await output.FlushAsync(ct).ConfigureAwait(false);
        return Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
    }

    private static async Task<string> HashFileAsync(string path, Action<long> onBytes, CancellationToken ct)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        await using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16, useAsync: true);
        var buf = new byte[1 << 20];
        int n;
        while ((n = await fs.ReadAsync(buf, ct).ConfigureAwait(false)) > 0) { hash.AppendData(buf, 0, n); onBytes(n); }
        return Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
    }

    private static string Gb(long bytes) => (bytes / (double)(1L << 30)).ToString("0.0", System.Globalization.CultureInfo.InvariantCulture) + " GB";
}

/// <summary>A model-folder problem with a message that can be shown to the user as is.</summary>
public sealed class ModelFolderException(string message, Exception? inner = null) : IOException(message, inner);
