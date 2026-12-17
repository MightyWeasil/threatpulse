using ThreatPulse.Core.LocalAi;

namespace ThreatPulse.App.Services;

/// <summary>
/// The offline installer ships a model in &lt;install dir&gt;\models. Nothing is copied automatically on a new install: the first-run
/// window offers it ("Already included - no download") and copies it into the folder the user chose.
/// </summary>
public sealed class BundledModels(string? directory = null)
{
    public string Directory { get; } = directory ?? Path.Combine(AppContext.BaseDirectory, "models");

    public string? SourcePath(ModelInfo m)
    {
        var p = Path.Combine(Directory, m.FileName);
        try { return File.Exists(p) && new FileInfo(p).Length == m.SizeBytes ? p : null; } // a truncated file is never offered
        catch (IOException) { return null; }
    }

    public bool Has(ModelInfo m) => SourcePath(m) is not null;

    /// <summary>The best bundled model (highest tier) or null for the normal online installer.</summary>
    public ModelInfo? Find(IModelCatalog catalog) => catalog.All.OrderByDescending(m => m.Tier).FirstOrDefault(Has);

    /// <summary>Copies the bundled file to <paramref name="targetDirectory"/> through a .part file; resumable by simply copying again.</summary>
    public async Task CopyAsync(ModelInfo m, string targetDirectory, IProgress<DownloadProgress>? progress, CancellationToken ct)
    {
        var src = SourcePath(m) ?? throw new FileNotFoundException("The bundled model file is missing.", m.FileName);
        System.IO.Directory.CreateDirectory(targetDirectory);
        var dst = Path.Combine(targetDirectory, m.FileName);
        var part = dst + ".part";
        var started = DateTime.UtcNow;
        await using (var input = new FileStream(src, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 17, useAsync: true))
        await using (var output = new FileStream(part, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 17, useAsync: true))
        {
            var buf = new byte[1 << 20];
            long total = 0; int n;
            while ((n = await input.ReadAsync(buf, ct)) > 0)
            {
                await output.WriteAsync(buf.AsMemory(0, n), ct);
                total += n;
                var secs = Math.Max(0.1, (DateTime.UtcNow - started).TotalSeconds);
                progress?.Report(new DownloadProgress(total, m.SizeBytes, total / secs));
            }
        }
        File.Move(part, dst, overwrite: true);
    }
}
