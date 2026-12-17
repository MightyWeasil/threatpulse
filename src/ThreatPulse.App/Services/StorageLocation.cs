namespace ThreatPulse.App.Services;

public enum StorageIssue { NotWritable, TooLittleSpace, NetworkDrive, SyncedFolder }

/// <summary>One problem (or caution) with a model folder. <see cref="Blocking"/> = the folder cannot be used at all.</summary>
public sealed record StorageWarning(StorageIssue Issue, string Text, bool Blocking = false);

/// <summary>Free space plus warnings for a candidate folder.</summary>
public sealed record StorageReport(string Path, long? FreeBytes, IReadOnlyList<StorageWarning> Warnings)
{
    public bool HasBlocking => Warnings.Any(w => w.Blocking);
}

/// <summary>
/// Checks a folder chosen for AI models: free space (needed size + 10 %), network drives (UNC or mapped), cloud-synced folders
/// (OneDrive, Dropbox, Google Drive, iCloud), and whether it can be written to. All environment access is injectable for tests.
/// </summary>
public sealed class StorageChecker
{
    public const double SpaceMargin = 1.10;

    private readonly Func<string, long?> _freeBytes;
    private readonly Func<string, bool> _isNetworkDrive;
    private readonly Func<IReadOnlyList<string>> _syncRoots;
    private readonly Func<string, bool> _canWrite;

    public StorageChecker(Func<string, long?>? freeBytes = null, Func<string, bool>? isNetworkDrive = null,
        Func<IReadOnlyList<string>>? syncRoots = null, Func<string, bool>? canWrite = null)
    {
        _freeBytes = freeBytes ?? DefaultFreeBytes;
        _isNetworkDrive = isNetworkDrive ?? DefaultIsNetworkDrive;
        _syncRoots = syncRoots ?? DefaultSyncRoots;
        _canWrite = canWrite ?? DefaultCanWrite;
    }

    public long? FreeBytes(string path) => _freeBytes(path);

    /// <param name="requiredBytes">Size of what will be stored (0 = skip the space check). The 10 % margin is added here.</param>
    public StorageReport Check(string path, long requiredBytes)
    {
        var warnings = new List<StorageWarning>();
        var free = _freeBytes(path);
        if (!_canWrite(path))
            warnings.Add(new(StorageIssue.NotWritable, "ThreatPulse cannot write to this folder. Choose another folder.", Blocking: true));
        if (requiredBytes > 0 && free is { } f && f < (long)(requiredBytes * SpaceMargin))
            warnings.Add(new(StorageIssue.TooLittleSpace,
                $"Not enough free space: {Format(requiredBytes)} plus 10 % is needed and {Format(f)} is free on this drive."));
        if (IsUnc(path) || _isNetworkDrive(path))
            warnings.Add(new(StorageIssue.NetworkDrive, "This is a network drive. Loading the model will be slow and fail if the connection drops."));
        if (IsSynced(path, _syncRoots()))
            warnings.Add(new(StorageIssue.SyncedFolder, "This folder is synced to the cloud (OneDrive, Dropbox, Google Drive or similar). The sync would upload gigabytes of model files."));
        return new StorageReport(path, free, warnings);
    }

    public static bool IsUnc(string path) =>
        (path.StartsWith(@"\\", StringComparison.Ordinal) || path.StartsWith("//", StringComparison.Ordinal)) && !path.StartsWith(@"\\?\", StringComparison.Ordinal);

    /// <summary>True when the path is inside a known sync root or has a path segment named like a sync client folder.</summary>
    public static bool IsSynced(string path, IReadOnlyList<string> roots)
    {
        var norm = Norm(path);
        foreach (var r in roots)
        {
            var rn = Norm(r);
            if (rn.Length > 3 && (norm.Equals(rn, StringComparison.OrdinalIgnoreCase) || norm.StartsWith(rn + "/", StringComparison.OrdinalIgnoreCase))) return true;
        }
        foreach (var seg in norm.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            if (seg.StartsWith("OneDrive", StringComparison.OrdinalIgnoreCase) || seg.StartsWith("Dropbox", StringComparison.OrdinalIgnoreCase)
                || seg.StartsWith("Google Drive", StringComparison.OrdinalIgnoreCase) || seg.StartsWith("GoogleDrive", StringComparison.OrdinalIgnoreCase)
                || seg.StartsWith("iCloudDrive", StringComparison.OrdinalIgnoreCase) || seg.Equals("iCloud Drive", StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private static string Norm(string p) => p.Replace('\\', '/').TrimEnd('/');

    private static IReadOnlyList<string> DefaultSyncRoots()
    {
        var list = new List<string>();
        foreach (var name in new[] { "OneDrive", "OneDriveConsumer", "OneDriveCommercial" })
            if (Environment.GetEnvironmentVariable(name) is { Length: > 0 } v) list.Add(v);
        return list;
    }

    private static long? DefaultFreeBytes(string path)
    {
        try
        {
            var full = Path.GetFullPath(path);
            var root = Path.GetPathRoot(full);
            if (string.IsNullOrEmpty(root)) return null;
            return new DriveInfo(root).AvailableFreeSpace;
        }
        catch (Exception) { return null; }
    }

    private static bool DefaultIsNetworkDrive(string path)
    {
        try
        {
            var root = Path.GetPathRoot(Path.GetFullPath(path));
            return !string.IsNullOrEmpty(root) && new DriveInfo(root).DriveType == DriveType.Network;
        }
        catch (Exception) { return false; }
    }

    private static bool DefaultCanWrite(string path)
    {
        try
        {
            // Walk up to the first existing folder: the folder itself may not exist yet (it is created on use).
            var dir = Path.GetFullPath(path);
            while (!Directory.Exists(dir))
            {
                var parent = Path.GetDirectoryName(dir);
                if (string.IsNullOrEmpty(parent)) return false;
                dir = parent;
            }
            var probe = Path.Combine(dir, ".tp-write-test-" + Guid.NewGuid().ToString("N"));
            File.WriteAllBytes(probe, [0]);
            File.Delete(probe);
            return true;
        }
        catch (Exception) { return false; }
    }

    public static string Format(long bytes) => bytes >= 1L << 30 ? $"{bytes / (double)(1L << 30):0.#} GB" : $"{bytes / (double)(1L << 20):0} MB";
}
