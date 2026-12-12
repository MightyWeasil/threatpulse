using System.Runtime.CompilerServices;

namespace ThreatPulse.App.Tests;

/// <summary>Finds the repository root (the folder holding ThreatPulse.slnx): from this source file, the output folder, or the current directory.</summary>
internal static class RepoRoot
{
    public static string Find() => Search(SourceDir()) ?? Search(AppContext.BaseDirectory) ?? Search(Directory.GetCurrentDirectory())
        ?? Directory.GetCurrentDirectory();

    private static string SourceDir([CallerFilePath] string path = "") => Path.GetDirectoryName(path) ?? "";

    private static string? Search(string start)
    {
        for (var dir = string.IsNullOrEmpty(start) ? null : new DirectoryInfo(start); dir is not null; dir = dir.Parent)
            if (File.Exists(Path.Combine(dir.FullName, "ThreatPulse.slnx"))) return dir.FullName;
        return null;
    }
}
