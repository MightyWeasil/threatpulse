using Xunit;
using ThreatPulse.Core.LocalAi;
using ThreatPulse.Core.Tests.Ai;

namespace ThreatPulse.Core.Tests.LocalAi;

public sealed class ModelFolderTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("tp-mf").FullName;
    private string Dir(string name) { var p = Path.Combine(_root, name); Directory.CreateDirectory(p); return p; }
    public void Dispose() { try { Directory.Delete(_root, true); } catch { } }

    private sealed class SyncProgress<T>(Action<T> f) : IProgress<T> { public void Report(T v) => f(v); }

    private static void Make(string dir, string name, int size, int seed)
    {
        var b = new byte[size]; new Random(seed).NextBytes(b);
        File.WriteAllBytes(Path.Combine(dir, name), b);
    }

    private ModelStore Store(string defaultDir, AppSettings s, Action<AppSettings>? persist = null) =>
        new(defaultDir, new ModelCatalog(), new HttpClient(new StubHandler((_, _) => new HttpResponseMessage(System.Net.HttpStatusCode.NotFound))), s, persist);

    [Fact]
    public async Task Move_copies_verifies_deletes_originals_and_switches_folder()
    {
        var old = Dir("old"); var neu = Path.Combine(_root, "new", "deeper");
        Make(old, "a.gguf", 700_000, 1); Make(old, "b.gguf", 300_000, 2);
        var a = File.ReadAllBytes(Path.Combine(old, "a.gguf"));
        var s = new AppSettings(); var saved = 0;
        var store = Store(old, s, _ => saved++);
        DownloadProgress? last = null;
        await store.ChangeDirectoryAsync(neu, moveExisting: true, new SyncProgress<DownloadProgress>(p => last = p));

        Assert.Equal(a, File.ReadAllBytes(Path.Combine(neu, "a.gguf")));
        Assert.True(File.Exists(Path.Combine(neu, "b.gguf")));
        Assert.Empty(Directory.GetFiles(old, "*.gguf"));
        Assert.Empty(Directory.GetFiles(neu, "*.part"));
        Assert.Equal(Path.GetFullPath(neu), store.ModelsDirectory);
        Assert.Equal(Path.GetFullPath(neu), s.ModelsDirectory);
        Assert.Equal(1, saved);
        Assert.NotNull(last);
        Assert.Equal(last!.TotalBytes, last.BytesReceived);
        Assert.False(store.DirectoryMissing);
    }

    [Fact]
    public async Task Start_empty_just_switches_and_leaves_old_files()
    {
        var old = Dir("old"); var neu = Dir("new");
        Make(old, "a.gguf", 1000, 1);
        var s = new AppSettings(); var store = Store(old, s);
        await store.ChangeDirectoryAsync(neu, moveExisting: false, null);
        Assert.True(File.Exists(Path.Combine(old, "a.gguf")));
        Assert.Empty(Directory.GetFiles(neu));
        Assert.Equal(neu, store.ModelsDirectory);
        Assert.Equal(neu, s.ModelsDirectory);
    }

    [Fact]
    public async Task Same_folder_is_a_no_op()
    {
        var old = Dir("old"); Make(old, "a.gguf", 1000, 1);
        var s = new AppSettings(); var saved = 0;
        var store = Store(old, s, _ => saved++);
        await store.ChangeDirectoryAsync(old + Path.DirectorySeparatorChar, moveExisting: true, null);
        Assert.Equal(0, saved);
        Assert.Null(s.ModelsDirectory);
        Assert.True(File.Exists(Path.Combine(old, "a.gguf")));
    }

    [Fact]
    public async Task Moving_back_to_the_default_folder_clears_the_setting()
    {
        var def = Dir("default"); var other = Dir("other");
        var s = new AppSettings(); var store = Store(def, s);
        await store.ChangeDirectoryAsync(other, false, null);
        Assert.NotNull(s.ModelsDirectory);
        await store.ChangeDirectoryAsync(def, false, null);
        Assert.Null(s.ModelsDirectory);
        Assert.Equal(def, store.ModelsDirectory);
    }

    [Fact]
    public async Task Not_enough_space_fails_before_copying_anything()
    {
        var old = Dir("old"); var neu = Dir("new");
        Make(old, "a.gguf", 100_000, 1);
        var s = new AppSettings(); var store = Store(old, s);
        store.FreeSpace = _ => 105_000;   // needs 110 % = 110_000
        var ex = await Assert.ThrowsAsync<ModelFolderException>(() => store.ChangeDirectoryAsync(neu, true, null));
        Assert.Contains("free space", ex.Message);
        Assert.True(File.Exists(Path.Combine(old, "a.gguf")));
        Assert.Empty(Directory.GetFiles(neu));
        Assert.Null(s.ModelsDirectory);
        Assert.Equal(old, store.ModelsDirectory);

        store.FreeSpace = _ => 110_000;    // exactly enough with the 10 % margin
        await store.ChangeDirectoryAsync(neu, true, null);
        Assert.True(File.Exists(Path.Combine(neu, "a.gguf")));
    }

    [Fact]
    public async Task Unwritable_target_is_rejected_with_a_readable_message()
    {
        var old = Dir("old");
        var blocker = Path.Combine(_root, "iamafile"); File.WriteAllText(blocker, "x");
        var s = new AppSettings(); var store = Store(old, s);
        var ex = await Assert.ThrowsAsync<ModelFolderException>(() => store.ChangeDirectoryAsync(Path.Combine(blocker, "sub"), false, null));
        Assert.Contains("cannot write", ex.Message);
        Assert.Null(s.ModelsDirectory);
    }

    [Fact]
    public async Task Failure_while_committing_rolls_back_and_keeps_originals()
    {
        var old = Dir("old"); var neu = Dir("new");
        Make(old, "a.gguf", 50_000, 1); Make(old, "b.gguf", 50_000, 2);
        var names = Directory.GetFiles(old, "*.gguf").Select(Path.GetFileName).OrderBy(x => x).ToList();
        Directory.CreateDirectory(Path.Combine(neu, names[1]!));   // a directory where the second model must go
        var s = new AppSettings(); var store = Store(old, s);
        await Assert.ThrowsAnyAsync<Exception>(() => store.ChangeDirectoryAsync(neu, true, null));

        Assert.Equal(2, Directory.GetFiles(old, "*.gguf").Length);          // originals intact
        Assert.Empty(Directory.GetFiles(neu));                                // nothing partial or half-moved left behind
        Assert.Equal(old, store.ModelsDirectory);
        Assert.Null(s.ModelsDirectory);
    }

    [Fact]
    public async Task Cancelling_leaves_originals_and_no_partial_files()
    {
        var old = Dir("old"); var neu = Dir("new");
        Make(old, "a.gguf", 3_000_000, 1);
        var s = new AppSettings(); var store = Store(old, s);
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => store.ChangeDirectoryAsync(neu, true, null, cts.Token));
        Assert.True(File.Exists(Path.Combine(old, "a.gguf")));
        Assert.Empty(Directory.GetFileSystemEntries(neu));
        Assert.Equal(old, store.ModelsDirectory);
        Assert.Null(s.ModelsDirectory);
    }

    [Fact]
    public void Configured_folder_is_honoured_and_a_missing_one_is_reported_not_created()
    {
        var def = Dir("default");
        var gone = Path.Combine(_root, "unplugged", "models");
        var s = new AppSettings { ModelsDirectory = gone };
        var store = Store(def, s);
        Assert.Equal(gone, store.ModelsDirectory);
        Assert.True(store.DirectoryMissing);
        Assert.False(Directory.Exists(gone));
        var m = new ModelCatalog().Default;
        Assert.False(store.IsInstalled(m));
        Assert.Null(store.ActiveModel);
        Assert.Equal(Path.Combine(gone, m.FileName), store.PathFor(m));

        Directory.CreateDirectory(gone);                       // drive plugged back in
        Assert.False(store.DirectoryMissing);
    }

    [Fact]
    public async Task Download_into_a_missing_folder_says_so()
    {
        var s = new AppSettings { ModelsDirectory = Path.Combine(_root, "nope") };
        var store = Store(Dir("default"), s);
        var ex = await Assert.ThrowsAsync<ModelFolderException>(() => store.DownloadAsync(new ModelCatalog().Default, null));
        Assert.Contains("not found", ex.Message);
    }

    [Fact]
    public async Task Choosing_a_new_folder_when_the_old_one_is_missing_just_switches()
    {
        var s = new AppSettings { ModelsDirectory = Path.Combine(_root, "unplugged") };
        var store = Store(Dir("default"), s);
        var neu = Path.Combine(_root, "fresh");
        await store.ChangeDirectoryAsync(neu, moveExisting: true, null);
        Assert.False(store.DirectoryMissing);
        Assert.Equal(Path.GetFullPath(neu), s.ModelsDirectory);
    }

    [Fact]
    public async Task Non_ascii_paths_work()
    {
        var old = Dir("old"); var neu = Path.Combine(_root, "Mödelle", "日本語 models");
        Make(old, "a.gguf", 5000, 1);
        var s = new AppSettings(); var store = Store(old, s);
        await store.ChangeDirectoryAsync(neu, true, null);
        Assert.True(File.Exists(Path.Combine(neu, "a.gguf")));
        Assert.Equal(Path.GetFullPath(neu), s.ModelsDirectory);
    }

    [Fact]
    public void AppPaths_resolves_the_configured_folder()
    {
        var paths = new AppPaths(Path.Combine(_root, "appdata"));
        Assert.Equal(paths.ModelsDirectory, paths.ModelsDirectoryFor(new AppSettings()));
        Assert.Equal("X:\\m", paths.ModelsDirectoryFor(new AppSettings { ModelsDirectory = "X:\\m" }));
    }
}
