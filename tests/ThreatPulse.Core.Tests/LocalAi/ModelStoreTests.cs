using Xunit;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using ThreatPulse.Core.LocalAi;
using ThreatPulse.Core.Tests.Ai;

namespace ThreatPulse.Core.Tests.LocalAi;

public sealed class ModelStoreTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("tp-models").FullName;
    private readonly byte[] _data = MakeData(1_000_000);
    private readonly ModelInfo _model;

    public ModelStoreTests()
    {
        _model = new ModelInfo(ModelTier.Basic, "t", "T", "t.gguf", "https://example.test/t.gguf", _data.Length,
            Convert.ToHexString(SHA256.HashData(_data)).ToLowerInvariant(), 0, 0);
    }

    public void Dispose() { try { Directory.Delete(_dir, true); } catch { } }

    private static byte[] MakeData(int n) { var b = new byte[n]; new Random(42).NextBytes(b); return b; }

    private ModelStore Store(HttpMessageHandler h, AppSettings? s = null, Action<AppSettings>? persist = null) =>
        new(_dir, new ModelCatalog(), new HttpClient(h), s ?? new AppSettings(), persist);

    private HttpResponseMessage Serve(HttpRequestMessage req, bool honourRange)
    {
        var range = req.Headers.Range?.Ranges.FirstOrDefault();
        if (honourRange && range?.From is { } from)
        {
            var r = new HttpResponseMessage(HttpStatusCode.PartialContent) { Content = new ByteArrayContent(_data[(int)from..]) };
            r.Content.Headers.ContentRange = new ContentRangeHeaderValue(from, _data.Length - 1, _data.Length);
            return r;
        }
        return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(_data) };
    }

    [Fact]
    public async Task Downloads_verifies_and_renames()
    {
        var store = Store(new StubHandler((r, _) => Serve(r, true)));
        DownloadProgress? last = null;
        await store.DownloadAsync(_model, new Progress<DownloadProgress>(p => last = p));
        Assert.True(store.IsInstalled(_model));
        Assert.False(File.Exists(store.PathFor(_model) + ".part"));
        Assert.Equal(_data, File.ReadAllBytes(store.PathFor(_model)));
        await Task.Delay(50);
        Assert.Equal(_data.Length, last?.BytesReceived);
    }

    [Fact]
    public async Task Resumes_partial_download_with_range_header()
    {
        File.WriteAllBytes(Path.Combine(_dir, "t.gguf.part"), _data[..300_000]);
        var h = new StubHandler((r, _) => Serve(r, true));
        var store = Store(h);
        await store.DownloadAsync(_model, null);
        var range = Assert.Single(h.Calls).Request.Headers.Range!.Ranges.Single();
        Assert.Equal(300_000, range.From);
        Assert.Equal(_data, File.ReadAllBytes(store.PathFor(_model)));
    }

    [Fact]
    public async Task Restarts_from_zero_when_server_ignores_range()
    {
        File.WriteAllBytes(Path.Combine(_dir, "t.gguf.part"), _data[..300_000]);
        var store = Store(new StubHandler((r, _) => Serve(r, false)));
        await store.DownloadAsync(_model, null);
        Assert.Equal(_data, File.ReadAllBytes(store.PathFor(_model)));
    }

    [Fact]
    public async Task Corrupt_resume_part_is_caught_by_hash()
    {
        var bad = (byte[])_data[..300_000].Clone(); bad[10] ^= 0xFF;
        File.WriteAllBytes(Path.Combine(_dir, "t.gguf.part"), bad);
        var store = Store(new StubHandler((r, _) => Serve(r, true)));
        await Assert.ThrowsAsync<InvalidDataException>(() => store.DownloadAsync(_model, null));
        Assert.False(store.IsInstalled(_model));
        Assert.False(File.Exists(Path.Combine(_dir, "t.gguf.part")));
    }

    [Fact]
    public async Task Hash_mismatch_throws_and_leaves_no_model()
    {
        var wrong = _model with { Sha256 = new string('0', 64) };
        var store = Store(new StubHandler((r, _) => Serve(r, true)));
        await Assert.ThrowsAsync<InvalidDataException>(() => store.DownloadAsync(wrong, null));
        Assert.False(File.Exists(store.PathFor(wrong)));
        Assert.False(File.Exists(store.PathFor(wrong) + ".part"));
    }

    [Fact]
    public async Task Cancellation_keeps_part_file_for_resume()
    {
        var h = new StubHandler((r, _) => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(new StallingStream(_data, 100_000)) });
        var store = Store(h);
        using var cts = new CancellationTokenSource(400);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => store.DownloadAsync(_model, null, cts.Token));
        Assert.False(store.IsInstalled(_model));
        Assert.Equal(100_000, new FileInfo(Path.Combine(_dir, "t.gguf.part")).Length);
    }

    [Fact]
    public async Task Server_error_surfaces()
    {
        var store = Store(new StubHandler((_, _) => new HttpResponseMessage(HttpStatusCode.NotFound)));
        await Assert.ThrowsAsync<HttpRequestException>(() => store.DownloadAsync(_model, null));
    }

    [Fact]
    public void Active_model_is_persisted_and_requires_installation()
    {
        var settings = new AppSettings(); var saved = 0;
        var basic = new ModelCatalog().All[0];
        var store = Store(new StubHandler((_, _) => new HttpResponseMessage()), settings, _ => saved++);
        store.SetActive(basic);
        Assert.Equal(basic.Id, settings.ActiveModelId);
        Assert.Equal(1, saved);
        Assert.Null(store.ActiveModel); // not downloaded yet
        using (var f = File.Create(store.PathFor(basic))) f.SetLength(basic.SizeBytes);
        Assert.Equal(basic, store.ActiveModel);
        store.Delete(basic);
        Assert.Null(settings.ActiveModelId);
        Assert.False(File.Exists(store.PathFor(basic)));
    }

    private sealed class StallingStream(byte[] data, int first) : Stream
    {
        private int _pos;
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            if (_pos >= first) { await Task.Delay(Timeout.Infinite, ct); return 0; }
            var n = Math.Min(Math.Min(buffer.Length, 50_000), first - _pos);
            data.AsMemory(_pos, n).CopyTo(buffer); _pos += n; return n;
        }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override bool CanRead => true; public override bool CanSeek => false; public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
