using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace ThreatPulse.Core.LocalAi;

/// <summary>Hosts llama-server as a child process bound to 127.0.0.1, with lazy start and idle unload.</summary>
public sealed class LlamaServerEngine : ILocalEngine
{
    private readonly AppSettings _settings;
    private readonly IModelStore _store;
    private readonly string _logsDirectory;
    private readonly string? _serverPathOverride;
    private readonly string _engineDirectory;
    private readonly HttpClient _http;
    private readonly TimeProvider _time;
    private readonly ILogger _log;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly object _logLock = new();
    private readonly Queue<string> _tail = new();
    private readonly Timer _idleTimer;
    private readonly EventHandler _exitHandler;

    private Process? _process;
    private StreamWriter? _logWriter;
    private ModelInfo? _lastModel;
    private long _lastActivityTicks;
    private int _inFlight;
    private volatile bool _stopRequested;
    private volatile bool _paused;
    private long _drainedAtTicks; // 0 = not drained
    private EngineState _state = EngineState.Stopped;

    public TimeSpan StartTimeout { get; set; } = TimeSpan.FromSeconds(120);
    public int ContextSize { get; set; } = 8192;
    /// <summary>Arguments appended verbatim (diagnostics / tests).</summary>
    public IList<string> ExtraArguments { get; } = [];
    /// <summary>Own llama.cpp mode: server path read from settings at start time (overrides the constructor path).</summary>
    public Func<string?>? ServerPathProvider { get; set; }
    /// <summary>Own llama.cpp mode: a custom .gguf path (overrides the catalog model).</summary>
    public Func<string?>? ModelPathProvider { get; set; }
    /// <summary>Log file name inside the logs directory.</summary>
    public string LogFileName { get; set; } = "llama-server.log";
    /// <summary>After QueueDrained(): unload after this much inactivity (instead of the full idle time).</summary>
    public TimeSpan DrainGrace { get; set; } = TimeSpan.FromSeconds(20);

    public LlamaServerEngine(AppSettings settings, IModelStore store, AppPaths paths, string? serverPath = null,
        HttpClient? http = null, TimeProvider? time = null, ILogger<LlamaServerEngine>? logger = null)
        : this(settings, store, paths.LogsDirectory, AppPaths.EngineDirectory, serverPath, http, time, logger) { }

    public LlamaServerEngine(AppSettings settings, IModelStore store, string logsDirectory, string engineDirectory, string? serverPath = null,
        HttpClient? http = null, TimeProvider? time = null, ILogger<LlamaServerEngine>? logger = null)
    {
        _settings = settings; _store = store; _logsDirectory = logsDirectory; _engineDirectory = engineDirectory;
        _serverPathOverride = serverPath; _http = http ?? new HttpClient { Timeout = TimeSpan.FromSeconds(5) };
        _time = time ?? TimeProvider.System; _log = (ILogger?)logger ?? NullLogger.Instance;
        _lastActivityTicks = _time.GetTimestamp();
        _idleTimer = new Timer(_ => _ = CheckIdleAsync(), null, TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(10));
        _exitHandler = (_, _) => KillQuietly(_process);
        AppDomain.CurrentDomain.ProcessExit += _exitHandler;
    }

    public EngineState State => _state;
    public Uri? BaseUrl { get; private set; }
    public string? ApiKey { get; private set; }
    public ModelInfo? LoadedModel { get; private set; }
    public event EventHandler<EngineState>? StateChanged;

    public void Touch()
    {
        Interlocked.Exchange(ref _lastActivityTicks, _time.GetTimestamp());
        Interlocked.Exchange(ref _drainedAtTicks, 0);
    }

    public void QueueDrained()
    {
        if (_state == EngineState.Ready) Interlocked.Exchange(ref _drainedAtTicks, _time.GetTimestamp());
    }

    public void SetPaused(bool paused)
    {
        _paused = paused;
        if (!paused && _state == EngineState.Paused) SetState(EngineState.Stopped);
    }

    public IDisposable BeginRequest()
    {
        Interlocked.Increment(ref _inFlight);
        Touch();
        return new Scope(this);
    }

    private sealed class Scope(LlamaServerEngine e) : IDisposable
    {
        private int _done;
        public void Dispose()
        {
            if (Interlocked.Exchange(ref _done, 1) == 0) { Interlocked.Decrement(ref e._inFlight); e.Touch(); }
        }
    }

    public string? ResolveServerPath()
    {
        if (ServerPathProvider is not null)
        {
            var custom = ServerPathProvider();
            return !string.IsNullOrWhiteSpace(custom) && File.Exists(custom) ? custom : null;
        }
        if (_serverPathOverride is not null) return File.Exists(_serverPathOverride) ? _serverPathOverride : null;
        var name = OperatingSystem.IsWindows() ? "llama-server.exe" : "llama-server";
        var p = Path.Combine(_engineDirectory, name);
        return File.Exists(p) ? p : null;
    }

    private void SetState(EngineState s)
    {
        if (_state == s) return;
        _state = s;
        try { StateChanged?.Invoke(this, s); } catch (Exception ex) { _log.LogWarning(ex, "StateChanged handler failed"); }
    }

    public async Task EnsureRunningAsync(CancellationToken ct = default)
    {
        if (_paused) throw new EnginePausedException();
        Touch();
        if (_state == EngineState.Ready && _process is { HasExited: false }) return;
        if (ModelPathProvider is not null)
        {
            var own = ModelPathProvider();
            if (string.IsNullOrWhiteSpace(own) || !File.Exists(own))
                throw new FileNotFoundException("Your own model file (.gguf) was not found. Pick it again in Settings.", own);
            await StartAsync(OwnModelInfo(own), ct).ConfigureAwait(false);
            return;
        }
        var model = LoadedModel ?? _lastModel ?? _store.ActiveModel
            ?? throw new InvalidOperationException("No local model is installed. Download one in Settings first.");
        if (!_store.IsInstalled(model))
            throw new InvalidOperationException($"Model {model.DisplayName} is not installed.");
        await StartAsync(model, ct).ConfigureAwait(false);
    }

    private static ModelInfo OwnModelInfo(string path) =>
        new(ModelTier.Standard, "own:" + Path.GetFileNameWithoutExtension(path), Path.GetFileNameWithoutExtension(path), Path.GetFileName(path),
            "", new FileInfo(path).Length, "", 0, 0, IsHidden: true);

    public async Task StartAsync(ModelInfo model, CancellationToken ct = default)
    {
        if (_paused) throw new EnginePausedException();
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_paused) throw new EnginePausedException();
            if (_state == EngineState.Ready && _process is { HasExited: false } && LoadedModel?.Id == model.Id) return;
            await StopCoreAsync().ConfigureAwait(false);

            var server = ResolveServerPath()
                ?? throw new FileNotFoundException(ServerPathProvider is not null
                    ? "Your own llama-server was not found. Pick it again in Settings."
                    : $"llama-server was not found in '{_engineDirectory}'. Run tools/fetch-engine to bundle it.");
            var modelPath = ModelPathProvider?.Invoke() is { Length: > 0 } mp ? mp : _store.PathFor(model);
            if (!File.Exists(modelPath)) throw new FileNotFoundException("Model file missing.", modelPath);

            SetState(EngineState.Starting);
            _stopRequested = false;
            var port = GetFreePort();
            ApiKey = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(24));
            var psi = BuildStartInfo(server, modelPath, port);
            psi.ArgumentList.Add("--api-key"); psi.ArgumentList.Add(ApiKey);
            OpenLog();
            var shown = string.Join(' ', psi.ArgumentList).Replace(ApiKey, "***");
            _log.LogInformation("Starting llama-server: {Args}", shown);
            WriteLog($"=== start {DateTime.Now:O} {server} {shown}");

            var proc = new Process { StartInfo = psi, EnableRaisingEvents = true };
            proc.OutputDataReceived += (_, e) => OnLine(e.Data);
            proc.ErrorDataReceived += (_, e) => OnLine(e.Data);
            proc.Exited += (_, _) => OnExited(proc);
            try
            {
                if (!proc.Start()) throw new InvalidOperationException("Could not start llama-server.");
            }
            catch
            {
                SetState(EngineState.Failed);
                throw;
            }
            _process = proc;
            ProcessJob.Assign(proc);
            LowerPriority(proc);
            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();

            var baseUrl = new Uri($"http://127.0.0.1:{port}/");
            try
            {
                await WaitForHealthyAsync(baseUrl, proc, ct).ConfigureAwait(false);
            }
            catch
            {
                var tail = TailText();
                KillQuietly(proc);
                _process = null;
                SetState(ct.IsCancellationRequested ? EngineState.Stopped : EngineState.Failed);
                if (ct.IsCancellationRequested) throw;
                throw new InvalidOperationException("llama-server failed to become ready. Last output:\n" + tail);
            }

            _lastModel = model;
            LoadedModel = model;
            BaseUrl = baseUrl;
            Touch();
            SetState(EngineState.Ready);
        }
        finally { _gate.Release(); }
    }

    /// <summary>BelowNormal so a running game / foreground app always wins CPU time (Windows only).</summary>
    private void LowerPriority(Process proc)
    {
        if (!OperatingSystem.IsWindows()) return;
        try { proc.PriorityClass = ProcessPriorityClass.BelowNormal; }
        catch (Exception ex) { _log.LogDebug(ex, "Could not lower llama-server priority"); }
    }

    private ProcessStartInfo BuildStartInfo(string server, string modelPath, int port)
    {
        var psi = new ProcessStartInfo(server)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = Path.GetDirectoryName(server)!,
        };
        void A(params string[] a) { foreach (var x in a) psi.ArgumentList.Add(x); }
        A("--model", modelPath, "--host", "127.0.0.1", "--port", port.ToString(),
          "--ctx-size", ContextSize.ToString(), "--threads", PhysicalishCores().ToString(),
          "--parallel", "1", "--jinja", "--no-webui",
          "--reasoning", "off", "--reasoning-budget", "0");
        if (!_settings.UseGpuForLocalAi) A("--n-gpu-layers", "0", "--device", "none"); // CPU only: no GPU context at all, the game keeps the whole GPU
        else if (HasGpuBackend(Path.GetDirectoryName(server)!)) A("--n-gpu-layers", "999");
        foreach (var x in ExtraArguments) psi.ArgumentList.Add(x);
        // Shared libraries live next to the binary (matters on Linux; harmless on Windows).
        var dir = Path.GetDirectoryName(server)!;
        if (!OperatingSystem.IsWindows())
            psi.Environment["LD_LIBRARY_PATH"] = dir + (Environment.GetEnvironmentVariable("LD_LIBRARY_PATH") is { Length: > 0 } e ? ":" + e : "");
        return psi;
    }

    internal static int PhysicalishCores()
    {
        var n = Environment.ProcessorCount;
        return n <= 4 ? Math.Max(1, n) : n / 2;
    }

    private static bool HasGpuBackend(string dir) =>
        new[] { "ggml-vulkan.dll", "ggml-cuda.dll", "libggml-vulkan.so", "libggml-cuda.so" }
            .Any(f => File.Exists(Path.Combine(dir, f)));

    private static int GetFreePort()
    {
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        try { return ((IPEndPoint)l.LocalEndpoint).Port; } finally { l.Stop(); }
    }

    private async Task WaitForHealthyAsync(Uri baseUrl, Process proc, CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(StartTimeout);
        try
        {
            while (true)
            {
                if (proc.HasExited) throw new InvalidOperationException($"llama-server exited with code {proc.ExitCode}.");
                try
                {
                    using var resp = await _http.GetAsync(new Uri(baseUrl, "health"), cts.Token).ConfigureAwait(false);
                    if (resp.StatusCode == HttpStatusCode.OK) return;
                }
                catch (HttpRequestException) { }
                catch (TaskCanceledException) when (!cts.IsCancellationRequested) { }
                await Task.Delay(300, cts.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new TimeoutException($"llama-server did not become healthy within {StartTimeout.TotalSeconds:0}s.");
        }
    }

    private void OnExited(Process proc)
    {
        if (!ReferenceEquals(proc, _process)) return;
        if (_stopRequested) return;
        _log.LogWarning("llama-server exited unexpectedly with code {Code}", SafeExitCode(proc));
        WriteLog($"=== exited unexpectedly code={SafeExitCode(proc)}");
        BaseUrl = null;
        if (_state is EngineState.Ready or EngineState.Starting) SetState(EngineState.Failed);
    }

    private static int SafeExitCode(Process p) { try { return p.ExitCode; } catch { return -1; } }

    public async Task StopAsync()
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try { await StopCoreAsync().ConfigureAwait(false); }
        finally { _gate.Release(); }
    }

    private async Task StopCoreAsync()
    {
        _stopRequested = true;
        var p = _process;
        _process = null;
        BaseUrl = null;
        if (p is not null)
        {
            KillQuietly(p);
            try { await p.WaitForExitAsync(new CancellationTokenSource(TimeSpan.FromSeconds(10)).Token).ConfigureAwait(false); } catch { }
            p.Dispose();
        }
        LoadedModel = null; // _lastModel remembers it for lazy restart
        CloseLog();
        var target = _paused ? EngineState.Paused : EngineState.Stopped;
        if (_state != target) SetState(target);
    }

    private static void KillQuietly(Process? p)
    {
        try { if (p is { HasExited: false }) p.Kill(entireProcessTree: true); } catch { }
    }

    private async Task CheckIdleAsync()
    {
        try
        {
            if (_state != EngineState.Ready || _inFlight > 0) return;
            var minutes = _settings.EngineIdleUnloadMinutes;
            if (minutes <= 0) return;
            var idle = _time.GetElapsedTime(Interlocked.Read(ref _lastActivityTicks));
            var drainedAt = Interlocked.Read(ref _drainedAtTicks);
            var limit = TimeSpan.FromMinutes(minutes);
            if (drainedAt != 0 && DrainGrace < limit) limit = DrainGrace;
            if (idle < limit) return;
            if (!await _gate.WaitAsync(0).ConfigureAwait(false)) return;
            try
            {
                if (_inFlight > 0 || _state != EngineState.Ready) return;
                _log.LogInformation("Unloading llama-server after {Idle} idle", idle);
                await StopCoreAsync().ConfigureAwait(false);
            }
            finally { _gate.Release(); }
        }
        catch (Exception ex) { _log.LogWarning(ex, "Idle check failed"); }
    }

    // ---- logging ----
    private void OpenLog()
    {
        lock (_logLock)
        {
            try
            {
                Directory.CreateDirectory(_logsDirectory);
                var path = Path.Combine(_logsDirectory, LogFileName);
                var fi = new FileInfo(path);
                if (fi.Exists && fi.Length > 2 * 1024 * 1024)
                {
                    var old = Path.Combine(_logsDirectory, Path.ChangeExtension(LogFileName, ".1.log"));
                    File.Move(path, old, overwrite: true);
                }
                _logWriter = new StreamWriter(new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite)) { AutoFlush = true };
            }
            catch { _logWriter = null; }
        }
    }

    private void CloseLog() { lock (_logLock) { try { _logWriter?.Dispose(); } catch { } _logWriter = null; } }

    private void OnLine(string? line)
    {
        if (line is null) return;
        WriteLog(line);
        lock (_logLock) { _tail.Enqueue(line); while (_tail.Count > 25) _tail.Dequeue(); }
    }

    private void WriteLog(string line) { lock (_logLock) { try { _logWriter?.WriteLine(line); } catch { } } }
    private string TailText() { lock (_logLock) return string.Join('\n', _tail); }

    public async ValueTask DisposeAsync()
    {
        AppDomain.CurrentDomain.ProcessExit -= _exitHandler;
        await _idleTimer.DisposeAsync().ConfigureAwait(false);
        await StopAsync().ConfigureAwait(false);
    }
}
