namespace ThreatPulse.App.Services;

/// <summary>
/// Named mutex + named event: the second launch signals the first to show its window and exits.
/// Only active on Windows (named events are not supported elsewhere); elsewhere every launch is "first".
/// </summary>
public sealed class SingleInstance : IDisposable
{
    private const string MutexName = @"Local\ThreatPulse.SingleInstance";
    private const string EventName = @"Local\ThreatPulse.ShowWindow";
    private Mutex? _mutex;
    private EventWaitHandle? _signal;
    private volatile bool _disposed;

    public bool IsFirst { get; private set; } = true;

    public static SingleInstance Acquire()
    {
        var si = new SingleInstance();
        if (!OperatingSystem.IsWindows()) return si;
        try
        {
            si._mutex = new Mutex(true, MutexName, out var created);
            si.IsFirst = created;
            si._signal = new EventWaitHandle(false, EventResetMode.AutoReset, EventName);
            if (!created) si._signal.Set();
        }
        catch (Exception) { si.IsFirst = true; }
        return si;
    }

    /// <summary>Starts a background listener that invokes <paramref name="onShow"/> when another launch signals.</summary>
    public void Listen(Action onShow)
    {
        if (_signal is null || !IsFirst) return;
        var t = new Thread(() =>
        {
            while (!_disposed)
            {
                try { _signal.WaitOne(); } catch (Exception) { return; }
                if (_disposed) return;
                onShow();
            }
        }) { IsBackground = true, Name = "ThreatPulse.SingleInstance" };
        t.Start();
    }

    public void Dispose()
    {
        _disposed = true;
        try { _signal?.Set(); } catch (Exception) { }
        if (IsFirst) { try { _mutex?.ReleaseMutex(); } catch (Exception) { } }
        _mutex?.Dispose();
        _signal?.Dispose();
    }
}
