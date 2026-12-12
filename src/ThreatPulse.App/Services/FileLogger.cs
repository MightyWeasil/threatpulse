using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;

namespace ThreatPulse.App.Services;

/// <summary>
/// Minimal daily-rolling file logger: %LOCALAPPDATA%\ThreatPulse\logs\threatpulse-yyyyMMdd.log.
/// Keeps 7 days. Info and above by default (Debug when THREATPULSE_DEBUG=1).
/// </summary>
public sealed class FileLoggerProvider : ILoggerProvider
{
    private readonly string _dir;
    private readonly LogLevel _min;
    private readonly BlockingCollection<string> _queue = new(10_000);
    private readonly Thread _writer;

    public FileLoggerProvider(string directory)
    {
        _dir = directory;
        Directory.CreateDirectory(_dir);
        _min = Environment.GetEnvironmentVariable("THREATPULSE_DEBUG") == "1" ? LogLevel.Debug : LogLevel.Information;
        Prune();
        _writer = new Thread(WriteLoop) { IsBackground = true, Name = "ThreatPulse log writer" };
        _writer.Start();
    }

    public ILogger CreateLogger(string categoryName) => new FileLogger(this, ShortName(categoryName));

    internal bool IsEnabled(LogLevel level) => level >= _min && level != LogLevel.None;

    internal void Enqueue(string line) => _queue.TryAdd(line);

    private void WriteLoop()
    {
        foreach (var line in _queue.GetConsumingEnumerable())
        {
            try { File.AppendAllText(Path.Combine(_dir, $"threatpulse-{DateTime.Now:yyyyMMdd}.log"), line + Environment.NewLine); }
            catch (IOException) { /* log file locked or disk full: drop the line */ }
        }
    }

    private void Prune()
    {
        try
        {
            foreach (var f in Directory.GetFiles(_dir, "threatpulse-*.log"))
                if (File.GetLastWriteTime(f) < DateTime.Now.AddDays(-7)) File.Delete(f);
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private static string ShortName(string category) => category[(category.LastIndexOf('.') + 1)..];

    public void Dispose()
    {
        _queue.CompleteAdding();
        _writer.Join(TimeSpan.FromSeconds(2));
    }

    private sealed class FileLogger(FileLoggerProvider owner, string category) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => owner.IsEnabled(logLevel);

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (!IsEnabled(logLevel)) return;
            var level = logLevel switch
            {
                LogLevel.Trace => "TRC", LogLevel.Debug => "DBG", LogLevel.Information => "INF",
                LogLevel.Warning => "WRN", LogLevel.Error => "ERR", _ => "CRT",
            };
            var line = $"{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff} {level} {category}: {formatter(state, exception)}";
            if (exception is not null) line += Environment.NewLine + "    " + exception.ToString().Replace(Environment.NewLine, Environment.NewLine + "    ");
            owner.Enqueue(line);
        }
    }
}
