using System.Collections.Concurrent;

namespace ThreatPulse.Core.Secrets;

public sealed class MemorySecretStore : ISecretStore
{
    private readonly ConcurrentDictionary<string, string> _d = new();
    public string? Get(string name) => _d.TryGetValue(name, out var v) ? v : null;
    public void Set(string name, string? value)
    {
        if (string.IsNullOrEmpty(value)) _d.TryRemove(name, out _);
        else _d[name] = value;
    }
}
