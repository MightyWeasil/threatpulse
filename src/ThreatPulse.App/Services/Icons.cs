using Avalonia;
using Avalonia.Media;

namespace ThreatPulse.App;

public static class Icons
{
    public static Geometry? Get(string key) =>
        Application.Current?.TryGetResource(key, null, out var v) == true ? v as Geometry : null;
}
