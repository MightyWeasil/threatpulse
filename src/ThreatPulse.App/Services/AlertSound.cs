using System.Runtime.InteropServices;
using ThreatPulse.Core;
using ThreatPulse.Core.Alerts;

namespace ThreatPulse.App.Services;

/// <summary>Plays the notification sound. Implemented with winmm on Windows; silent elsewhere.</summary>
public interface ISoundPlayer
{
    /// <summary>Starts playback without blocking. Returns false if nothing could be played.</summary>
    bool Play();
}

/// <summary>
/// Windows: the system "Notification.Default" sound (PlaySound with SND_ALIAS|SND_ASYNC), falling back to the bundled alert.wav
/// (extracted next to settings.json) when the alias is not registered.
/// </summary>
public sealed class WinmmSoundPlayer(Func<string?> wavPath) : ISoundPlayer
{
    private const uint SND_ASYNC = 0x0001, SND_NODEFAULT = 0x0002, SND_ALIAS = 0x00010000, SND_FILENAME = 0x00020000;

    [DllImport("winmm.dll", EntryPoint = "PlaySoundW", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern bool PlaySound(string? pszSound, IntPtr hmod, uint fdwSound);

    public bool Play()
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            if (PlaySound("Notification.Default", IntPtr.Zero, SND_ALIAS | SND_ASYNC | SND_NODEFAULT)) return true;
            var wav = wavPath();
            return wav is not null && PlaySound(wav, IntPtr.Zero, SND_FILENAME | SND_ASYNC | SND_NODEFAULT);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException) { return false; }
    }

    /// <summary>Copies the embedded chime to a real file (PlaySound needs a path).</summary>
    public static string? ExtractWav(string folder)
    {
        try
        {
            var target = System.IO.Path.Combine(folder, "alert.wav");
            if (File.Exists(target)) return target;
            using var src = Avalonia.Platform.AssetLoader.Open(new Uri("avares://ThreatPulse/Assets/alert.wav"));
            using var dst = File.Create(target);
            src.CopyTo(dst);
            return target;
        }
        catch (Exception) { return null; }
    }
}

public enum SoundDecision { Played, Off, Gaming, QuietHours, TooSoon, Failed }

/// <summary>
/// The alert sound. Respects AppSettings.PlayAlertSound, quiet hours and the gaming pause (no sound while a game is in front),
/// and never plays more than once per <see cref="MinGap"/> (a burst of alerts gives one chime).
/// </summary>
public sealed class AlertSound
{
    public static readonly TimeSpan MinGap = TimeSpan.FromSeconds(2);
    private readonly Func<AppSettings> _settings;
    private readonly Func<bool> _isGaming;
    private readonly ISoundPlayer _player;
    private readonly TimeProvider _time;
    private DateTimeOffset _last = DateTimeOffset.MinValue;

    public AlertSound(Func<AppSettings> settings, Func<bool> isGaming, ISoundPlayer player, TimeProvider? time = null)
    {
        _settings = settings; _isGaming = isGaming; _player = player; _time = time ?? TimeProvider.System;
    }

    /// <summary>Plays for a newly raised alert if the settings allow it.</summary>
    public SoundDecision PlayForAlert()
    {
        var s = _settings();
        if (!s.PlayAlertSound) return SoundDecision.Off;
        if (_isGaming()) return SoundDecision.Gaming;
        var now = _time.GetLocalNow();
        if (AlertEngine.IsQuietHours(now.TimeOfDay, s.QuietStart, s.QuietEnd)) return SoundDecision.QuietHours;
        if (now - _last < MinGap) return SoundDecision.TooSoon;
        _last = now;
        return _player.Play() ? SoundDecision.Played : SoundDecision.Failed;
    }

    /// <summary>"Test sound" button: always tries to play (the user asked for it).</summary>
    public bool PlayTest()
    {
        _last = _time.GetLocalNow();
        return _player.Play();
    }
}

/// <summary>No audio output (non-Windows, design data, tests).</summary>
public sealed class SilentSoundPlayer : ISoundPlayer
{
    public bool Play() => false;
}
