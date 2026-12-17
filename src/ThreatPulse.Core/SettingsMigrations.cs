namespace ThreatPulse.Core;

/// <summary>
/// One-time upgrades of settings.json written by older versions. Each step runs when SettingsVersion is below its number.
/// Add a step and raise <see cref="CurrentVersion"/>; never edit a shipped step.
/// </summary>
public static class SettingsMigrations
{
    public const int CurrentVersion = 1;

    /// <summary>Applies pending migrations in place. Returns true if anything was changed (caller saves).</summary>
    public static bool Apply(AppSettings s)
    {
        var from = s.SettingsVersion ?? 0;
        if (from >= CurrentVersion) return false;
        if (from < 1)
        {
            // v0.1.x saved the old idle-unload default (10 minutes); the default has been 2 since v0.2.0. A file without
            // SettingsVersion cannot hold a deliberate choice of 10 made in the new version, so 10 means "never changed".
            if (s.SettingsVersion is null && s.EngineIdleUnloadMinutes == 10) s.EngineIdleUnloadMinutes = 2;
        }
        s.SettingsVersion = CurrentVersion;
        return true;
    }
}
