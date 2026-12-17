using Xunit;

namespace ThreatPulse.Core.Tests;

public class SettingsMigrationTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("tp-set").FullName;
    private string File_ => Path.Combine(_dir, "settings.json");
    public void Dispose() { try { Directory.Delete(_dir, true); } catch { } }

    // What a v0.1.x / v0.3.x install has on disk: no SettingsVersion, the old idle default of 10.
    private const string OldFile = """
        {
          "RefreshMinutes": 30,
          "Theme": "Dark",
          "EngineIdleUnloadMinutes": 10,
          "LocalEngineMode": "Bundled",
          "FirstRunComplete": true,
          "Email": { "Enabled": false, "Host": "", "Port": 587, "Security": "StartTls" }
        }
        """;

    [Fact]
    public void Old_file_with_idle_10_becomes_2_is_versioned_and_saved()
    {
        File.WriteAllText(File_, OldFile);
        var s = AppSettings.Load(File_);
        Assert.Equal(2, s.EngineIdleUnloadMinutes);
        Assert.Equal(SettingsMigrations.CurrentVersion, s.SettingsVersion);
        Assert.Equal(30, s.RefreshMinutes);          // everything else untouched
        Assert.Equal("Dark", s.Theme);
        Assert.True(s.FirstRunComplete);
        Assert.Contains("\"SettingsVersion\": 1", File.ReadAllText(File_));
        Assert.Contains("\"EngineIdleUnloadMinutes\": 2", File.ReadAllText(File_));
    }

    [Fact]
    public void Choosing_10_after_the_migration_is_respected()
    {
        File.WriteAllText(File_, OldFile);
        var s = AppSettings.Load(File_);
        s.EngineIdleUnloadMinutes = 10;
        s.Save(File_);
        Assert.Equal(10, AppSettings.Load(File_).EngineIdleUnloadMinutes);
    }

    [Fact]
    public void Old_file_with_another_value_keeps_it_and_still_gets_a_version()
    {
        File.WriteAllText(File_, OldFile.Replace("\"EngineIdleUnloadMinutes\": 10", "\"EngineIdleUnloadMinutes\": 5"));
        var s = AppSettings.Load(File_);
        Assert.Equal(5, s.EngineIdleUnloadMinutes);
        Assert.Equal(1, s.SettingsVersion);
    }

    [Fact]
    public void Old_file_without_the_property_gets_the_default_2()
    {
        File.WriteAllText(File_, """{ "Theme": "Light" }""");
        Assert.Equal(2, AppSettings.Load(File_).EngineIdleUnloadMinutes);
    }

    [Fact]
    public void Missing_or_corrupt_file_gives_current_version_defaults()
    {
        Assert.Equal(SettingsMigrations.CurrentVersion, AppSettings.Load(File_).SettingsVersion);
        File.WriteAllText(File_, "{ not json");
        var s = AppSettings.Load(File_);
        Assert.Equal(2, s.EngineIdleUnloadMinutes);
        Assert.Equal(SettingsMigrations.CurrentVersion, s.SettingsVersion);
    }

    [Fact]
    public void Saved_fresh_settings_are_current_so_a_later_load_does_not_migrate()
    {
        var s = new AppSettings { EngineIdleUnloadMinutes = 10 };   // a user on the new version who picked 10
        s.Save(File_);
        Assert.Equal(10, AppSettings.Load(File_).EngineIdleUnloadMinutes);
    }

    [Fact]
    public void New_fields_roundtrip()
    {
        var s = new AppSettings { ModelsDirectory = "D:\\models", ShowHidden = true };
        s.Save(File_);
        var back = AppSettings.Load(File_);
        Assert.Equal("D:\\models", back.ModelsDirectory);
        Assert.True(back.ShowHidden);
    }
}
