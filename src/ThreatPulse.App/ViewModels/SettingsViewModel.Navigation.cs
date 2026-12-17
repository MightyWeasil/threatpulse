using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace ThreatPulse.App.ViewModels;

public enum SettingsSection { AiModel, CloudAi, Data, Watchlist, Notifications, General, ReportBug, About }

public sealed record SettingsSectionItem(SettingsSection Section, string Label);
public sealed record AboutLink(string Label, string Url);

/// <summary>Settings sub-navigation, About content. Other partial files add per-area logic.</summary>
public sealed partial class SettingsViewModel
{
    private static SettingsSection s_lastSection = SettingsSection.AiModel; // remembered for the session

    public IReadOnlyList<SettingsSectionItem> Sections { get; } =
    [
        new(SettingsSection.AiModel, "Local AI Model"),
        new(SettingsSection.CloudAi, "Cloud AI"),
        new(SettingsSection.Data, "Data & feeds"),
        new(SettingsSection.Watchlist, "Watchlist"),
        new(SettingsSection.Notifications, "Notifications"),
        new(SettingsSection.General, "General"),
        new(SettingsSection.ReportBug, "Report a bug"),
        new(SettingsSection.About, "About"),
    ];

    private SettingsSectionItem? _selectedSection;
    public SettingsSectionItem? SelectedSection
    {
        get => _selectedSection ??= Sections.First(s => s.Section == s_lastSection);
        set
        {
            if (value is null || ReferenceEquals(value, _selectedSection)) return;
            _selectedSection = value;
            s_lastSection = value.Section;
            if (value.Section == SettingsSection.ReportBug) _ = RefreshDiagnosticsAsync();
            OnPropertyChanged();
            OnPropertyChanged(nameof(IsAiModelSelected)); OnPropertyChanged(nameof(IsCloudAiSelected)); OnPropertyChanged(nameof(IsDataSelected));
            OnPropertyChanged(nameof(IsWatchlistSelected)); OnPropertyChanged(nameof(IsNotificationsSelected));
            OnPropertyChanged(nameof(IsGeneralSelected)); OnPropertyChanged(nameof(IsReportBugSelected)); OnPropertyChanged(nameof(IsAboutSelected));
        }
    }

    public bool IsAiModelSelected => SelectedSection!.Section == SettingsSection.AiModel;
    public bool IsCloudAiSelected => SelectedSection!.Section == SettingsSection.CloudAi;
    public bool IsDataSelected => SelectedSection!.Section == SettingsSection.Data;
    public bool IsWatchlistSelected => SelectedSection!.Section == SettingsSection.Watchlist;
    public bool IsNotificationsSelected => SelectedSection!.Section == SettingsSection.Notifications;
    public bool IsGeneralSelected => SelectedSection!.Section == SettingsSection.General;
    public bool IsReportBugSelected => SelectedSection!.Section == SettingsSection.ReportBug;
    public bool IsAboutSelected => SelectedSection!.Section == SettingsSection.About;

    public void SelectSection(SettingsSection section) => SelectedSection = Sections.First(s => s.Section == section);

    public IReadOnlyList<AboutLink> AboutLinks { get; } =
    [
        new("Source code", "https://github.com/MightyWeasil/threatpulse"),
        new("CVE List V5 (CVE Program)", "https://github.com/CVEProject/cvelistV5"),
        new("NVD API 2.0 (NIST)", "https://nvd.nist.gov/developers/vulnerabilities"),
        new("CISA KEV catalog", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"),
        new("FIRST EPSS", "https://www.first.org/epss/"),
        new("Microsoft Security Update Guide", "https://msrc.microsoft.com/update-guide"),
    ];

    public string NoticeText =>
        "ThreatPulse shows CVE data from the CVE Program, NIST NVD, CISA KEV, FIRST EPSS and the Microsoft Security Update Guide, plus headlines " +
        "and links from public security news feeds (own summaries only; articles stay on their publishers' sites). This product uses the NVD API " +
        "but is not endorsed or certified by the NVD. EPSS is provided by FIRST.\n\n" +
        "Open-source components: Avalonia UI (MIT), CommunityToolkit.Mvvm (MIT), Velopack (MIT), Microsoft.Extensions.* (MIT), " +
        "SQLite (public domain), llama.cpp (MIT, local AI engine). AI models you download keep their own licences, shown with each model.";

    [RelayCommand]
    private async Task OpenAboutLink(string? url) { if (!string.IsNullOrEmpty(url)) await _shell.OpenUrlAsync(url); }
}
