using CommunityToolkit.Mvvm.Input;
using ThreatPulse.App.Services;

namespace ThreatPulse.App.ViewModels;

/// <summary>Top-bar link "Local AI: no model - choose one".</summary>
public sealed partial class MainWindowViewModel
{
    /// <summary>True while no local model is installed or chosen (the status then shows as a link to Settings).</summary>
    public bool AiNeedsModel => AiStatusKind == ModelDownloadService.NeedKind;

    partial void OnAiStatusKindChanged(string value) => OnPropertyChanged(nameof(AiNeedsModel));

    [RelayCommand]
    private void ChooseLocalModel()
    {
        Settings.SelectSection(SettingsSection.AiModel);
        NavigateTo(NavPage.Settings);
    }
}
