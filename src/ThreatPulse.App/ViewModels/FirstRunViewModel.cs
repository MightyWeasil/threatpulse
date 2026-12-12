using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ThreatPulse.App.Services;
using ThreatPulse.Core.Data;
using ThreatPulse.Core.LocalAi;
using ThreatPulse.Core.Models;

namespace ThreatPulse.App.ViewModels;

public sealed partial class VendorPickViewModel(string name) : ObservableObject
{
    public string Name { get; } = name;
    [ObservableProperty] private bool _isSelected;
}

public sealed partial class FirstRunViewModel : ViewModelBase
{
    private static readonly string[] SuggestedVendors =
        ["Microsoft", "Google", "Apple", "Cisco", "Fortinet", "Palo Alto Networks", "Ivanti", "VMware", "Citrix", "Linux", "Oracle", "Adobe"];

    private readonly SettingsService _settings;
    private readonly IWatchlistRepository _watch;
    private readonly ModelDownloadService _dl;
    private readonly ModelInfo _model;
    private readonly ModelInfo? _recommended;

    public FirstRunViewModel(SettingsService settings, IWatchlistRepository watch, IModelCatalog catalog, IHardwareProbe probe, ModelDownloadService dl)
    {
        _settings = settings; _watch = watch; _dl = dl;
        var hw = probe.Probe(dl.Store.ModelsDirectory);
        _recommended = catalog.Recommended(hw);
        _model = catalog.Default;
        HardwareText = DescribeHw(hw);
        foreach (var v in SuggestedVendors) Vendors.Add(new VendorPickViewModel(v));
    }

    public ObservableCollection<VendorPickViewModel> Vendors { get; } = [];
    public string HardwareText { get; }
    public string ModelText => _dl.Store.IsInstalled(_model)
        ? $"{_model.DisplayName} is already installed and ready."
        : $"Downloading {_model.DisplayName}, {Format.Bytes(_model.SizeBytes)}. You can start using the app now.";
    public string? UpgradeText => _recommended is { } r && r.Id != _model.Id
        ? $"Your PC can run larger models (recommended: {r.DisplayName}). You can switch any time in Settings."
        : null;
    public bool HasUpgradeText => UpgradeText is not null;

    /// <summary>True if the user chose "Connect Claude"; the shell then opens Settings.</summary>
    public bool OpenSettingsAfter { get; private set; }
    public event EventHandler? Completed;

    [RelayCommand]
    private async Task GetStartedAsync() => await FinishAsync(false);

    [RelayCommand]
    private async Task ConnectClaudeAsync() => await FinishAsync(true);

    private async Task FinishAsync(bool openSettings)
    {
        OpenSettingsAfter = openSettings;
        foreach (var v in Vendors.Where(v => v.IsSelected))
        {
            try { await _watch.AddAsync(WatchKind.Vendor, v.Name); } catch (Exception) { /* non-fatal */ }
        }
        _settings.Current.FirstRunComplete = true;
        _settings.Save();
        if (!_dl.Store.IsInstalled(_model)) _dl.Start(_model);
        else if (_dl.Store.ActiveModel is null) _dl.SetActive(_model);
        Completed?.Invoke(this, EventArgs.Empty);
    }

    private static string DescribeHw(HardwareInfo hw)
    {
        var gpu = hw.Gpus.Count == 0 ? "no dedicated GPU"
            : hw.BestVramBytes > 0 ? $"{hw.Gpus.OrderByDescending(g => g.DedicatedVramBytes).First().Name} {Format.Gb(hw.BestVramBytes)}"
            : hw.Gpus[0].Name;
        return $"{Format.Gb(hw.TotalRamBytes)} RAM · {gpu}";
    }
}
