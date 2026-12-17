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
    public string Tooltip => $"Watch {name}: alert me about exploited or critical {name} CVEs.";
    [ObservableProperty] private bool _isSelected;
}

/// <summary>One model card in the first-run "Local AI model" step.</summary>
public sealed partial class FirstRunTierViewModel : ObservableObject
{
    public FirstRunTierViewModel(ModelInfo info, bool canRun, bool recommended, bool bundled)
    {
        Info = info; CanRun = canRun; IsRecommended = recommended; IsBundled = bundled;
    }
    public ModelInfo Info { get; }
    public bool CanRun { get; }
    public bool IsRecommended { get; }
    public bool IsBundled { get; }
    public string Name => Info.DisplayName;
    public string DownloadText => IsBundled ? "Already included – no download" : $"{Format.Bytes(Info.SizeBytes)} download";
    public string DiskText => $"Needs {Format.Bytes((long)(Info.SizeBytes * StorageChecker.SpaceMargin))} of disk space";
    public string FitText => IsRecommended ? "Best fit for this PC"
        : CanRun ? "This PC can run it"
        : Info.Tier == ModelTier.Basic ? "Needs more memory than this PC has" : "Needs a stronger graphics card than this PC has";
    public string Description => Info.Tier switch
    {
        ModelTier.Basic => "Fastest. Runs on almost any PC; good for short summaries.",
        ModelTier.Standard => "Balanced quality and speed for everyday use.",
        ModelTier.High => "Noticeably better analysis and briefings. Best with a graphics card.",
        _ => "Best local quality. Needs a high-end graphics card.",
    };
    public string TierTip => Glossary.Get("Glossary.Tier." + Info.Tier);
    [ObservableProperty] private bool _isSelected;
}

/// <summary>
/// First-run window: step 1 = welcome, hardware and vendors; step 2 = "Local AI model" (pick a tier, use your own, or skip) with
/// the storage folder. Nothing is downloaded until the user confirms in step 2.
/// </summary>
public sealed partial class FirstRunViewModel : ViewModelBase
{
    private readonly SettingsService _settings;
    private readonly IWatchlistRepository _watch;
    private readonly ModelDownloadService _dl;
    private readonly IFolderShell _folders;
    private readonly StorageChecker _storage;
    private bool _connectClaude;

    public FirstRunViewModel(SettingsService settings, IWatchlistRepository watch, IModelCatalog catalog, IHardwareProbe probe, ModelDownloadService dl,
        IFolderShell? folders = null, StorageChecker? storage = null, BundledModels? bundled = null)
    {
        _settings = settings; _watch = watch; _dl = dl;
        _folders = folders ?? new NoFolderShell();
        _storage = storage ?? new StorageChecker();
        var hw = probe.Probe(dl.Store.ModelsDirectory);
        var recommended = catalog.Recommended(hw);
        HardwareText = DescribeHw(hw);
        foreach (var v in VendorCatalog.Common) Vendors.Add(new VendorPickViewModel(v));

        var bundledModel = bundled?.Find(catalog);
        foreach (var m in catalog.All.OrderBy(m => m.Tier))
            Tiers.Add(new FirstRunTierViewModel(m, catalog.CanRun(m, hw), recommended?.Id == m.Id, bundledModel?.Id == m.Id));
        _defaultFolder = dl.Store.ModelsDirectory;
        _folderPath = _defaultFolder;
        // Preselect: the bundled model (offline installer), else the best fit, else the smallest.
        SelectTier(Tiers.FirstOrDefault(t => t.IsBundled) ?? Tiers.FirstOrDefault(t => t.IsRecommended) ?? Tiers.FirstOrDefault());
        ModelSummary = bundledModel is not null ? $"{bundledModel.DisplayName} is included with this installer." : recommended is { } r
            ? $"Your PC can run {r.DisplayName}. You choose the model on the next page; nothing is downloaded before you confirm."
            : "You choose the model on the next page; nothing is downloaded before you confirm.";
    }

    private sealed class NoFolderShell : IFolderShell
    {
        public Task<string?> PickFolderAsync(string title, string? startFolder = null) => Task.FromResult<string?>(null);
        public Task OpenFolderAsync(string path) => Task.CompletedTask;
    }

    private readonly string _defaultFolder;

    public ObservableCollection<VendorPickViewModel> Vendors { get; } = [];
    public ObservableCollection<FirstRunTierViewModel> Tiers { get; } = [];
    public ObservableCollection<string> StorageWarnings { get; } = [];
    public string HardwareText { get; }
    public string ModelSummary { get; }

    [ObservableProperty, NotifyPropertyChangedFor(nameof(IsWelcomeStep), nameof(IsModelStep))] private int _step;
    [ObservableProperty] private FirstRunTierViewModel? _selectedTier;
    [ObservableProperty] private bool _useOwn;
    [ObservableProperty] private string _folderPath;
    [ObservableProperty] private string _freeSpaceText = "";
    [ObservableProperty] private string? _errorText;
    [ObservableProperty] private bool _isBusy;

    public bool IsWelcomeStep => Step == 0;
    public bool IsModelStep => Step == 1;
    /// <summary>The storage row only matters when a model will be downloaded or copied.</summary>
    public bool ShowStorage => SelectedTier is not null;
    public bool HasStorageWarnings => StorageWarnings.Count > 0;
    public bool IsDefaultFolder => string.Equals(FolderPath, _defaultFolder, StringComparison.OrdinalIgnoreCase);
    public bool HasError => !string.IsNullOrEmpty(ErrorText);
    public string PrimaryText => UseOwn ? "Continue and open Settings" : SelectedTier is { IsBundled: true } ? "Continue" : SelectedTier is not null ? "Download and continue" : "Continue";
    public string PrimaryTip => SelectedTier is { IsBundled: false } ? "Starts the download now. You can keep using ThreatPulse while it runs." : "";

    /// <summary>Which Settings section to open after the window closes (null = none).</summary>
    public SettingsSection? OpenSettingsSection { get; private set; }
    /// <summary>True if the shell should open Settings after the first run.</summary>
    public bool OpenSettingsAfter => OpenSettingsSection is not null;
    public event EventHandler? Completed;

    partial void OnFolderPathChanged(string value) { OnPropertyChanged(nameof(IsDefaultFolder)); RefreshStorage(); }
    partial void OnSelectedTierChanged(FirstRunTierViewModel? value) { OnPropertyChanged(nameof(ShowStorage)); OnPropertyChanged(nameof(PrimaryText)); OnPropertyChanged(nameof(PrimaryTip)); RefreshStorage(); }
    partial void OnUseOwnChanged(bool value) => OnPropertyChanged(nameof(PrimaryText));
    partial void OnErrorTextChanged(string? value) => OnPropertyChanged(nameof(HasError));

    private void SelectTier(FirstRunTierViewModel? tier)
    {
        UseOwn = false;
        foreach (var t in Tiers) t.IsSelected = ReferenceEquals(t, tier);
        SelectedTier = tier;
    }

    private void RefreshStorage()
    {
        StorageWarnings.Clear();
        if (SelectedTier is not { } tier) { FreeSpaceText = ""; OnPropertyChanged(nameof(HasStorageWarnings)); return; }
        var report = _storage.Check(FolderPath, tier.Info.SizeBytes);
        FreeSpaceText = report.FreeBytes is { } f ? $"{Format.Bytes(f)} free on this drive" : "Free space unknown";
        foreach (var w in report.Warnings) StorageWarnings.Add(w.Text);
        OnPropertyChanged(nameof(HasStorageWarnings));
    }

    [RelayCommand] private void SelectTierCard(FirstRunTierViewModel? tier) { if (tier is not null) SelectTier(tier); }

    [RelayCommand]
    private void ChooseOwn()
    {
        foreach (var t in Tiers) t.IsSelected = false;
        SelectedTier = null;
        UseOwn = true;
    }

    [RelayCommand] private void ConnectClaude() { _connectClaude = true; Step = 1; }
    [RelayCommand] private void Next() => Step = 1;
    [RelayCommand] private void Back() => Step = 0;
    [RelayCommand] private void ResetFolder() => FolderPath = _defaultFolder;

    [RelayCommand]
    private async Task ChangeFolderAsync()
    {
        var picked = await _folders.PickFolderAsync("Choose where to store AI models", Directory.Exists(FolderPath) ? FolderPath : null);
        if (!string.IsNullOrWhiteSpace(picked)) FolderPath = picked;
    }

    /// <summary>Primary button: download (or copy the bundled model) into the chosen folder, or open Settings for "use my own".</summary>
    [RelayCommand]
    private async Task ContinueAsync()
    {
        if (IsBusy) return;
        ErrorText = null;
        if (SelectedTier is { } tier)
        {
            if (!await ApplyFolderAsync()) return;
            if (_dl.Store.IsInstalled(tier.Info)) _dl.SetActive(tier.Info); // already in the chosen folder
            else if (tier.IsBundled) _dl.StartBundled(tier.Info);
            else _dl.Start(tier.Info);
        }
        else if (UseOwn) OpenSettingsSection = SettingsSection.AiModel;
        await FinishAsync();
    }

    [RelayCommand]
    private async Task SkipAsync()
    {
        if (IsBusy) return;
        await FinishAsync();
    }

    /// <summary>Switches the model folder before anything is stored (an empty folder, so nothing is moved).</summary>
    private async Task<bool> ApplyFolderAsync()
    {
        if (string.Equals(FolderPath, _dl.Store.ModelsDirectory, StringComparison.OrdinalIgnoreCase)) return true;
        IsBusy = true;
        try
        {
            if (_storage.Check(FolderPath, 0).HasBlocking) { ErrorText = "ThreatPulse cannot write to that folder. Choose another one."; return false; }
            await _dl.Store.ChangeDirectoryAsync(FolderPath, moveExisting: false, progress: null);
            _settings.Save();
            return true;
        }
        catch (Exception ex) { ErrorText = "Could not use that folder: " + ex.Message; return false; }
        finally { IsBusy = false; }
    }

    private async Task FinishAsync()
    {
        foreach (var v in Vendors.Where(v => v.IsSelected))
        {
            try { await _watch.AddAsync(WatchKind.Vendor, v.Name); } catch (Exception) { /* non-fatal */ }
        }
        if (OpenSettingsSection is null && _connectClaude) OpenSettingsSection = SettingsSection.CloudAi;
        _settings.Current.FirstRunComplete = true;
        _settings.Save();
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
