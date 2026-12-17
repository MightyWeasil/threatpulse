using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Extensions.DependencyInjection;
using ThreatPulse.App.Services;
using ThreatPulse.Core.LocalAi;

namespace ThreatPulse.App.ViewModels;

/// <summary>Settings > Local AI Model: the "Model folder" row, the move/start-empty dialog and "Reset to defaults".</summary>
public sealed partial class SettingsViewModel
{
    private IFolderShell? _folderShell;
    private StorageChecker _storageChecker = new();
    private CancellationTokenSource? _moveCts;

    [ObservableProperty] private string _modelFolderPath = "";
    [ObservableProperty] private string _modelFolderUsedText = "";
    [ObservableProperty] private string _modelFolderFreeText = "";
    [ObservableProperty] private bool _modelFolderMissing;
    [ObservableProperty] private string _modelFolderNote = "";

    // Move dialog
    [ObservableProperty] private bool _showMoveDialog;
    [ObservableProperty] private string _pendingFolder = "";
    [ObservableProperty] private string _moveDialogTitle = "";
    [ObservableProperty] private string _moveDialogText = "";
    [ObservableProperty] private bool _canMoveModels;
    [ObservableProperty] private bool _isMoving;
    [ObservableProperty] private double _movePercent;
    [ObservableProperty] private string _moveProgressText = "";
    [ObservableProperty] private string? _moveError;
    public ObservableCollection<string> MoveWarnings { get; } = [];
    public bool HasMoveWarnings => MoveWarnings.Count > 0;
    public bool HasMoveError => !string.IsNullOrEmpty(MoveError);
    public bool HasModelFolderNote => !string.IsNullOrEmpty(ModelFolderNote);
    partial void OnMoveErrorChanged(string? value) => OnPropertyChanged(nameof(HasMoveError));
    partial void OnModelFolderNoteChanged(string value) => OnPropertyChanged(nameof(HasModelFolderNote));
    public string StartEmptyLabel => CanMoveModels ? "Start empty there" : "Use this folder";
    partial void OnCanMoveModelsChanged(bool value) => OnPropertyChanged(nameof(StartEmptyLabel));
    public bool IsNotMoving => !IsMoving;
    partial void OnIsMovingChanged(bool value) => OnPropertyChanged(nameof(IsNotMoving));

    private void InitModelFolder(IServiceProvider? sp)
    {
        _folderShell = sp?.GetService<IFolderShell>();
        _storageChecker = sp?.GetService<StorageChecker>() ?? new StorageChecker();
        RefreshModelFolder();
    }

    private long InstalledModelBytes()
    {
        long total = 0;
        foreach (var m in _catalog.All.Where(_dl.Store.IsInstalled))
        {
            try
            {
                var f = new FileInfo(_dl.Store.PathFor(m));
                total += f.Exists ? f.Length : m.SizeBytes;
            }
            catch (IOException) { total += m.SizeBytes; }
        }
        return total;
    }

    private void RefreshModelFolder()
    {
        var path = _dl.Store.ModelsDirectory;
        ModelFolderPath = path;
        ModelFolderMissing = _dl.Store.DirectoryMissing || !Directory.Exists(path);
        var used = ModelFolderMissing ? 0 : InstalledModelBytes();
        ModelFolderUsedText = ModelFolderMissing ? "folder not found" : $"{Format.Bytes(used)} used by models";
        var free = ModelFolderMissing ? null : _storageChecker.FreeBytes(path);
        ModelFolderFreeText = free is { } f ? $"{Format.Bytes(f)} free" : "";
    }

    /// <summary>Folder picker, then the "Move my models there / Start empty there" dialog.</summary>
    [RelayCommand]
    private async Task ChangeModelFolderAsync()
    {
        ModelFolderNote = "";
        if (_dl.IsDownloading) { ModelFolderNote = "A model is downloading. Change the folder when it has finished."; return; }
        if (_folderShell is null) return;
        var picked = await _folderShell.PickFolderAsync("Choose where to store AI models", Directory.Exists(ModelFolderPath) ? ModelFolderPath : null);
        if (!string.IsNullOrWhiteSpace(picked)) BeginFolderChange(picked);
    }

    /// <summary>Opens the dialog for <paramref name="folder"/> (used by the picker; public so tests can skip the native dialog).</summary>
    public void BeginFolderChange(string folder)
    {
        MoveError = null; MoveWarnings.Clear();
        if (string.Equals(Path.GetFullPath(folder).TrimEnd('\\', '/'), Path.GetFullPath(ModelFolderPath).TrimEnd('\\', '/'), StringComparison.OrdinalIgnoreCase))
        {
            ModelFolderNote = "That is already the model folder.";
            return;
        }
        PendingFolder = folder;
        var used = ModelFolderMissing ? 0 : InstalledModelBytes();
        CanMoveModels = used > 0;
        MoveDialogTitle = "Change the model folder";
        MoveDialogText = CanMoveModels
            ? $"Your models ({Format.Bytes(used)}) are in the current folder. Move them to the new folder, or start with an empty folder (you can download models again from here)."
            : "No models are installed yet. ThreatPulse will store future downloads in the new folder.";
        var report = _storageChecker.Check(folder, used);
        foreach (var w in report.Warnings) MoveWarnings.Add(w.Text);
        OnPropertyChanged(nameof(HasMoveWarnings));
        MovePercent = 0; MoveProgressText = "";
        ShowMoveDialog = true;
    }

    [RelayCommand]
    private Task MoveModelsAsync() => ApplyFolderChangeAsync(moveExisting: true);

    [RelayCommand]
    private Task StartEmptyAsync() => ApplyFolderChangeAsync(moveExisting: false);

    [RelayCommand]
    private void CancelMove()
    {
        if (IsMoving) { _moveCts?.Cancel(); return; }
        ShowMoveDialog = false;
    }

    private async Task ApplyFolderChangeAsync(bool moveExisting)
    {
        if (IsMoving) return;
        MoveError = null;
        if (_storageChecker.Check(PendingFolder, 0).HasBlocking) { MoveError = "ThreatPulse cannot write to that folder. Choose another one."; return; }
        IsMoving = true; MovePercent = 0; MoveProgressText = moveExisting ? "Starting…" : "";
        var engine = _dl.Engine;
        var wasRunning = engine.State is EngineState.Ready or EngineState.Starting;
        _moveCts = new CancellationTokenSource();
        var progress = new Progress<DownloadProgress>(p =>
        {
            MovePercent = p.TotalBytes > 0 ? Math.Clamp(100.0 * p.BytesReceived / p.TotalBytes, 0, 100) : 0;
            MoveProgressText = $"{(int)MovePercent}%  ·  {Format.Bytes(p.BytesReceived)} of {Format.Bytes(p.TotalBytes)}" + (p.BytesPerSecond > 0 ? $"  ·  {Format.Bytes((long)p.BytesPerSecond)}/s" : "");
        });
        try
        {
            await engine.StopAsync(); // the engine holds the model file open
            await _dl.Store.ChangeDirectoryAsync(PendingFolder, moveExisting, moveExisting ? progress : null, _moveCts.Token);
            _settings.Save();
            ShowMoveDialog = false;
            RefreshModelFolder(); RefreshModels();
            ModelFolderNote = moveExisting ? "Models moved." : "Now using the new folder.";
            _center.Post(moveExisting ? "Models moved" : "Model folder changed", _dl.Store.ModelsDirectory);
        }
        catch (OperationCanceledException) { MoveError = "Cancelled. Your models stay in the old folder."; }
        catch (Exception ex) { MoveError = "Could not change the folder: " + ex.Message; }
        finally
        {
            IsMoving = false;
            _moveCts?.Dispose(); _moveCts = null;
            if (wasRunning && _dl.Store.ActiveModel is { } active)
                _ = RestartEngineAsync(engine, active);
        }
    }

    private static async Task RestartEngineAsync(ILocalEngine engine, ModelInfo model)
    {
        try { await engine.StartAsync(model); } catch (Exception) { /* it starts again lazily on the next request */ }
    }

    [RelayCommand]
    private async Task OpenModelFolderAsync()
    {
        if (_folderShell is not null && Directory.Exists(ModelFolderPath)) await _folderShell.OpenFolderAsync(ModelFolderPath);
    }

    // ---- Reset to defaults (idle unload, GPU, gaming pause) ------------------
    public const int DefaultIdleUnloadMinutes = 2;

    [RelayCommand]
    private void ResetLocalAiDefaults()
    {
        IdleUnload = IdleUnloadOptions.First(o => o.Value == DefaultIdleUnloadMinutes);
        UseGpuForLocalAi = true;
        PauseAiWhileGaming = true;
        LocalAiResetNote = "Idle unload, graphics card use and pause while gaming are back to their defaults.";
    }
    [ObservableProperty] private string _localAiResetNote = "";
}
