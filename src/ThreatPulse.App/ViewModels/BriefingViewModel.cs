using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ThreatPulse.App.Services;
using ThreatPulse.Core.Data;
using ThreatPulse.Core.Models;

namespace ThreatPulse.App.ViewModels;

public sealed record BriefingEntry(Briefing Briefing)
{
    public string DateText => Briefing.Date == DateOnly.FromDateTime(DateTime.Today) ? "Today"
        : Briefing.Date == DateOnly.FromDateTime(DateTime.Today.AddDays(-1)) ? "Yesterday"
        : Briefing.Date.ToString("ddd, d MMM");
    public string Sub => Briefing.Date.ToString("yyyy-MM-dd");
}

public sealed partial class BriefingViewModel : ViewModelBase
{
    private readonly IBriefingRepository _repo;
    private readonly IBriefingGenerator _generator;
    private readonly IShell _shell;
    private readonly NotificationCenter _center;
    private bool _loaded;

    public BriefingViewModel(IBriefingRepository repo, IBriefingGenerator generator, IShell shell, NotificationCenter center)
    {
        _repo = repo; _generator = generator; _shell = shell; _center = center;
    }

    public ObservableCollection<BriefingEntry> Entries { get; } = [];
    [ObservableProperty] private BriefingEntry? _selected;
    [ObservableProperty] private bool _isGenerating;
    [ObservableProperty] private string? _error;

    public string Markdown => Selected?.Briefing.Content ?? "";
    public bool HasBriefing => Selected is not null;
    public string Heading => Selected is null ? "Briefing" : $"Briefing · {Selected.Briefing.Date:dddd, d MMMM yyyy}";
    public string MetaText => Selected is null ? "" : $"Generated {Selected.Briefing.CreatedAt.ToLocalTime():HH:mm}" + (string.IsNullOrEmpty(Selected.Briefing.Model) ? "" : $" by {Selected.Briefing.Model}");
    public string GenerateText => IsGenerating ? "Generating…" : Selected?.Briefing.Date == DateOnly.FromDateTime(DateTime.Today) ? "Regenerate" : "Generate today's briefing";
    public bool NoBriefingToday => !Entries.Any(e => e.Briefing.Date == DateOnly.FromDateTime(DateTime.Today));

    partial void OnSelectedChanged(BriefingEntry? value)
    {
        OnPropertyChanged(nameof(Markdown)); OnPropertyChanged(nameof(HasBriefing));
        OnPropertyChanged(nameof(Heading)); OnPropertyChanged(nameof(MetaText)); OnPropertyChanged(nameof(GenerateText));
    }
    partial void OnIsGeneratingChanged(bool value) => OnPropertyChanged(nameof(GenerateText));

    public override async Task ActivateAsync()
    {
        if (_loaded) return;
        _loaded = true;
        await LoadAsync(null);
    }

    private async Task LoadAsync(DateOnly? select)
    {
        var all = await _repo.GetRecentAsync(30);
        Entries.Clear();
        foreach (var b in all.OrderByDescending(b => b.Date)) Entries.Add(new BriefingEntry(b));
        Selected = Entries.FirstOrDefault(e => e.Briefing.Date == select) ?? Entries.FirstOrDefault();
        OnPropertyChanged(nameof(NoBriefingToday)); OnPropertyChanged(nameof(GenerateText));
    }

    [RelayCommand]
    private async Task RegenerateAsync()
    {
        if (IsGenerating) return;
        IsGenerating = true; Error = null;
        try
        {
            var today = DateOnly.FromDateTime(DateTime.Today);
            await _generator.GenerateAsync(today);
            await LoadAsync(today);
        }
        catch (Exception ex) { Error = $"Could not generate the briefing: {ex.Message}"; }
        finally { IsGenerating = false; }
    }

    [RelayCommand]
    private async Task CopyMarkdownAsync()
    {
        if (Selected is null) return;
        await _shell.CopyTextAsync(Selected.Briefing.Content);
        _center.Post("Copied", "Briefing copied as Markdown.");
    }
}
