using System.Runtime.InteropServices;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Extensions.DependencyInjection;
using ThreatPulse.App.Services;
using ThreatPulse.Core;
using ThreatPulse.Core.Ai;
using ThreatPulse.Core.Alerts;
using ThreatPulse.Core.Diagnostics;

namespace ThreatPulse.App.ViewModels;

/// <summary>
/// Settings > Report a bug. The user fills in a short form; diagnostics are gathered, redacted and shown in a read-only preview
/// that is exactly what "Save", "Copy" and "Email" send. "Open on GitHub" sends the form plus the short diagnostic summary in the URL and puts
/// the log excerpt on the clipboard.
/// </summary>
public sealed partial class SettingsViewModel
{
    private AttachmentMailer? _mailer;
    private ISyncService? _syncService;
    private AppPaths? _appPaths;
    private DiagnosticsReport? _diag;
    private bool _bugLoading = true;

    /// <summary>Folder for "Save report as file" (default: Documents). Tests override it.</summary>
    public Func<string> ReportFolder { get; set; } = () =>
    {
        var docs = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
        return string.IsNullOrEmpty(docs) ? Path.GetTempPath() : docs;
    };
    public Func<DateTime> Clock { get; set; } = () => DateTime.Now;

    [ObservableProperty] private string _bugTitle = "";
    [ObservableProperty] private string _bugWhat = "";
    [ObservableProperty] private string _bugExpected = "";
    [ObservableProperty] private string _bugSteps = "";
    [ObservableProperty] private bool _includeDiagnostics = true;
    [ObservableProperty] private string _reportPreview = "";
    [ObservableProperty] private string _bugStatus = "";
    [ObservableProperty] private bool _bugStatusIsError;
    [ObservableProperty] private bool _isSendingReport;
    [ObservableProperty] private bool _canEmailReport;
    public bool HasBugStatus => !string.IsNullOrEmpty(BugStatus);
    public string EmailReportTip => $"Sends the report with the full diagnostic file attached to {_settings.Current.Email.To}. Forward it to whoever is helping you.";

    partial void OnBugStatusChanged(string value) => OnPropertyChanged(nameof(HasBugStatus));
    partial void OnBugTitleChanged(string value) => UpdatePreview();
    partial void OnBugWhatChanged(string value) => UpdatePreview();
    partial void OnBugExpectedChanged(string value) => UpdatePreview();
    partial void OnBugStepsChanged(string value) => UpdatePreview();
    partial void OnIncludeDiagnosticsChanged(bool value) => UpdatePreview();

    private void InitReportBug(IServiceProvider? sp)
    {
        _mailer = sp?.GetService<AttachmentMailer>();
        _syncService = sp?.GetService<ISyncService>();
        _appPaths = sp?.GetService<AppPaths>();
        if (sp?.GetService<AppController>() is { } controller) controller.ReportBugRequested += OnReportBugRequested;
        _bugLoading = false;
        UpdatePreview();
    }

    private void OnReportBugRequested(string? prefill)
    {
        SelectSection(SettingsSection.ReportBug);
        if (!string.IsNullOrWhiteSpace(prefill))
        {
            var text = prefill.Trim();
            if (!BugWhat.Contains(text, StringComparison.Ordinal)) BugWhat = string.IsNullOrWhiteSpace(BugWhat) ? text : BugWhat.TrimEnd() + "\n\n" + text;
        }
    }

    /// <summary>Gathers (and redacts) the diagnostics; called when the section opens and by "Refresh".</summary>
    [RelayCommand]
    public async Task RefreshDiagnosticsAsync()
    {
        CanEmailReport = _mailer?.IsConfigured == true;
        OnPropertyChanged(nameof(EmailReportTip));
        var input = new DiagnosticsInput(
            Updates.CurrentVersion, RuntimeInformation.OSDescription, _settings.Current, Hardware, _dl.Store.ActiveModel,
            SyncErrors(), _syncService?.LastSync, _appPaths?.LogsDirectory);
        var redactor = BuildRedactor();
        try { _diag = await Task.Run(() => new DiagnosticsCollector(redactor).Collect(input)); }
        catch (Exception ex) { _diag = new DiagnosticsReport("Could not collect diagnostics: " + ex.Message, "", "Could not collect diagnostics: " + ex.Message); }
        UpdatePreview();
    }

    private IReadOnlyList<string> SyncErrors() =>
        _syncService?.LastError is { Length: > 0 } e ? e.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries) : [];

    /// <summary>Every secret the app knows: stored keys, the SMTP password, the local engine's per-start key.</summary>
    private Redactor BuildRedactor()
    {
        var r = new Redactor();
        var names = new List<string> { SecretNames.ClaudeApiKey, SecretNames.NvdApiKey, SecretNames.ExternalLocalApiKey, SecretNames.SmtpPassword };
        names.AddRange(Enum.GetValues<AiProviderKind>().Select(SecretNames.ProviderKey));
        foreach (var n in names)
        {
            try { r.AddSecret(_secrets.Get(n)); } catch (Exception) { /* credential store unavailable: patterns still apply */ }
        }
        // Keys typed into the page but not saved yet.
        foreach (var p in Providers) r.AddSecret(p.ApiKey);
        r.AddSecret(NvdApiKey); r.AddSecret(ExternalApiKey); r.AddSecret(EmailPassword);
        try { r.AddSecret(_dl.Engine.ApiKey); } catch (Exception) { }
        return r;
    }

    private BugReportForm Form => new(BugTitle, BugWhat, BugExpected, BugSteps);

    private void UpdatePreview()
    {
        if (_bugLoading) return;
        ReportPreview = BugReportFormatter.FullText(Form, IncludeDiagnostics ? _diag ?? new DiagnosticsReport("(gathering diagnostics…)", "", "") : null);
    }

    private bool Validate()
    {
        if (!Form.IsEmpty) return true;
        BugStatusIsError = true;
        BugStatus = "Add a short title or describe what happened first.";
        return false;
    }

    private void Ok(string text) { BugStatusIsError = false; BugStatus = text; }
    private void Fail(string text) { BugStatusIsError = true; BugStatus = text; }

    private async Task<DiagnosticsReport?> EnsureDiagnosticsAsync()
    {
        if (!IncludeDiagnostics) return null;
        if (_diag is null) await RefreshDiagnosticsAsync();
        return _diag;
    }

    [RelayCommand]
    private async Task OpenOnGitHubAsync()
    {
        if (!Validate()) return;
        var d = await EnsureDiagnosticsAsync();
        var url = BugReportFormatter.BuildIssueUrl(Form, d, Updates.CurrentVersion);
        var copiedLog = d is { LogExcerpt.Length: > 0 };
        if (copiedLog) await _shell.CopyTextAsync(d!.LogExcerpt);
        await _shell.OpenUrlAsync(url);
        Ok(copiedLog
            ? "Opened GitHub in your browser. The log excerpt is on your clipboard: paste it into the Diagnostic info box. You need a free GitHub account."
            : "Opened GitHub in your browser. You need a free GitHub account.");
    }

    [RelayCommand]
    private async Task EmailReportAsync()
    {
        if (!Validate() || _mailer is null) return;
        if (!_mailer.IsConfigured) { Fail("Set up email in Settings > Notifications first."); return; }
        IsSendingReport = true; Ok("Sending…");
        try
        {
            var d = await EnsureDiagnosticsAsync();
            var attach = EmailAttachment.Text(BugReportFormatter.FileName(Clock()), BugReportFormatter.FullText(Form, d));
            var r = await _mailer.SendAsync(BugReportFormatter.Subject(Form), BugReportFormatter.EmailBody(Form, d), [attach]);
            if (r.Sent) Ok($"Sent to {_settings.Current.Email.To} with the full report attached.");
            else Fail("Could not send the email: " + (r.Error ?? r.Note ?? "unknown error"));
        }
        finally { IsSendingReport = false; }
    }

    [RelayCommand]
    private async Task SaveReportAsync()
    {
        if (!Validate()) return;
        var d = await EnsureDiagnosticsAsync();
        try
        {
            var dir = ReportFolder();
            Directory.CreateDirectory(dir);
            var path = Path.Combine(dir, BugReportFormatter.FileName(Clock()));
            await File.WriteAllTextAsync(path, BugReportFormatter.FullText(Form, d), new System.Text.UTF8Encoding(false));
            LastSavedReportPath = path;
            Ok("Saved to " + path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { Fail("Could not save the file: " + ex.Message); }
    }

    public string? LastSavedReportPath { get; private set; }

    [RelayCommand]
    private async Task CopyReportAsync()
    {
        if (!Validate()) return;
        var d = await EnsureDiagnosticsAsync();
        await _shell.CopyTextAsync(BugReportFormatter.FullText(Form, d));
        Ok("Copied. Paste it into an email or a GitHub issue.");
    }
}
