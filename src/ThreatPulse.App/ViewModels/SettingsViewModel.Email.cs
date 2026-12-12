using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Extensions.DependencyInjection;
using ThreatPulse.App.Services;
using ThreatPulse.Core;
using ThreatPulse.Core.Alerts;

namespace ThreatPulse.App.ViewModels;

public sealed partial class EmailKindOption : ObservableObject
{
    private readonly Action<AlertKindName, bool> _changed;
    public EmailKindOption(AlertKindName kind, string label, string tip, bool isChecked, Action<AlertKindName, bool> changed)
    {
        Kind = kind; Label = label; Tip = tip; _isChecked = isChecked; _changed = changed;
    }
    public AlertKindName Kind { get; }
    public string Label { get; }
    public string Tip { get; }
    [ObservableProperty] private bool _isChecked;
    partial void OnIsCheckedChanged(bool value) => _changed(Kind, value);
}

public sealed record EmailPreset(string Name, string Host, int Port, string Security, string Note);
public sealed record EmailSecurityOption(string Value, string Label);

/// <summary>Alert sound and email notifications (Settings > Notifications).</summary>
public sealed partial class SettingsViewModel
{
    private EmailNotifier? _email;
    private AlertSound? _sound;

    // ---- Sound -------------------------------------------------------------
    [ObservableProperty] private bool _playAlertSound;
    [ObservableProperty] private string _soundTestText = "";
    partial void OnPlayAlertSoundChanged(bool value) { _settings.Current.PlayAlertSound = value; Persist(); }

    [RelayCommand]
    private void TestSound()
    {
        var played = _sound?.PlayTest() ?? false;
        SoundTestText = played ? "Played." : OperatingSystem.IsWindows() ? "Could not play a sound. Check your Windows sound settings." : "Sound is only available on Windows.";
    }

    // ---- Email -------------------------------------------------------------
    public IReadOnlyList<EmailSecurityOption> EmailSecurityOptions { get; } =
    [
        new("StartTls", "STARTTLS (usually port 587)"),
        new("SslOnConnect", "SSL/TLS (usually port 465)"),
        new("None", "None (not encrypted)"),
    ];

    public IReadOnlyList<EmailPreset> EmailPresets { get; } =
    [
        new("Custom", "", 587, "StartTls", ""),
        new("Gmail", "smtp.gmail.com", 587, "StartTls", "Gmail needs an app password, not your normal password: turn on 2-step verification, then create one at myaccount.google.com/apppasswords."),
        new("Outlook.com", "smtp-mail.outlook.com", 587, "StartTls", "Use your full Outlook.com address as the username. If sign-in fails, create an app password in your Microsoft account security settings."),
        new("Office 365", "smtp.office365.com", 587, "StartTls", "Your Microsoft 365 admin must allow SMTP AUTH for the mailbox (Authenticated SMTP)."),
    ];

    public ObservableCollection<EmailKindOption> EmailKinds { get; } = [];

    [ObservableProperty] private bool _emailEnabled;
    [ObservableProperty] private string _emailHost = "";
    [ObservableProperty] private string _emailPortText = "587";
    [ObservableProperty] private EmailSecurityOption _emailSecurity = null!;
    [ObservableProperty] private string _emailUsername = "";
    [ObservableProperty] private string _emailPassword = "";
    [ObservableProperty] private string _emailFrom = "";
    [ObservableProperty] private string _emailTo = "";
    [ObservableProperty] private bool _emailRespectQuietHours;
    [ObservableProperty] private EmailPreset? _selectedEmailPreset;
    [ObservableProperty] private string _emailPresetNote = "";
    [ObservableProperty] private string _emailTestText = "";
    [ObservableProperty] private bool _emailTestIsError;
    [ObservableProperty, NotifyCanExecuteChangedFor(nameof(SendTestEmailCommand))] private bool _isSendingTestEmail;
    public bool HasEmailPresetNote => !string.IsNullOrEmpty(EmailPresetNote);
    public bool HasEmailTestText => !string.IsNullOrEmpty(EmailTestText);
    partial void OnEmailPresetNoteChanged(string value) => OnPropertyChanged(nameof(HasEmailPresetNote));
    partial void OnEmailTestTextChanged(string value) => OnPropertyChanged(nameof(HasEmailTestText));

    private void InitEmail(IServiceProvider? sp)
    {
        _email = sp?.GetService<EmailNotifier>();
        _sound = sp?.GetService<AlertSound>();
        var s = _settings.Current;
        var e = s.Email;
        PlayAlertSound = s.PlayAlertSound;
        EmailEnabled = e.Enabled; EmailHost = e.Host; EmailPortText = e.Port.ToString();
        EmailSecurity = EmailSecurityOptions.FirstOrDefault(o => o.Value == e.Security) ?? EmailSecurityOptions[0];
        EmailUsername = e.Username; EmailFrom = e.From; EmailTo = e.To; EmailRespectQuietHours = e.RespectQuietHours;
        EmailPassword = _secrets.Get(SecretNames.SmtpPassword) ?? "";
        SelectedEmailPreset = EmailPresets.FirstOrDefault(p => p.Host.Length > 0 && p.Host.Equals(e.Host, StringComparison.OrdinalIgnoreCase)) ?? EmailPresets[0];
        EmailPresetNote = SelectedEmailPreset?.Note ?? "";
        void Kind(AlertKindName k, string label, string tip) =>
            EmailKinds.Add(new EmailKindOption(k, label, tip, e.Kinds.Contains(k), OnEmailKindChanged));
        Kind(AlertKindName.ExploitedWatchlist, "Exploited, on my watchlist", "A CVE on your watchlist that attackers are actively using. Sent right away.");
        Kind(AlertKindName.CriticalWatchlist, "Critical, on my watchlist", "A CVE with a CVSS score of 9.0 or higher that matches your watchlist.");
        Kind(AlertKindName.HighEpss, "High exploit probability", "CVEs whose EPSS score is 50% or more.");
        Kind(AlertKindName.BigNews, "Major security news", "Stories tagged as major by the summariser.");
        Kind(AlertKindName.DailyBriefing, "Daily briefing", "The morning briefing, sent as the email body.");
    }

    private void InitFeedsAndEmail(IServiceProvider? sp) { InitFeeds(sp); InitEmail(sp); }

    private void OnEmailKindChanged(AlertKindName kind, bool on)
    {
        var k = _settings.Current.Email.Kinds;
        k.Remove(kind);
        if (on) k.Add(kind);
        Persist();
    }

    partial void OnEmailEnabledChanged(bool value) { _settings.Current.Email.Enabled = value; Persist(); }
    partial void OnEmailHostChanged(string value) { _settings.Current.Email.Host = value.Trim(); Persist(); }
    partial void OnEmailPortTextChanged(string value)
    {
        if (int.TryParse(value, out var p) && p is > 0 and <= 65535) { _settings.Current.Email.Port = p; Persist(); }
    }
    partial void OnEmailSecurityChanged(EmailSecurityOption value)
    {
        if (value is null) return;
        _settings.Current.Email.Security = value.Value;
        Persist();
    }
    partial void OnEmailUsernameChanged(string value) { _settings.Current.Email.Username = value.Trim(); Persist(); }
    partial void OnEmailFromChanged(string value) { _settings.Current.Email.From = value.Trim(); Persist(); }
    partial void OnEmailToChanged(string value) { _settings.Current.Email.To = value.Trim(); Persist(); }
    partial void OnEmailRespectQuietHoursChanged(bool value) { _settings.Current.Email.RespectQuietHours = value; Persist(); }
    /// <summary>The password goes to the credential store, never to settings.json.</summary>
    partial void OnEmailPasswordChanged(string value) { if (!_loading) _secrets.Set(SecretNames.SmtpPassword, string.IsNullOrEmpty(value) ? null : value); }

    partial void OnSelectedEmailPresetChanged(EmailPreset? value)
    {
        if (value is null) return;
        EmailPresetNote = value.Note;
        if (_loading || value.Host.Length == 0) return; // Custom: keep what the user typed
        EmailHost = value.Host;
        EmailPortText = value.Port.ToString();
        EmailSecurity = EmailSecurityOptions.First(o => o.Value == value.Security);
    }

    private bool CanSendTestEmail() => !IsSendingTestEmail;

    [RelayCommand(CanExecute = nameof(CanSendTestEmail))]
    private async Task SendTestEmailAsync()
    {
        if (_email is null) { EmailTestIsError = true; EmailTestText = "Email is not available in this build."; return; }
        IsSendingTestEmail = true;
        EmailTestIsError = false;
        EmailTestText = "Sending…";
        try
        {
            _secrets.Set(SecretNames.SmtpPassword, string.IsNullOrEmpty(EmailPassword) ? null : EmailPassword);
            var r = await _email.SendTestAsync();
            EmailTestIsError = !r.Sent;
            EmailTestText = r.Sent ? $"Sent to {EmailTo.Trim()}. Check your inbox (and spam folder)." : r.Error ?? "Could not send the test email.";
        }
        finally { IsSendingTestEmail = false; }
    }
}
