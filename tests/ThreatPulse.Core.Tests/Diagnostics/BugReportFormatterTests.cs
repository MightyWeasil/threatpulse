using ThreatPulse.Core.Diagnostics;
using Xunit;

namespace ThreatPulse.Core.Tests;

public class BugReportFormatterTests
{
    private static readonly DiagnosticsReport Diag = new("ThreatPulse: 0.4.0\nWindows: 11", "===== log =====\nline", "ThreatPulse: 0.4.0\nWindows: 11\n\n===== log =====\nline");

    [Fact]
    public void Url_has_template_labels_title_and_body_and_stays_under_the_limit_for_huge_input()
    {
        var f = new BugReportForm("Crash on start", new string('x', 20_000), new string('y', 20_000), new string('z', 20_000));
        var url = BugReportFormatter.BuildIssueUrl(f, Diag, "0.4.0");
        Assert.StartsWith("https://github.com/MightyWeasil/threatpulse/issues/new?template=bug_report.yml&labels=bug&title=Crash%20on%20start", url);
        Assert.Contains("&body=", url);
        Assert.Contains("&what=", url);
        Assert.True(url.Length <= BugReportFormatter.MaxUrlLength, url.Length.ToString());
        Assert.True(Uri.TryCreate(url, UriKind.Absolute, out _));
    }

    [Fact]
    public void Url_for_short_input_is_not_truncated_and_never_contains_the_log_excerpt()
    {
        var f = new BugReportForm("T", "It broke & stopped", "Work", "1. open");
        var url = BugReportFormatter.BuildIssueUrl(f, Diag, "0.4.0");
        Assert.Contains(Uri.EscapeDataString("It broke & stopped"), url);
        Assert.Contains(Uri.EscapeDataString("paste the copied log below"), url);
        Assert.DoesNotContain("===", Uri.UnescapeDataString(url.Split("&body=")[0].Split("&diagnostics=")[1]));
        Assert.DoesNotContain(Uri.EscapeDataString("===== log"), url);
    }

    [Fact]
    public void Without_diagnostics_nothing_about_the_pc_is_included()
    {
        var url = BugReportFormatter.BuildIssueUrl(new BugReportForm("T", "w", "", ""), null, "0.4.0");
        Assert.DoesNotContain("Windows", url);
        Assert.Contains("diagnostics=&", url);
    }

    [Fact]
    public void Title_falls_back_to_first_line_of_what_happened()
    {
        Assert.Equal("Feed is empty", BugReportFormatter.EffectiveTitle(new BugReportForm("", "Feed is empty\nmore", "", "")));
        Assert.Equal("[ThreatPulse bug] Bug report", BugReportFormatter.Subject(new BugReportForm("", "", "", "")));
    }

    [Fact]
    public void Full_text_has_all_sections_and_file_name_follows_the_pattern()
    {
        var t = BugReportFormatter.FullText(new BugReportForm("T", "what", "exp", ""), Diag);
        Assert.Contains("What happened?\nwhat", t.Replace("\r\n", "\n"));
        Assert.Contains("Steps to reproduce\n(not given)", t.Replace("\r\n", "\n"));
        Assert.Contains("===== log =====", t);
        Assert.Equal("ThreatPulse bug report 2026-12-17 0930.txt", BugReportFormatter.FileName(new DateTime(2026, 12, 17, 9, 30, 0)));
        Assert.Contains("not included", BugReportFormatter.FullText(new BugReportForm("T", "w", "", ""), null));
    }
}
