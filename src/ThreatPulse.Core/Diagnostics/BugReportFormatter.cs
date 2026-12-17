using System.Text;

namespace ThreatPulse.Core.Diagnostics;

/// <summary>What the user typed in the "Report a bug" form.</summary>
public sealed record BugReportForm(string Title, string What, string Expected, string Steps)
{
    public bool IsEmpty => string.IsNullOrWhiteSpace(Title) && string.IsNullOrWhiteSpace(What);
}

/// <summary>Builds the report text, the email subject/file name and the pre-filled GitHub issue URL.</summary>
public static class BugReportFormatter
{
    public const string RepoUrl = "https://github.com/MightyWeasil/threatpulse";
    public const string IssueTemplate = "bug_report.yml";
    public const int MaxUrlLength = 7000;
    public const string LogNote = "Log excerpt: paste the copied log below.";

    public static string EffectiveTitle(BugReportForm f)
    {
        var t = f.Title.Trim();
        if (t.Length > 0) return t;
        var first = f.What.Trim().Split('\n')[0].Trim();
        return first.Length > 80 ? first[..80] + "…" : first.Length > 0 ? first : "Bug report";
    }

    public static string Subject(BugReportForm f) => "[ThreatPulse bug] " + EffectiveTitle(f);
    public static string FileName(DateTime now) => $"ThreatPulse bug report {now:yyyy-MM-dd HHmm}.txt";

    private static void Section(StringBuilder sb, string heading, string text)
    {
        sb.AppendLine(heading).AppendLine(string.IsNullOrWhiteSpace(text) ? "(not given)" : text.Trim()).AppendLine();
    }

    /// <summary>Everything that goes into the saved file, the clipboard and the email attachment (and the on-screen preview).</summary>
    public static string FullText(BugReportForm f, DiagnosticsReport? d)
    {
        var sb = new StringBuilder();
        sb.AppendLine("ThreatPulse bug report").AppendLine().AppendLine("Title: " + EffectiveTitle(f)).AppendLine();
        Section(sb, "What happened?", f.What);
        Section(sb, "What did you expect?", f.Expected);
        Section(sb, "Steps to reproduce", f.Steps);
        if (d is null) sb.AppendLine("Diagnostic info: not included (switched off by the user).");
        else
        {
            sb.AppendLine("Diagnostic info (secrets, e-mail addresses and your Windows user name are removed)").AppendLine(d.Summary);
            if (d.LogExcerpt.Length > 0) sb.AppendLine().AppendLine(d.LogExcerpt);
        }
        return sb.ToString().TrimEnd() + "\n";
    }

    /// <summary>Short email body (the full report is the attachment).</summary>
    public static string EmailBody(BugReportForm f, DiagnosticsReport? d)
    {
        var sb = new StringBuilder();
        Section(sb, "What happened?", f.What);
        Section(sb, "What did you expect?", f.Expected);
        Section(sb, "Steps to reproduce", f.Steps);
        if (d is not null) sb.AppendLine(d.Summary).AppendLine().AppendLine("The full diagnostic report is attached.");
        return sb.ToString().TrimEnd() + "\n";
    }

    /// <summary>
    /// https://github.com/.../issues/new?template=bug_report.yml&amp;labels=bug&amp;title=...&amp;body=... plus one parameter per issue-form field
    /// (version, what, expected, steps, diagnostics). The log excerpt is NOT in the URL (it goes on the clipboard); long text is cut until the URL fits.
    /// </summary>
    public static string BuildIssueUrl(BugReportForm f, DiagnosticsReport? d, string version, int maxLength = MaxUrlLength)
    {
        for (var cap = 1600; ; cap /= 2)
        {
            var url = Compose(f, d, version, cap);
            if (url.Length <= maxLength || cap <= 20) return url.Length <= maxLength ? url : url[..maxLength];
        }
    }

    private static string Cut(string s, int cap) => s.Length <= cap ? s : s[..Math.Max(0, cap)] + "… (cut, see the copied report)";

    private static string Compose(BugReportForm f, DiagnosticsReport? d, string version, int cap)
    {
        var what = Cut(f.What.Trim(), cap); var expected = Cut(f.Expected.Trim(), cap); var steps = Cut(f.Steps.Trim(), cap);
        var diag = d is null ? "" : Cut(d.Summary, cap * 2) + (d.LogExcerpt.Length > 0 ? "\n\n" + LogNote : "");
        var body = new StringBuilder();
        body.AppendLine("### What happened?").AppendLine(what.Length > 0 ? what : "(not given)").AppendLine();
        body.AppendLine("### What did you expect?").AppendLine(expected.Length > 0 ? expected : "(not given)").AppendLine();
        if (steps.Length > 0) body.AppendLine("### Steps to reproduce").AppendLine(steps).AppendLine();
        if (diag.Length > 0) body.AppendLine("### Diagnostic info").AppendLine("```").AppendLine(diag).AppendLine("```");
        var q = new List<string>
        {
            "template=" + IssueTemplate,
            "labels=bug",
            "title=" + Uri.EscapeDataString(Cut(EffectiveTitle(f), 120)),
            "version=" + Uri.EscapeDataString(version),
            "what=" + Uri.EscapeDataString(what),
            "expected=" + Uri.EscapeDataString(expected),
            "steps=" + Uri.EscapeDataString(steps),
            "diagnostics=" + Uri.EscapeDataString(diag),
            "body=" + Uri.EscapeDataString(body.ToString().TrimEnd()),
        };
        return RepoUrl + "/issues/new?" + string.Join('&', q);
    }
}
