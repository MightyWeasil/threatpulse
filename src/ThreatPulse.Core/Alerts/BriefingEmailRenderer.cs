using System.Globalization;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using Markdig;
using Markdig.Extensions.Tables;
using Markdig.Syntax;
using Markdig.Syntax.Inlines;
using ThreatPulse.Core.Models;

namespace ThreatPulse.Core.Alerts;

/// <summary>An email body in both forms.</summary>
public sealed record RenderedEmail(string Html, string Text);

/// <summary>
/// Turns the briefing Markdown (and alert lists) into email-client-friendly HTML plus a readable plain-text part.
/// Markdig parses with raw HTML disabled; the syntax tree is then rendered by this class, which emits only a fixed set of tags with
/// inline styles (email clients strip &lt;style&gt; blocks), HTML-encodes all text, never emits images, and only links http(s)/mailto URLs.
/// Model text is untrusted: scripts, iframes, event handlers, remote images and javascript: links cannot get through.
/// Layout is a centred 640 px table (works in Gmail, Outlook desktop/web and Apple Mail); colours are explicit on every element.
/// </summary>
public static partial class BriefingEmailRenderer
{
    private const string Font = "'Segoe UI',-apple-system,Roboto,Helvetica,Arial,sans-serif";
    private const string Ink = "#1b1f24", Muted = "#6b7280", Link = "#1d4ed8", Navy = "#1f2a44", Page = "#f3f4f6", Rule = "#e5e7eb", Red = "#b91c1c";
    private const string FooterHtml = "Sent by ThreatPulse. You get this email because email notifications are switched on. To turn them off, open ThreatPulse &gt; Settings &gt; Notifications and switch off Email.";
    private const string FooterText = "Sent by ThreatPulse. You get this email because email notifications are switched on.\nTo turn them off, open ThreatPulse > Settings > Notifications and switch off Email.";

    private static readonly MarkdownPipeline Pipeline = new MarkdownPipelineBuilder().UsePipeTables().UseAutoLinks().DisableHtml().Build();

    public static string Title(DateOnly date) => $"ThreatPulse daily briefing \u2013 {date.ToString("d MMMM yyyy", CultureInfo.InvariantCulture)}";

    public static RenderedEmail RenderBriefing(DateOnly date, string markdown)
    {
        var doc = Markdown.Parse(markdown ?? "", Pipeline);
        // The header already says "ThreatPulse daily briefing – date"; drop a leading heading that repeats it.
        var blocks = doc.ToList();
        if (blocks.Count > 0 && blocks[0] is HeadingBlock first
            && TextBlock(first).Contains("briefing", StringComparison.OrdinalIgnoreCase))
            blocks.RemoveAt(0);
        var body = new StringBuilder();
        var text = new StringBuilder();
        foreach (var b in blocks) { Block(b, body, 0); }
        text.Append(Title(date)).Append("\n\n").Append(string.Join("\n\n", blocks.Select(b => TextBlock(b)).Where(t => t.Length > 0)).TrimEnd()).Append("\n\n-- \n").Append(FooterText).Append('\n');
        return new RenderedEmail(Shell(Title(date), body.ToString()), text.ToString());
    }

    /// <param name="action">Optional lookup of the recommended action text for a CVE id.</param>
    public static RenderedEmail RenderAlerts(IReadOnlyList<Alert> alerts, Func<string, string?>? action = null)
    {
        var title = alerts.Count == 1 ? "ThreatPulse alert" : $"ThreatPulse alerts ({alerts.Count})";
        var html = new StringBuilder();
        var text = new StringBuilder(title).Append("\n\n");
        var first = true;
        foreach (var a in alerts)
        {
            if (!first) { html.Append($"<hr style=\"border:0;border-top:1px solid {Rule};margin:18px 0\">"); text.Append("----\n\n"); }
            first = false;
            var accent = a.Kind == AlertKind.ExploitedWatchlist ? Red : Navy;
            html.Append($"<h3 style=\"margin:0 0 6px;font-family:{Font};font-size:16px;line-height:1.35;color:{accent}\">").Append(Autolink(a.Title)).Append("</h3>");
            text.Append(a.Title).Append('\n');
            if (a.Changes.Count > 0)
            {
                html.Append($"<ul style=\"margin:0 0 10px;padding-left:20px;font-family:{Font};font-size:14px;line-height:1.5;color:{Ink}\">");
                foreach (var c in ChangeText.Ordered(a.Changes))
                {
                    html.Append("<li style=\"margin:0 0 3px\">").Append(Encode(ChangeText.Line(c)).Replace("\n", "<br>")).Append("</li>");
                    text.Append("- ").Append(ChangeText.Line(c)).Append('\n');
                }
                html.Append("</ul>");
            }
            else if (!string.IsNullOrWhiteSpace(a.Body))
            {
                html.Append($"<p style=\"margin:0 0 10px;font-family:{Font};font-size:14px;line-height:1.5;color:{Ink}\">").Append(Autolink(a.Body).Replace("\n", "<br>")).Append("</p>");
                text.Append(a.Body.Trim()).Append('\n');
            }
            if (a.CveId is not null)
            {
                var url = EmailMessageBuilder.CveUrl(a.CveId);
                html.Append($"<p style=\"margin:0 0 6px;font-family:{Font};font-size:14px\"><a href=\"").Append(Encode(url)).Append($"\" style=\"color:{Link}\">").Append(Encode(a.CveId)).Append(" on NVD</a></p>");
                text.Append(url).Append('\n');
                if (action?.Invoke(a.CveId) is { Length: > 0 } act)
                {
                    html.Append($"<p style=\"margin:0 0 6px;font-family:{Font};font-size:14px;color:{Ink}\"><strong>Recommended action:</strong> ").Append(Encode(act)).Append("</p>");
                    text.Append("Recommended action: ").Append(act).Append('\n');
                }
            }
            text.Append('\n');
        }
        text.Append("-- \n").Append(FooterText).Append('\n');
        return new RenderedEmail(Shell(title, html.ToString()), text.ToString());
    }

    // ---------------------------------------------------------------- page shell

    private static string Shell(string title, string content) =>
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        + "<meta name=\"color-scheme\" content=\"light\"><meta name=\"supported-color-schemes\" content=\"light\"><title>" + Encode(title) + "</title></head>"
        + $"<body style=\"margin:0;padding:0;background-color:{Page}\" bgcolor=\"{Page}\">"
        + $"<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" bgcolor=\"{Page}\" style=\"background-color:{Page}\"><tr><td align=\"center\" style=\"padding:20px 10px\">"
        + $"<table role=\"presentation\" width=\"640\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" bgcolor=\"#ffffff\" style=\"width:100%;max-width:640px;background-color:#ffffff;border:1px solid {Rule};border-radius:8px\">"
        + $"<tr><td bgcolor=\"{Navy}\" style=\"background-color:{Navy};padding:18px 24px;border-radius:8px 8px 0 0;font-family:{Font};font-size:20px;line-height:1.3;font-weight:600;color:#ffffff\">" + Encode(title) + "</td></tr>"
        + $"<tr><td style=\"padding:22px 24px 8px;font-family:{Font};font-size:15px;line-height:1.55;color:{Ink}\">" + content + "</td></tr>"
        + $"<tr><td style=\"padding:14px 24px 20px;border-top:1px solid {Rule};font-family:{Font};font-size:12px;line-height:1.5;color:{Muted}\">" + FooterHtml + "</td></tr>"
        + "</table></td></tr></table></body></html>";

    // ---------------------------------------------------------------- HTML blocks

    private static void Block(Block b, StringBuilder o, int listDepth, bool tight = false)
    {
        switch (b)
        {
            case HeadingBlock h:
                if (h.Level <= 2)
                    o.Append($"<h2 style=\"margin:22px 0 8px;padding-bottom:4px;border-bottom:1px solid {Rule};font-family:{Font};font-size:18px;line-height:1.3;color:{Navy}\">");
                else
                    o.Append($"<h3 style=\"margin:16px 0 6px;font-family:{Font};font-size:15px;line-height:1.35;color:{Navy}\">");
                Inlines(h.Inline, o, false);
                o.Append(h.Level <= 2 ? "</h2>" : "</h3>");
                break;
            case ParagraphBlock p:
                o.Append($"<p style=\"margin:0 0 {(tight ? 4 : 12)}px;font-family:{Font};font-size:15px;line-height:1.55;color:{Ink}\">");
                Inlines(p.Inline, o, false);
                o.Append("</p>");
                break;
            case ListBlock l:
                var tag = l.IsOrdered ? "ol" : "ul";
                var start = l.IsOrdered && int.TryParse(l.OrderedStart, out var st) && st != 1 ? $" start=\"{st}\"" : "";
                o.Append($"<{tag}{start} style=\"margin:0 0 12px;padding-left:24px;font-family:{Font};font-size:15px;line-height:1.55;color:{Ink}\">");
                foreach (var item in l.OfType<ListItemBlock>())
                {
                    o.Append("<li style=\"margin:0 0 6px\">");
                    foreach (var child in item) Block(child, o, listDepth + 1, tight: true);
                    o.Append("</li>");
                }
                o.Append($"</{tag}>");
                break;
            case QuoteBlock q:
                o.Append($"<blockquote style=\"margin:0 0 12px;padding:2px 0 2px 14px;border-left:3px solid #cbd5e1;color:#475569\">");
                foreach (var child in q) Block(child, o, listDepth);
                o.Append("</blockquote>");
                break;
            case CodeBlock c:
                o.Append($"<pre style=\"margin:0 0 12px;padding:10px 12px;background-color:{Page};border-radius:4px;font-family:Consolas,'Courier New',monospace;font-size:13px;line-height:1.45;color:{Ink};white-space:pre-wrap;word-wrap:break-word\">")
                    .Append(Encode(CodeText(c))).Append("</pre>");
                break;
            case ThematicBreakBlock:
                o.Append($"<hr style=\"border:0;border-top:1px solid {Rule};margin:16px 0\">");
                break;
            case Table t:
                TableHtml(t, o);
                break;
            case LeafBlock leaf when leaf.Inline is not null:
                o.Append($"<p style=\"margin:0 0 12px\">"); Inlines(leaf.Inline, o, false); o.Append("</p>");
                break;
            case LeafBlock leaf: // HtmlBlock and friends: shown as inert text
                o.Append($"<p style=\"margin:0 0 12px;font-family:{Font};font-size:15px;color:{Ink}\">").Append(Encode(leaf.Lines.ToString()).Replace("\n", "<br>")).Append("</p>");
                break;
            case ContainerBlock cb:
                foreach (var child in cb) Block(child, o, listDepth);
                break;
        }
    }

    private static void TableHtml(Table t, StringBuilder o)
    {
        o.Append($"<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" style=\"margin:0 0 12px;border-collapse:collapse;font-family:{Font};font-size:14px\">");
        foreach (var row in t.OfType<TableRow>())
        {
            o.Append("<tr>");
            foreach (var cell in row.OfType<TableCell>())
            {
                var th = row.IsHeader;
                o.Append($"<{(th ? "th" : "td")} align=\"left\" style=\"padding:6px 8px;border:1px solid {Rule};{(th ? $"background-color:{Page};font-weight:600;" : "")}color:{Ink};vertical-align:top\">");
                foreach (var para in cell.OfType<ParagraphBlock>()) Inlines(para.Inline, o, false);
                o.Append(th ? "</th>" : "</td>");
            }
            o.Append("</tr>");
        }
        o.Append("</table>");
    }

    private static string CodeText(CodeBlock c) => c.Lines.ToString().TrimEnd('\n', '\r');

    // ---------------------------------------------------------------- HTML inlines

    private static void Inlines(ContainerInline? container, StringBuilder o, bool inLink)
    {
        if (container is null) return;
        for (var i = container.FirstChild; i is not null; i = i.NextSibling) Inline(i, o, inLink);
    }

    private static void Inline(Inline i, StringBuilder o, bool inLink)
    {
        switch (i)
        {
            case LiteralInline lit:
                o.Append(inLink ? Encode(lit.Content.ToString()) : Autolink(lit.Content.ToString()));
                break;
            case LineBreakInline:
                o.Append("<br>");
                break;
            case CodeInline code:
                o.Append($"<code style=\"padding:1px 4px;background-color:{Page};border-radius:3px;font-family:Consolas,'Courier New',monospace;font-size:13px\">").Append(Encode(code.Content)).Append("</code>");
                break;
            case EmphasisInline em:
                var strong = em.DelimiterCount >= 2;
                var italic = em.DelimiterCount != 2;
                if (strong) o.Append("<strong>");
                if (italic) o.Append("<em>");
                Inlines(em, o, inLink);
                if (italic) o.Append("</em>");
                if (strong) o.Append("</strong>");
                break;
            case LinkInline link when link.IsImage:
                Inlines(link, o, inLink); // images are never embedded or fetched: only the alt text survives
                break;
            case LinkInline link:
                if (SafeUrl(link.Url) is { } href && !inLink)
                {
                    o.Append("<a href=\"").Append(Encode(href)).Append($"\" style=\"color:{Link}\">");
                    if (link.FirstChild is null) o.Append(Encode(href)); else Inlines(link, o, true);
                    o.Append("</a>");
                }
                else Inlines(link, o, inLink);
                break;
            case AutolinkInline auto:
                if (SafeUrl(auto.Url) is { } u) o.Append("<a href=\"").Append(Encode(u)).Append($"\" style=\"color:{Link}\">").Append(Encode(auto.Url)).Append("</a>");
                else o.Append(Encode(auto.Url));
                break;
            case HtmlEntityInline ent:
                o.Append(Encode(ent.Transcoded.ToString()));
                break;
            case HtmlInline raw:
                o.Append(Encode(raw.Tag)); // raw HTML is shown as text, never interpreted
                break;
            case ContainerInline c:
                Inlines(c, o, inLink);
                break;
        }
    }

    /// <summary>Encodes text and turns CVE ids into NVD links.</summary>
    private static string Autolink(string text)
    {
        var sb = new StringBuilder();
        var last = 0;
        foreach (Match m in CveId().Matches(text))
        {
            sb.Append(Encode(text[last..m.Index]));
            var id = m.Value.ToUpperInvariant();
            sb.Append("<a href=\"").Append(EmailMessageBuilder.CveUrl(id)).Append($"\" style=\"color:{Link}\">").Append(id).Append("</a>");
            last = m.Index + m.Length;
        }
        sb.Append(Encode(text[last..]));
        return sb.ToString();
    }

    private static string Encode(string s) => WebUtility.HtmlEncode(s);

    /// <summary>http, https or mailto only; everything else (javascript:, data:, file:, relative) is dropped.</summary>
    internal static string? SafeUrl(string? url)
    {
        if (string.IsNullOrWhiteSpace(url)) return null;
        var u = url.Trim();
        if (u.Any(char.IsControl)) return null;
        if (!Uri.TryCreate(u, UriKind.Absolute, out var uri)) return null;
        return uri.Scheme is "http" or "https" or "mailto" ? u : null;
    }

    [GeneratedRegex(@"\bCVE-\d{4}-\d{4,7}\b", RegexOptions.IgnoreCase)]
    private static partial Regex CveId();

    // ---------------------------------------------------------------- plain text

    private static string TextBlock(Block b)
    {
        switch (b)
        {
            case HeadingBlock h: return InlineText(h.Inline);
            case ParagraphBlock p: return InlineText(p.Inline);
            case ListBlock l:
            {
                var lines = new List<string>();
                var n = l.IsOrdered && int.TryParse(l.OrderedStart, out var s0) ? s0 : 1;
                foreach (var item in l.OfType<ListItemBlock>())
                {
                    var content = string.Join("\n", item.Select(TextBlock).Where(t => t.Length > 0));
                    var prefix = l.IsOrdered ? $"{n++}. " : "- ";
                    lines.Add(prefix + content.Replace("\n", "\n" + new string(' ', prefix.Length)));
                }
                return string.Join("\n", lines);
            }
            case QuoteBlock q:
                return "  " + string.Join("\n\n", q.Select(TextBlock)).Replace("\n", "\n  ");
            case CodeBlock c:
                return "    " + CodeText(c).Replace("\n", "\n    ");
            case ThematicBreakBlock: return "--------------------";
            case Table t:
                return string.Join("\n", t.OfType<TableRow>().Select(r => string.Join(" | ",
                    r.OfType<TableCell>().Select(cell => string.Join(" ", cell.OfType<ParagraphBlock>().Select(pp => InlineText(pp.Inline)))))));
            case LeafBlock leaf when leaf.Inline is not null: return InlineText(leaf.Inline);
            case LeafBlock leaf: return leaf.Lines.ToString().Trim();
            case ContainerBlock cb: return string.Join("\n\n", cb.Select(TextBlock).Where(t => t.Length > 0));
        }
        return "";
    }

    private static string InlineText(ContainerInline? c)
    {
        var sb = new StringBuilder();
        AppendText(c, sb);
        return sb.ToString().Trim();
    }

    private static void AppendText(ContainerInline? c, StringBuilder sb)
    {
        if (c is null) return;
        for (var i = c.FirstChild; i is not null; i = i.NextSibling)
        {
            switch (i)
            {
                case LiteralInline lit: sb.Append(lit.Content.ToString()); break;
                case LineBreakInline: sb.Append('\n'); break;
                case CodeInline code: sb.Append(code.Content); break;
                case LinkInline link when link.IsImage: AppendText(link, sb); break;
                case LinkInline link:
                {
                    var inner = new StringBuilder();
                    AppendText(link, inner);
                    var label = inner.ToString();
                    var href = SafeUrl(link.Url);
                    sb.Append(label.Length == 0 ? href ?? "" : href is null || label == href ? label : $"{label} ({href})");
                    break;
                }
                case AutolinkInline auto: sb.Append(auto.Url); break;
                case HtmlEntityInline ent: sb.Append(ent.Transcoded.ToString()); break;
                case HtmlInline raw: sb.Append(raw.Tag); break;
                case ContainerInline cc: AppendText(cc, sb); break;
            }
        }
    }
}
