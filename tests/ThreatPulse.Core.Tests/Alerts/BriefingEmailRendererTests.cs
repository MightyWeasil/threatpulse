using System.Text.RegularExpressions;
using Xunit;
using ThreatPulse.Core.Alerts;
using ThreatPulse.Core.Models;

namespace ThreatPulse.Core.Tests;

public class BriefingEmailRendererTests
{
    private static readonly DateOnly Day = new(2026, 12, 17);

    private const string Sample = """
        # Daily briefing

        ## Top 5

        1. **CVE-2026-1234** in *Widget Server* is **actively exploited** (CISA KEV).
        2. CVE-2026-9999: update to 2.1 - see [the advisory](https://acme.test/adv?a=1&b=2).

        ### Also today

        - Ransomware crew hits a hospital network
        - Patch Tuesday fixes `61` flaws
          - two are zero-days

        Plain paragraph with a bare link https://example.org/path and text.
        Second line of the same paragraph.

        > quoted note

        ```
        code <b>block</b>
        ```
        """;

    [Fact]
    public void Briefing_html_has_real_tags_header_footer_and_no_raw_markdown()
    {
        var m = BriefingEmailRenderer.RenderBriefing(Day, Sample);
        Assert.Contains("ThreatPulse daily briefing \u2013 17 December 2026", m.Html);
        Assert.Contains("<h2 ", m.Html); Assert.Contains("<h3 ", m.Html);
        Assert.Contains("<ol ", m.Html); Assert.Contains("<ul ", m.Html); Assert.Contains("<li ", m.Html);
        Assert.Contains("<strong>actively exploited</strong>", m.Html);
        Assert.Contains("<em>Widget Server</em>", m.Html);
        Assert.Contains("<p ", m.Html);
        Assert.DoesNotContain("**", m.Html);
        Assert.DoesNotContain(">#", m.Html);
        Assert.DoesNotContain("<style", m.Html, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("width=\"640\"", m.Html);
        Assert.Contains("max-width:640px", m.Html);
        Assert.Contains("Settings &gt; Notifications", m.Html);
        Assert.Contains("<table", m.Html);
    }

    [Fact]
    public void Links_cve_ids_and_markdown_links_are_clickable_and_ampersands_escaped()
    {
        var m = BriefingEmailRenderer.RenderBriefing(Day, Sample);
        Assert.Contains("href=\"https://nvd.nist.gov/vuln/detail/CVE-2026-1234\"", m.Html);
        Assert.Contains("href=\"https://nvd.nist.gov/vuln/detail/CVE-2026-9999\"", m.Html);
        Assert.Contains("href=\"https://acme.test/adv?a=1&amp;b=2\"", m.Html);
        Assert.Contains("href=\"https://example.org/path\"", m.Html);
        Assert.Matches("<a href=\"https://nvd[^>]*>CVE-2026-1234</a>", m.Html);
    }

    [Fact]
    public void Plain_text_has_no_markdown_markers_bullets_and_blank_lines()
    {
        var m = BriefingEmailRenderer.RenderBriefing(Day, Sample);
        Assert.StartsWith("ThreatPulse daily briefing \u2013 17 December 2026\n\n", m.Text);
        Assert.DoesNotContain("**", m.Text);
        Assert.DoesNotContain("*Widget", m.Text);
        Assert.DoesNotContain("#", m.Text);
        Assert.DoesNotContain("`", m.Text);
        Assert.DoesNotContain("```", m.Text);
        Assert.Contains("\n- Ransomware crew hits a hospital network\n", m.Text);
        Assert.Contains("\n- Patch Tuesday fixes 61 flaws\n  - two are zero-days", m.Text);
        Assert.Contains("1. CVE-2026-1234 in Widget Server is actively exploited (CISA KEV).", m.Text);
        Assert.Contains("the advisory (https://acme.test/adv?a=1&b=2)", m.Text);
        Assert.Contains("Top 5\n\n1. ", m.Text);                 // blank line between a section heading and its body
        Assert.Contains("\n\nAlso today\n\n- Ransomware", m.Text);
        Assert.Contains("Settings > Notifications", m.Text);
        Assert.DoesNotContain("<", m.Text.Replace("<b>block</b>", "")); // only the code sample keeps angle brackets
    }

    [Theory]
    [InlineData("<script>alert(1)</script>")]
    [InlineData("<iframe src=\"https://evil.test\"></iframe>")]
    [InlineData("<img src=\"https://evil.test/x.png\" onerror=\"alert(1)\">")]
    [InlineData("<a href=\"javascript:alert(1)\">x</a>")]
    [InlineData("<div onclick=\"x()\">hi</div>")]
    public void Raw_html_is_shown_as_inert_text(string payload)
    {
        var m = BriefingEmailRenderer.RenderBriefing(Day, "Text before\n\n" + payload + "\n\nafter " + payload);
        AssertOnlyAllowedTags(m.Html);
        Assert.DoesNotContain("<script", m.Html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<iframe", m.Html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<img", m.Html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("href=\"javascript", m.Html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("href=\"data", m.Html, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("&lt;", m.Html);
    }

    private static void AssertOnlyAllowedTags(string html)
    {
        var allowed = new HashSet<string> { "html", "head", "meta", "title", "body", "table", "tr", "td", "th", "p", "a", "h2", "h3", "ul", "ol", "li", "strong", "em", "br", "hr", "code", "pre", "blockquote" };
        foreach (Match t in Regex.Matches(html, @"<(/?)([a-zA-Z0-9!]+)([^>]*)>"))
        {
            var name = t.Groups[2].Value.ToLowerInvariant();
            if (name == "!doctype") continue;
            Assert.Contains(name, allowed);
            Assert.DoesNotMatch(@"\son\w+\s*=", t.Groups[3].Value);          // no event-handler attributes
            Assert.DoesNotMatch(@"(src|srcset|action|formaction|style\s*=\s*""[^""]*url\()", t.Groups[3].Value); // no remote loading
        }
        Assert.DoesNotContain("<style", html, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Dangerous_markdown_links_and_images_are_neutralised()
    {
        var md = "[click](javascript:alert(1)) and [data](data:text/html;base64,AAAA) and [rel](/local) and ![pic](https://evil.test/track.png) and [ok](https://good.test/)\n\n<https://auto.test/x>";
        var m = BriefingEmailRenderer.RenderBriefing(Day, md);
        Assert.DoesNotContain("javascript:", m.Html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("data:text", m.Html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<img", m.Html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("evil.test", m.Html);
        Assert.DoesNotContain("href=\"/local\"", m.Html);
        Assert.Contains("href=\"https://good.test/\"", m.Html);
        Assert.Contains("href=\"https://auto.test/x\"", m.Html);
        Assert.Contains("click and", m.Html);
        AssertOnlyAllowedTags(m.Html);       // the link text survives as plain text
        Assert.DoesNotContain("evil.test", m.Text);
    }

    [Fact]
    public void Special_characters_are_escaped_and_cve_in_link_text_is_not_double_linked()
    {
        var m = BriefingEmailRenderer.RenderBriefing(Day, "A & B < C > D \"quoted\" it's\n\n[CVE-2026-1111 advisory](https://v.test/a)");
        Assert.Contains("A &amp; B &lt; C &gt; D &quot;quoted&quot; it&#39;s", m.Html);
        Assert.Equal(1, Regex.Matches(m.Html, "CVE-2026-1111").Count);   // only inside the one explicit link
    }

    [Fact]
    public void Empty_and_huge_input_do_not_throw()
    {
        Assert.Contains("ThreatPulse", BriefingEmailRenderer.RenderBriefing(Day, "").Html);
        Assert.Contains("ThreatPulse", BriefingEmailRenderer.RenderBriefing(Day, null!).Text);
        var big = string.Concat(Enumerable.Repeat("- item **bold** CVE-2026-0001\n", 5000));
        Assert.Contains("CVE-2026-0001", BriefingEmailRenderer.RenderBriefing(Day, big).Html);
    }

    [Fact]
    public void Pipe_tables_become_html_tables_and_aligned_text_rows()
    {
        var m = BriefingEmailRenderer.RenderBriefing(Day, "| CVE | Score |\n|---|---|\n| CVE-2026-1 | 9.8 |");
        Assert.Contains("<th ", m.Html); Assert.Contains("<td ", m.Html);
        Assert.Contains("CVE | Score", m.Text);
        Assert.DoesNotContain("|---", m.Text);
    }

    [Fact]
    public void Alert_email_lists_changes_old_to_new_and_links_the_cve()
    {
        var alert = new Alert(AlertKind.ExploitedWatchlist, "CVE-2026-1234: severity raised 7.5 \u2192 9.8 (Critical) and 1 more change",
            "ignored when changes exist", "CVE-2026-1234")
        {
            Changes =
            [
                new CveChange("CVE-2026-1234", CveChangeKind.SeverityRaised, "CVSS", "7.5", "9.8", "nvd", DateTimeOffset.UtcNow),
                new CveChange("CVE-2026-1234", CveChangeKind.FixAvailable, "Fix", null, "KB5071234", "msrc", DateTimeOffset.UtcNow),
            ],
        };
        var m = BriefingEmailRenderer.RenderAlerts([alert], id => "Install update KB5071234");
        Assert.Contains("CVSS: 7.5 \u2192 9.8 (Critical)", m.Html);
        Assert.Contains("Fix: KB5071234", m.Html);
        Assert.DoesNotContain("ignored when changes exist", m.Html);
        Assert.Contains("href=\"https://nvd.nist.gov/vuln/detail/CVE-2026-1234\"", m.Html);
        Assert.Contains("<li ", m.Html);
        Assert.Contains("- CVSS: 7.5 \u2192 9.8 (Critical)\n- Fix: KB5071234", m.Text);
        Assert.Contains("Recommended action: Install update KB5071234", m.Text);
        Assert.DoesNotContain("**", m.Html + m.Text);
    }

    [Fact]
    public void Alert_text_is_escaped()
    {
        var a = new Alert(AlertKind.BigNews, "<script>x</script> & story", "line one\nline <b>two</b>");
        var m = BriefingEmailRenderer.RenderAlerts([a]);
        Assert.DoesNotContain("<script", m.Html);
        Assert.Contains("&lt;script&gt;x&lt;/script&gt; &amp; story", m.Html);
        Assert.Contains("line one<br>line &lt;b&gt;two&lt;/b&gt;", m.Html);
    }

    [Fact]
    public void Email_builder_uses_the_renderer_for_briefings()
    {
        var s = new AppSettings { Email = { From = "tp@example.com", To = "a@x.com" } };
        var msg = EmailMessageBuilder.BuildBriefing(s, Day, "## Top 5\n\n- **one**");
        Assert.Equal("[ThreatPulse] Daily briefing 2026-12-17", msg.Subject);
        Assert.Contains("<h2 ", msg.HtmlBody);
        Assert.DoesNotContain("**", msg.TextBody);
        Assert.Contains("- one", msg.TextBody);
    }

    [Fact]
    public void Leading_briefing_heading_is_not_repeated_under_the_header()
    {
        var r = BriefingEmailRenderer.RenderBriefing(new DateOnly(2026, 12, 17), "# ThreatPulse daily briefing\n## Top 5\n- one");
        Assert.Equal(1, System.Text.RegularExpressions.Regex.Matches(r.Text, "daily briefing").Count);
        Assert.Contains("Top 5", r.Html);
    }
}
