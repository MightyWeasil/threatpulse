using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Documents;
using Avalonia.Layout;
using Avalonia.Media;
using System.Text;
using System.Text.RegularExpressions;

namespace ThreatPulse.App.Controls;

/// <summary>
/// Tiny Markdown renderer: #/##/### headings, "-"/"*" bullets, "1." lists, paragraphs,
/// **bold**, *italic* and `code`. Text is selectable. No external packages.
/// </summary>
public sealed class MarkdownView : ContentControl
{
    public static readonly StyledProperty<string?> MarkdownProperty =
        AvaloniaProperty.Register<MarkdownView, string?>(nameof(Markdown));

    static MarkdownView() => MarkdownProperty.Changed.AddClassHandler<MarkdownView>((c, _) => c.Rebuild());

    public string? Markdown { get => GetValue(MarkdownProperty); set => SetValue(MarkdownProperty, value); }

    private static readonly Regex Bullet = new(@"^\s*[-*+]\s+(.*)$", RegexOptions.Compiled);
    private static readonly Regex Numbered = new(@"^\s*(\d+)[.)]\s+(.*)$", RegexOptions.Compiled);
    private static readonly Regex Heading = new(@"^(#{1,4})\s+(.*)$", RegexOptions.Compiled);
    private static readonly Regex InlineTokens = new(@"(\*\*[^*]+\*\*|`[^`]+`|\*[^*\s][^*]*\*|\[[^\]]+\]\([^)]+\))", RegexOptions.Compiled);

    public void Rebuild() => Content = Build(Markdown ?? "");

    public static Control Build(string markdown)
    {
        var panel = new StackPanel { Spacing = 8 };
        var para = new StringBuilder();
        void FlushPara()
        {
            if (para.Length == 0) return;
            panel.Children.Add(Text(para.ToString().Trim(), 14));
            para.Clear();
        }

        foreach (var raw in markdown.Replace("\r\n", "\n").Split('\n'))
        {
            var line = raw.TrimEnd();
            if (string.IsNullOrWhiteSpace(line)) { FlushPara(); continue; }

            if (Heading.Match(line) is { Success: true } h)
            {
                FlushPara();
                var level = h.Groups[1].Length;
                var tb = Text(h.Groups[2].Value, level switch { 1 => 22, 2 => 17, _ => 14.5 }, FontWeight.SemiBold);
                if (level > 1 && panel.Children.Count > 0) tb.Margin = new Thickness(0, level == 2 ? 10 : 6, 0, 0);
                panel.Children.Add(tb);
            }
            else if (Bullet.Match(line) is { Success: true } b)
            {
                FlushPara();
                panel.Children.Add(ListRow("•", b.Groups[1].Value));
            }
            else if (Numbered.Match(line) is { Success: true } n)
            {
                FlushPara();
                panel.Children.Add(ListRow(n.Groups[1].Value + ".", n.Groups[2].Value));
            }
            else
            {
                if (para.Length > 0) para.Append(' ');
                para.Append(line.Trim());
            }
        }
        FlushPara();
        return panel;
    }

    private static Control ListRow(string marker, string text)
    {
        var g = new Grid { ColumnDefinitions = new ColumnDefinitions("24,*"), Margin = new Thickness(4, 0, 0, 0) };
        var m = new TextBlock { Text = marker, FontSize = 14, HorizontalAlignment = HorizontalAlignment.Left, LineHeight = 22 };
        m.Bind(TextBlock.ForegroundProperty, m.GetResourceObservable("TextMutedBrush"));
        g.Children.Add(m);
        var t = Text(text, 14);
        Grid.SetColumn(t, 1);
        g.Children.Add(t);
        return g;
    }

    private static SelectableTextBlock Text(string md, double size, FontWeight weight = FontWeight.Normal)
    {
        var tb = new SelectableTextBlock { FontSize = size, FontWeight = weight, TextWrapping = TextWrapping.Wrap, LineHeight = size * 1.55 };
        foreach (var inline in Inlines(md, weight)) tb.Inlines!.Add(inline);
        return tb;
    }

    public static IEnumerable<Inline> Inlines(string text, FontWeight baseWeight = FontWeight.Normal)
    {
        var pos = 0;
        foreach (Match m in InlineTokens.Matches(text))
        {
            if (m.Index > pos) yield return new Run(text[pos..m.Index]);
            var tok = m.Value;
            if (tok.StartsWith("**")) yield return new Run(tok[2..^2]) { FontWeight = FontWeight.Bold };
            else if (tok.StartsWith('`')) yield return new Run(tok[1..^1]) { FontFamily = new FontFamily("Cascadia Mono, Consolas, DejaVu Sans Mono, monospace"), FontSize = 12.5 };
            else if (tok.StartsWith('[')) yield return new Run(tok[1..tok.IndexOf(']')]) { TextDecorations = Avalonia.Media.TextDecorations.Underline };
            else yield return new Run(tok[1..^1]) { FontStyle = FontStyle.Italic };
            pos = m.Index + m.Length;
        }
        if (pos < text.Length) yield return new Run(text[pos..]);
    }
}
