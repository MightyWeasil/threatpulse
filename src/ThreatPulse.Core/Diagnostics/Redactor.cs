using System.Text.RegularExpressions;

namespace ThreatPulse.Core.Diagnostics;

/// <summary>
/// Removes secrets and personal details from text that leaves the app (bug reports). Rules, in order:
/// 1) every known secret value (API keys, SMTP password, engine bearer key...) is replaced literally,
/// 2) well-known key shapes (sk-ant-, sk-, AIza, ghp_/gho_/..., github_pat_, Bearer tokens, --api-key arguments, key=value pairs),
/// 3) email addresses, 4) the user name in Windows profile paths (C:\Users\name -> C:\Users\&lt;user&gt;).
/// </summary>
public sealed class Redactor
{
    public const string SecretMask = "[redacted]";
    public const string EmailMask = "[email]";
    public const string UserPlaceholder = "<user>";
    private const int MinSecretLength = 6;

    private readonly List<string> _secrets = [];

    private static readonly Regex[] KeyShapes =
    [
        new(@"sk-ant-[A-Za-z0-9_\-]{8,}", RegexOptions.Compiled),
        new(@"sk-[A-Za-z0-9_\-]{16,}", RegexOptions.Compiled),                       // OpenAI, DeepSeek, OpenRouter (sk-or-...)
        new(@"AIza[0-9A-Za-z_\-]{20,}", RegexOptions.Compiled),                      // Google / Gemini
        new(@"\bgh[pousr]_[A-Za-z0-9]{20,}", RegexOptions.Compiled),                 // GitHub tokens
        new(@"\bgithub_pat_[A-Za-z0-9_]{20,}", RegexOptions.Compiled),
        new(@"(?i)\bBearer\s+[A-Za-z0-9._~+/=\-]{8,}", RegexOptions.Compiled),
        new(@"(?i)--api-key[ =]\S+", RegexOptions.Compiled),                         // llama-server command line
    ];

    // password=..., "apiKey": "...", token: ... (value is masked, name kept)
    private static readonly Regex KeyValue = new(
        @"(?i)\b(?<name>(?:api[_-]?key|apikey|password|passwd|secret|token|authorization))(?<sep>[""']?\s*[:=]\s*[""']?)(?<value>[^\s""',;]{4,})",
        RegexOptions.Compiled);

    private static readonly Regex Email = new(@"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}", RegexOptions.Compiled);

    // C:\Users\name, c:/users/name, \\?\C:\Users\name (any drive letter). A name with spaces is taken whole when a separator follows it.
    private static readonly Regex UserPath = new(
        @"(?i)(?<prefix>[A-Z]:[\\/]+Users[\\/]+)(?:(?<n1>[^\\/:*?""<>|\r\n]+?)(?=[\\/])|(?<n2>[^\s\\/:*?""<>|']+))",
        RegexOptions.Compiled);

    public Redactor(IEnumerable<string?>? secretValues = null)
    {
        if (secretValues is not null) foreach (var v in secretValues) AddSecret(v);
    }

    /// <summary>Registers a value (key, password...) that must never appear in output. Very short values are ignored (they would mangle ordinary text).</summary>
    public Redactor AddSecret(string? value)
    {
        var v = value?.Trim();
        if (!string.IsNullOrEmpty(v) && v.Length >= MinSecretLength && !_secrets.Contains(v)) _secrets.Add(v);
        return this;
    }

    public string Redact(string? text)
    {
        if (string.IsNullOrEmpty(text)) return text ?? "";
        var s = text;
        foreach (var secret in _secrets.OrderByDescending(x => x.Length))
            s = s.Replace(secret, SecretMask, StringComparison.Ordinal);
        foreach (var rx in KeyShapes) s = rx.Replace(s, SecretMask);
        s = KeyValue.Replace(s, m => m.Groups["value"].Value == SecretMask ? m.Value : m.Groups["name"].Value + m.Groups["sep"].Value + SecretMask);
        s = Email.Replace(s, EmailMask);
        s = UserPath.Replace(s, m => m.Groups["prefix"].Value + UserPlaceholder);
        return s;
    }
}
