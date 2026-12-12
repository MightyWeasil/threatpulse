using System.Text;
using Microsoft.Extensions.Logging;

namespace ThreatPulse.Core.Ai;

/// <summary>
/// A failed AI call with a short readable <see cref="Exception.Message"/> for the UI and the technical <see cref="Details"/>
/// (model, mode, HTTP status, first 300 chars of the raw response) for the log and the "Copy details" link.
/// </summary>
public sealed class AiCallException : InvalidOperationException
{
    public string Model { get; }
    public string Mode { get; }
    public int? HttpStatus { get; }
    public string RawSnippet { get; }

    public AiCallException(string message, string model, string mode, int? httpStatus, string? raw, Exception? inner = null)
        : base(message, inner)
    {
        Model = model; Mode = mode; HttpStatus = httpStatus; RawSnippet = Snip(raw);
    }

    public string Details =>
        new StringBuilder().Append("Model: ").Append(Model).Append("\nMode: ").Append(Mode)
            .Append("\nHTTP status: ").Append(HttpStatus?.ToString() ?? "n/a")
            .Append("\nError: ").Append(Message)
            .Append("\nRaw response (first 300 chars): ").Append(RawSnippet.Length == 0 ? "(empty)" : RawSnippet).ToString();

    internal static string Snip(string? s) => string.IsNullOrEmpty(s) ? "" : s.Length > 300 ? s[..300] : s;

    /// <summary>Logs the failure with all the details and returns the exception to throw.</summary>
    internal static AiCallException Log(ILogger log, string message, string model, string mode, int? status, string? raw, Exception? inner = null)
    {
        var ex = new AiCallException(message, model, mode, status, raw, inner);
        log.LogWarning("AI call failed: {Message} (model={Model}, mode={Mode}, http={Status}, raw={Raw})", message, model, mode, status?.ToString() ?? "n/a", ex.RawSnippet);
        return ex;
    }

    /// <summary>Text for the "Copy details" link: the exception's details if it has them, else its type and message.</summary>
    public static string DetailsOf(Exception ex) => ex is AiCallException a ? a.Details : ex.GetType().Name + ": " + ex.Message;
}
