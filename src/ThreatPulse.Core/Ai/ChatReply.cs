using System.Text.Json.Nodes;

namespace ThreatPulse.Core.Ai;

/// <summary>What came back from a chat call: the visible answer (think blocks stripped) and whether the model produced hidden reasoning.</summary>
internal sealed record ChatReply(string Content, bool HadReasoning, string? FinishReason)
{
    public bool IsEmpty => string.IsNullOrWhiteSpace(Content);
    /// <summary>Worth retrying with a larger budget / thinking off: nothing visible, and reasoning or truncation explains it.</summary>
    public bool CutOffByReasoning => IsEmpty && (HadReasoning || FinishReason == "length");

    /// <summary>OpenAI-style: choices[0].message.{content, reasoning_content|reasoning}. Null if the shape is unexpected.</summary>
    public static ChatReply? FromOpenAi(string json)
    {
        JsonNode? node;
        try { node = JsonNode.Parse(json); } catch (System.Text.Json.JsonException) { return null; }
        var choice = node?["choices"]?[0];
        var msg = choice?["message"];
        if (msg is null) return null;
        var content = Text(msg["content"]);
        var reasoning = Text(msg["reasoning_content"]) + Text(msg["reasoning"]);
        return new(Prompts.StripThinking(content), reasoning.Trim().Length > 0 || content.Contains("<think>", StringComparison.OrdinalIgnoreCase),
            choice?["finish_reason"]?.ToString());
    }

    /// <summary>Ollama native /api/chat: message.{content, thinking}, done_reason.</summary>
    public static ChatReply? FromOllama(string json)
    {
        JsonNode? node;
        try { node = JsonNode.Parse(json); } catch (System.Text.Json.JsonException) { return null; }
        var msg = node?["message"];
        if (msg is null) return null;
        var content = Text(msg["content"]);
        var thinking = Text(msg["thinking"]);
        return new(Prompts.StripThinking(content), thinking.Trim().Length > 0 || content.Contains("<think>", StringComparison.OrdinalIgnoreCase),
            node?["done_reason"]?.ToString());
    }

    private static string Text(JsonNode? n) => n switch
    {
        null => "",
        JsonValue v when v.TryGetValue<string>(out var s) => s,
        JsonArray a => string.Concat(a.Select(p => p?["text"]?.ToString() ?? "")), // content-part arrays
        _ => "",
    };
}
