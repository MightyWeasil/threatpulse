namespace ThreatPulse.Core.LocalAi;

/// <summary>Pinned Qwen3.5 (Apache 2.0) Q4_K_M GGUFs, hosted by unsloth on Hugging Face. Hashes verified against the HF LFS metadata.</summary>
public sealed class ModelCatalog : IModelCatalog
{
    private const long GiB = 1L << 30;

    private static ModelInfo Make(ModelTier tier, string slug, string display, string repo, string file, long size, string sha, long minRam, long minVram, bool hidden = false) =>
        new(tier, $"qwen3.5-{slug}-q4_k_m", display, file,
            $"https://huggingface.co/{repo}/resolve/main/{file}", size, sha, minRam, minVram, hidden);

    public static readonly ModelInfo Tiny = Make(ModelTier.Basic, "0.8b", "Qwen3.5 0.8B", "unsloth/Qwen3.5-0.8B-GGUF",
        "Qwen3.5-0.8B-Q4_K_M.gguf", 532517120, "bd258782e35f7f458f8aced1adc053e6e92e89bc735ba3be89d38a06121dc517", 4 * GiB, 0, hidden: true);

    private static readonly ModelInfo[] Tiers =
    [
        Make(ModelTier.Basic, "2b", "Qwen3.5 2B", "unsloth/Qwen3.5-2B-GGUF",
            "Qwen3.5-2B-Q4_K_M.gguf", 1280835840, "aaf42c8b7c3cab2bf3d69c355048d4a0ee9973d48f16c731c0520ee914699223", 8 * GiB, 0),
        Make(ModelTier.Standard, "4b", "Qwen3.5 4B", "unsloth/Qwen3.5-4B-GGUF",
            "Qwen3.5-4B-Q4_K_M.gguf", 2740937888, "00fe7986ff5f6b463e62455821146049db6f9313603938a70800d1fb69ef11a4", 16 * GiB, 4 * GiB),
        Make(ModelTier.High, "9b", "Qwen3.5 9B", "unsloth/Qwen3.5-9B-GGUF",
            "Qwen3.5-9B-Q4_K_M.gguf", 5680522464, "03b74727a860a56338e042c4420bb3f04b2fec5734175f4cb9fa853daf52b7e8", 0, 8 * GiB),
        Make(ModelTier.Max, "27b", "Qwen3.5 27B", "unsloth/Qwen3.5-27B-GGUF",
            "Qwen3.5-27B-Q4_K_M.gguf", 16740812704, "84b5f7f112156d63836a01a69dc3f11a6ba63b10a23b8ca7a7efaf52d5a2d806", 0, 20 * GiB),
    ];

    /// <summary>The four user-visible tiers, lowest first (Tiny excluded).</summary>
    public IReadOnlyList<ModelInfo> All => Tiers;
    public ModelInfo Default => Tiers[0];

    /// <summary>All tiers plus hidden models.</summary>
    public IReadOnlyList<ModelInfo> AllIncludingHidden { get; } = [.. Tiers, Tiny];

    public ModelInfo? FindById(string? id) =>
        id is null ? null : AllIncludingHidden.FirstOrDefault(m => string.Equals(m.Id, id, StringComparison.OrdinalIgnoreCase));

    public ModelInfo? Recommended(HardwareInfo hw)
    {
        if (hw.TotalRamBytes < Slack(8 * GiB, 0.92)) return null;
        return Tiers.Where(m => CanRun(m, hw)).OrderByDescending(m => m.Tier).FirstOrDefault();
    }

    /// <summary>
    /// A requirement is met if RAM &gt;= MinRam (when set) or VRAM &gt;= MinVram (when set), with a small tolerance because
    /// Windows reports slightly less than the nominal "8 GB"/"16 GB". Models with neither requirement always run.
    /// </summary>
    public bool CanRun(ModelInfo model, HardwareInfo hw)
    {
        if (model.MinRamBytes == 0 && model.MinVramBytes == 0) return true;
        if (model.MinVramBytes > 0 && hw.BestVramBytes >= Slack(model.MinVramBytes, 0.95)) return true;
        if (model.MinRamBytes > 0 && hw.TotalRamBytes >= Slack(model.MinRamBytes, 0.92)) return true;
        return false;
    }

    private static long Slack(long bytes, double factor) => (long)(bytes * factor);
}
