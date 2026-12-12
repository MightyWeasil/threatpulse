using Xunit;
using ThreatPulse.Core.LocalAi;

namespace ThreatPulse.Core.Tests.LocalAi;

public class ModelCatalogTests
{
    private const long GiB = 1L << 30;
    private static HardwareInfo Hw(long ramGb, long vramGb = 0) =>
        new(ramGb * GiB, vramGb > 0 ? [new GpuInfo("gpu", vramGb * GiB)] : [], 100 * GiB);

    [Theory]
    [InlineData(4, 0, null)]
    [InlineData(8, 0, ModelTier.Basic)]
    [InlineData(16, 0, ModelTier.Standard)]
    [InlineData(32, 0, ModelTier.Standard)]
    [InlineData(8, 4, ModelTier.Standard)]
    [InlineData(8, 8, ModelTier.High)]
    [InlineData(16, 12, ModelTier.High)]
    [InlineData(32, 16, ModelTier.High)]
    [InlineData(32, 24, ModelTier.Max)]
    public void Recommended_picks_highest_runnable_tier(long ram, long vram, ModelTier? expected)
    {
        var rec = new ModelCatalog().Recommended(Hw(ram, vram));
        Assert.Equal(expected, rec?.Tier);
    }

    [Fact]
    public void Real_world_reported_memory_is_tolerated()
    {
        // A "16 GB" laptop reports about 15.6 GiB; an "8 GB" GPU about 7.9 GiB.
        var hw = new HardwareInfo((long)(15.6 * GiB), [new GpuInfo("g", (long)(7.9 * GiB))], 0);
        Assert.Equal(ModelTier.High, new ModelCatalog().Recommended(hw)?.Tier);
    }

    [Fact]
    public void Catalog_has_four_visible_tiers_and_a_hidden_tiny_model()
    {
        var c = new ModelCatalog();
        Assert.Equal([ModelTier.Basic, ModelTier.Standard, ModelTier.High, ModelTier.Max], c.All.Select(m => m.Tier));
        Assert.All(c.All, m => { Assert.False(m.IsHidden); Assert.Equal(64, m.Sha256.Length); Assert.StartsWith("https://huggingface.co/", m.DownloadUrl); Assert.EndsWith(m.FileName, m.DownloadUrl); });
        Assert.True(ModelCatalog.Tiny.IsHidden);
        Assert.DoesNotContain(ModelCatalog.Tiny, c.All);
        Assert.Same(ModelCatalog.Tiny, c.FindById(ModelCatalog.Tiny.Id));
        Assert.Equal(ModelTier.Basic, c.Default.Tier);
    }
}
