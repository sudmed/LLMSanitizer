using LLMSanitizer.Core.Engine;
using LLMSanitizer.Core.Models;
using Xunit;

namespace LLMSanitizer.Tests;

/// <summary>
/// Пункт 7.4 ТЗ: Обратимость (DeSanitizer) при &gt;= 12 сущностях одного типа
/// (отсутствие коллизии &lt;IP_LOCAL_1&gt; vs &lt;IP_LOCAL_10&gt; и 10.255.0.1 vs 10.255.0.10).
/// </summary>
public sealed class DeSanitizerTests
{
    [Theory]
    [InlineData(ReplacementStyle.Placeholders)]
    [InlineData(ReplacementStyle.ValidSyntax)]
    public void Restore_With15EntitiesOfSameType_RoundTripsWithoutPrefixCollision(ReplacementStyle style)
    {
        var lines = new List<string>();
        for (int i = 1; i <= 15; i++)
        {
            lines.Add($"Node #{i:D2}: ip=192.168.88.{100 + i} token=ghp_0000000000000000000000000000000000{i:D2}");
        }

        string originalText = string.Join("\n", lines);
        var pipeline = new SanitizationPipeline();
        var options = new SanitizeOptions { ReplacementStyle = style };

        SanitizeResult sanitized = pipeline.Sanitize(originalText, options);

        Assert.Equal(30, sanitized.UniqueReplacementsCount);
        Assert.NotEqual(originalText, sanitized.SanitizedText);

        if (style == ReplacementStyle.Placeholders)
        {
            Assert.Contains("<IP_LOCAL_1>", sanitized.SanitizedText);
            Assert.Contains("<IP_LOCAL_10>", sanitized.SanitizedText);
            Assert.Contains("<IP_LOCAL_15>", sanitized.SanitizedText);
        }
        else
        {
            Assert.Contains("10.255.0.1", sanitized.SanitizedText);
            Assert.Contains("10.255.0.10", sanitized.SanitizedText);
            Assert.Contains("10.255.0.15", sanitized.SanitizedText);
        }

        // Проверяем точное восстановление всего документа без коллизий 1 vs 10..15
        string restored = DeSanitizer.Restore(sanitized.SanitizedText, pipeline.Vault);
        Assert.Equal(originalText, restored);
    }

    [Fact]
    public void Restore_PreventsChainedReSubstitution_WhenOriginalResemblesAnotherFake()
    {
        // Если в исходном конфиге реально присутствовал IP 10.255.0.1 (стал 10.255.0.2),
        // а первым шёл 192.168.1.50 (стал 10.255.0.1), при восстановлении 10.255.0.2 -> 10.255.0.1
        // не должен повторно замениться на 192.168.1.50!
        const string original = "Primary=192.168.1.50, Secondary=10.255.0.1, Tenth=192.168.1.60";

        var pipeline = new SanitizationPipeline();
        var options = new SanitizeOptions { ReplacementStyle = ReplacementStyle.ValidSyntax };

        SanitizeResult sanitized = pipeline.Sanitize(original, options);
        string restored = DeSanitizer.Restore(sanitized.SanitizedText, pipeline.Vault);

        Assert.Equal(original, restored);
    }
}