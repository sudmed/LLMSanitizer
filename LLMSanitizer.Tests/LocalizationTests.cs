using System.Text.RegularExpressions;
using LLMSanitizer.Core.Engine;
using LLMSanitizer.Core.Localization;
using LLMSanitizer.Core.Models;
using Xunit;

namespace LLMSanitizer.Tests;

/// <summary>
/// Потокобезопасные модульные тесты локализации LLMSanitizer.Core (ru / en).
/// Передают параметр language явно, не мутируя глобальный CoreLocalization.CurrentLanguage.
/// </summary>
public sealed class LocalizationTests
{
    private static readonly Regex CyrillicRegex = new(@"[\u0400-\u04FF]", RegexOptions.Compiled);

    [Fact]
    public void SecretCategory_GetDisplayName_AllCategoriesLocalizedWithoutCyrillicInEnglish()
    {
        SecretCategory[] categories = Enum.GetValues<SecretCategory>();
        Assert.NotEmpty(categories);

        foreach (SecretCategory category in categories)
        {
            string ruName = category.GetDisplayName(CoreLocalization.Russian);
            string enName = category.GetDisplayName(CoreLocalization.English);
            string prefix = category.GetDefaultPrefix();

            Assert.False(string.IsNullOrWhiteSpace(ruName), $"Пустое RU-название для {category}");
            Assert.False(string.IsNullOrWhiteSpace(enName), $"Пустое EN-название для {category}");
            Assert.DoesNotMatch(CyrillicRegex, enName);
            Assert.False(string.IsNullOrWhiteSpace(prefix), $"Пустой префикс для {category}");
            Assert.DoesNotMatch(CyrillicRegex, prefix);
        }
    }

    [Theory]
    [InlineData("1665d2a4-637a-45d4-9b3f-b88063f940a9", SecretCategory.Token)]
    [InlineData("eu123.cdn77.icu", SecretCategory.Domain)]
    [InlineData("10.20.30.45", SecretCategory.IpLocal)]
    [InlineData("user1@example.invalid", SecretCategory.Email)]
    [InlineData("ArbitrarySecretValue99", null)]
    public void WildcardTemplateGenerator_English_ProducesEnglishDescriptionsWithoutCyrillicOrDuplicates(
        string value,
        SecretCategory? category)
    {
        IReadOnlyList<WildcardSuggestion> suggestions = WildcardTemplateGenerator.Generate(
            value,
            category,
            CoreLocalization.English);

        Assert.NotEmpty(suggestions);
        Assert.True(suggestions.Count <= WildcardTemplateGenerator.MaxSuggestions);

        var seenPatterns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (WildcardSuggestion suggestion in suggestions)
        {
            Assert.True(WildcardMatcher.IsValidPattern(suggestion.Pattern));
            Assert.True(seenPatterns.Add(suggestion.Pattern), $"Дубликат шаблона '{suggestion.Pattern}'");
            Assert.False(string.IsNullOrWhiteSpace(suggestion.Description));
            Assert.DoesNotMatch(CyrillicRegex, suggestion.Description);
        }
    }

    [Fact]
    public void DiffViewBuilder_SupportsRussianAndEnglishIncludingSingularAndPlural()
    {
        // 1 строка пропущена до блока контекста (строка 1 пропущена, строки 2..6 видны при изменении на строке 4),
        // и 5 строк пропущены после блока контекста (строки 7..11).
        var lines = new List<string>();
        for (int i = 1; i <= 11; i++)
        {
            lines.Add(i == 4 ? "Line 4: ip=192.168.10.20" : $"Line {i}: normal log message");
        }

        string input = string.Join("\n", lines);
        var pipeline = new SanitizationPipeline();
        SanitizeResult result = pipeline.Sanitize(input, new SanitizeOptions());

        DiffViewBuilder.DiffView ruDiff = DiffViewBuilder.Build(result, contextLines: 2, language: CoreLocalization.Russian);
        Assert.Contains("--- пропущено 1 строк ---", ruDiff.LeftFilteredText);
        Assert.Contains("--- пропущено 5 строк ---", ruDiff.LeftFilteredText);

        DiffViewBuilder.DiffView enDiff = DiffViewBuilder.Build(result, contextLines: 2, language: CoreLocalization.English);
        Assert.Contains("--- 1 line skipped ---", enDiff.LeftFilteredText);
        Assert.Contains("--- 5 lines skipped ---", enDiff.LeftFilteredText);
        Assert.DoesNotMatch(CyrillicRegex, enDiff.LeftFilteredText);
        Assert.DoesNotMatch(CyrillicRegex, enDiff.RightFilteredText);
    }

    [Fact]
    public void DiffViewBuilder_NoChangesMarker_SupportsRussianAndEnglish()
    {
        var pipeline = new SanitizationPipeline();
        SanitizeResult singleLine = pipeline.Sanitize("plain clean line", new SanitizeOptions());
        SanitizeResult multiLine = pipeline.Sanitize("line one\nline two\nline three", new SanitizeOptions());

        Assert.Equal("--- пропущено 1 строк (изменений нет) ---", DiffViewBuilder.Build(singleLine, 2, CoreLocalization.Russian).LeftFilteredText);
        Assert.Equal("--- 1 line skipped (no changes) ---", DiffViewBuilder.Build(singleLine, 2, CoreLocalization.English).LeftFilteredText);
        Assert.Equal("--- 3 lines skipped (no changes) ---", DiffViewBuilder.Build(multiLine, 2, CoreLocalization.English).LeftFilteredText);

        Assert.True(DiffViewBuilder.IsSkippedLinesMarker("--- пропущено 5 строк ---"));
        Assert.True(DiffViewBuilder.IsSkippedLinesMarker("--- 1 line skipped ---"));
        Assert.True(DiffViewBuilder.IsSkippedLinesMarker("--- 12 lines skipped (no changes) ---"));
        Assert.False(DiffViewBuilder.IsSkippedLinesMarker("--- regular log line ---"));
    }

    [Fact]
    public void CustomRule_TryValidatePattern_LocalizesEmptyPatternMessage()
    {
        Assert.False(CustomRule.TryValidatePattern("", out string? ruError, CoreLocalization.Russian));
        Assert.False(string.IsNullOrWhiteSpace(ruError));

        Assert.False(CustomRule.TryValidatePattern("", out string? enError, CoreLocalization.English));
        Assert.False(string.IsNullOrWhiteSpace(enError));
        Assert.DoesNotMatch(CyrillicRegex, enError!);
    }

    [Theory]
    [InlineData("en", "en", true)]
    [InlineData("EN", "en", true)]
    [InlineData(" en ", "en", true)]
    [InlineData("ru", "ru", false)]
    [InlineData("RU", "ru", false)]
    [InlineData("de", "ru", false)]
    [InlineData(null, "ru", false)]
    [InlineData("", "ru", false)]
    public void CoreLocalization_NormalizeAndIsEnglish_HandleInputsSafely(
        string? raw,
        string expectedNormalized,
        bool expectedIsEnglish)
    {
        Assert.Equal(expectedNormalized, CoreLocalization.Normalize(raw));
        Assert.Equal(expectedIsEnglish, CoreLocalization.IsEnglish(raw));
    }
}
