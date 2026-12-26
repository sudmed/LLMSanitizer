using LLMSanitizer.Core.Engine;
using LLMSanitizer.Core.Models;
using Xunit;

namespace LLMSanitizer.Tests;

/// <summary>
/// Модульные тесты WildcardMatcher (без-аллокационное сопоставление, валидация, нормализация, CountTextMatches)
/// и WildcardTemplateGenerator (автогенерация шаблонов по категориям).
/// </summary>
public sealed class WildcardMatcherTests
{
    [Theory]
    [InlineData("1665d2a4-637a-45d4-9b3f-b88063f940a9", "*40a9", true)]
    [InlineData("1665d2a4-637a-45d4-9b3f-b88063f940a9", "1665d2a4-*", true)]
    [InlineData("1665d2a4-637a-45d4-9b3f-b88063f940a9", "*637a*9b3f*", true)]
    [InlineData("eu123.cdn77.icu", "eu*.cdn77.icu", true)]
    [InlineData("EU123.CDN77.ICU", "eu*.cdn77.icu", true)]
    [InlineData("eu123.cdn77.icu", "*cdn77.icu*", true)]
    [InlineData("abcxyz", "a***z", true)]
    [InlineData("https://api.example.net/v1?token=abc", "*?token=abc", true)]
    [InlineData("https://api.example.net/v1Xtoken=abc", "*?token=abc", false)]
    [InlineData("a?b", "a?b", true)]
    [InlineData("axb", "a?b", false)]
    [InlineData("", "", true)]
    [InlineData("", "*", true)]
    [InlineData("", "a*", false)]
    [InlineData("СекретПароль42", "секрет*42", true)]
    [InlineData("СекретПароль42", "*ПАРОЛЬ*", true)]
    [InlineData("СекретПароль42", "другой*", false)]
    public void IsMatch_HandlesWildcardsCaseInsensitivityLiteralQuestionMarkAndCyrillic(
        string input,
        string pattern,
        bool expected)
    {
        bool actual = WildcardMatcher.IsMatch(input, pattern);
        Assert.Equal(expected, actual);
    }

    [Theory]
    [InlineData("", false)]
    [InlineData("   ", false)]
    [InlineData("*", false)]
    [InlineData("***", false)]
    [InlineData(" * * ", false)]
    [InlineData("a*", true)]
    [InlineData("*a", true)]
    [InlineData("*abc*", true)]
    [InlineData("eu*.example.net", true)]
    public void IsValidPattern_ValidatesMinimumLiteralContent(string pattern, bool expected)
    {
        Assert.Equal(expected, WildcardMatcher.IsValidPattern(pattern));
    }

    [Fact]
    public void NormalizePattern_TrimsAndCollapsesConsecutiveStars()
    {
        Assert.Equal("eu*123*.example.net", WildcardMatcher.NormalizePattern("  eu***123**.example.net  "));
        Assert.Equal("*", WildcardMatcher.NormalizePattern(" **** "));
        Assert.Equal(string.Empty, WildcardMatcher.NormalizePattern("   "));
    }

    [Fact]
    public void TemplateGenerator_Uuid_GeneratesExpectedPatterns()
    {
        IReadOnlyList<WildcardSuggestion> suggestions = WildcardTemplateGenerator.Generate(
            "1665d2a4-637a-45d4-9b3f-b88063f940a9",
            SecretCategory.Token);

        string[] patterns = suggestions.Select(static s => s.Pattern).ToArray();

        Assert.InRange(patterns.Length, 4, WildcardTemplateGenerator.MaxSuggestions);
        Assert.Contains("1665d2a4-637a-45d4-9b3f-b88063f940a*", patterns);
        Assert.Contains("1665d2a4-637a-45d4-9b3f-*", patterns);
        Assert.Contains("1665d2a4-*", patterns);
        Assert.Contains("*-b88063f940a9", patterns);
        AssertAllValidAndUnique(patterns);
    }

    [Fact]
    public void TemplateGenerator_Domain_GeneratesSubdomainAndMaskedLeftLabel()
    {
        IReadOnlyList<WildcardSuggestion> suggestions = WildcardTemplateGenerator.Generate(
            "eu123.cdn77.icu",
            SecretCategory.Domain);

        string[] patterns = suggestions.Select(static s => s.Pattern).ToArray();

        Assert.InRange(patterns.Length, 2, WildcardTemplateGenerator.MaxSuggestions);
        Assert.Contains("*.cdn77.icu", patterns);
        Assert.Contains("eu*.cdn77.icu", patterns);
        AssertAllValidAndUnique(patterns);
    }

    [Fact]
    public void TemplateGenerator_Ipv4_GeneratesOctetMasks()
    {
        IReadOnlyList<WildcardSuggestion> suggestions = WildcardTemplateGenerator.Generate(
            "10.20.30.45",
            SecretCategory.IpLocal);

        string[] patterns = suggestions.Select(static s => s.Pattern).ToArray();

        Assert.InRange(patterns.Length, 2, WildcardTemplateGenerator.MaxSuggestions);
        Assert.Contains("10.20.30.*", patterns);
        Assert.Contains("10.20.*", patterns);
        AssertAllValidAndUnique(patterns);
    }

    [Fact]
    public void TemplateGenerator_Email_GeneratesDomainAndPrefixMasks()
    {
        IReadOnlyList<WildcardSuggestion> suggestions = WildcardTemplateGenerator.Generate(
            "user1@example.invalid",
            SecretCategory.Email);

        string[] patterns = suggestions.Select(static s => s.Pattern).ToArray();

        Assert.InRange(patterns.Length, 2, WildcardTemplateGenerator.MaxSuggestions);
        Assert.Contains("*@example.invalid", patterns);
        Assert.Contains("user*@example.invalid", patterns);
        AssertAllValidAndUnique(patterns);
    }

    [Fact]
    public void TemplateGenerator_Fallback_ProducesUniqueValidNonTrivialSuggestions()
    {
        IReadOnlyList<WildcardSuggestion> suggestions = WildcardTemplateGenerator.Generate("ArbitrarySecretValue99");
        string[] patterns = suggestions.Select(static s => s.Pattern).ToArray();

        Assert.InRange(patterns.Length, 1, WildcardTemplateGenerator.MaxSuggestions);
        Assert.Contains("ArbitrarySecretValue9*", patterns);
        Assert.Contains("*ArbitrarySecretValue99*", patterns);
        AssertAllValidAndUnique(patterns);
    }

    [Fact]
    public void CountTextMatches_RespectsTokenBoundariesAndLengthLimit()
    {
        const string text = """
            vless://1665d2a4-637a-45d4-9b3f-b88063f940a5@eu113.example.net:443?encryption=none
            vless://1665d2a4-637a-45d4-9b3f-b88063f940a6@eu114.example.net:443?encryption=none
            """;

        Assert.Equal(2, WildcardMatcher.CountTextMatches(text, "1665d2a4-637a-45d4-9b3f-b88063f940a*"));
        Assert.Equal(2, WildcardMatcher.CountTextMatches(text, "eu*.example.net"));
        Assert.Equal(0, WildcardMatcher.CountTextMatches(text, "***"));

        // Проверка ограничения длины совпадения (256 символов)
        string hugeToken = "tok_" + new string('a', 300);
        Assert.Equal(0, WildcardMatcher.CountTextMatches(hugeToken, "tok_*"));
    }

    private static void AssertAllValidAndUnique(string[] patterns)
    {
        Assert.True(patterns.Length <= WildcardTemplateGenerator.MaxSuggestions);
        var unique = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (string p in patterns)
        {
            Assert.True(WildcardMatcher.HasWildcard(p), $"Ожидался wildcard в шаблоне '{p}'.");
            Assert.True(WildcardMatcher.IsValidPattern(p), $"Невалидный шаблон '{p}'.");
            Assert.True(unique.Add(p), $"Обнаружен дубликат шаблона '{p}'.");
        }
    }
}
