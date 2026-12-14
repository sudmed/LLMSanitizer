using LLMSanitizer.Core.Detectors.Validators;
using LLMSanitizer.Core.Engine;
using LLMSanitizer.Core.Models;
using Xunit;

namespace LLMSanitizer.Tests;

/// <summary>
/// Пункт 7.2 ТЗ: Проверка защиты от ложных срабатываний (таймстемпы, версии ПО, алгоритм Луна, пути, ИНН/СНИЛС).
/// </summary>
public sealed class AntiNoiseAndValidatorsTests
{
    [Fact]
    public void Timestamps_And_SoftwareVersions_AreNotDetectedAsIpAddresses()
    {
        const string logSnippet = """
            [2026-12-14 14:32:10] INFO  Starting daemon v1.2.3.4 (build 1.2.3.4.5)
            [2026-12-14 23:59:59] DEBUG Client User-Agent: Mozilla/5.0 Chrome/120.0.6099.109 Safari/537.36
            App version 1.2.3.4 initialized; SDK release: 2.4.6.8; package nginx-1.24.0.1_amd64
            """;

        var pipeline = new SanitizationPipeline();
        var options = new SanitizeOptions
        {
            EnableEntropy = true
        };

        SanitizeResult result = pipeline.Sanitize(logSnippet, options);

        Assert.Equal(0, result.TotalReplacementsCount);
        Assert.Equal(logSnippet, result.SanitizedText);
    }

    [Fact]
    public void Random16Digits_FailingLuhn_IsNotDetectedAsBankCard_WhileValidLuhnIsMasked()
    {
        const string invalidCard = "4532015112830367";
        const string validCardFormatted = "4532 0151 1283 0366";
        const string allZeros = "0000000000000000";

        Assert.False(LuhnValidator.IsValid(invalidCard));
        Assert.False(LuhnValidator.IsValid(allZeros));
        Assert.True(LuhnValidator.IsValid(validCardFormatted));

        string text = $"OrderRef={invalidCard}, Dump={allZeros}, Card={validCardFormatted}";
        var pipeline = new SanitizationPipeline();
        SanitizeResult result = pipeline.Sanitize(text, new SanitizeOptions());

        Assert.Contains(invalidCard, result.SanitizedText);
        Assert.Contains(allZeros, result.SanitizedText);
        Assert.DoesNotContain(validCardFormatted, result.SanitizedText);
        Assert.Contains("Card=<CARD_1>", result.SanitizedText);
    }

    [Fact]
    public void RuDocuments_DisabledByDefault_AndValidatedByChecksumWhenEnabled()
    {
        const string input = "ИНН юр: 7707083893, битый ИНН: 7707083894, ИНН физ: 500100732259, СНИЛС: 112-233-445 95, битый СНИЛС: 112-233-445 96";

        Assert.True(InnValidator.IsValid("7707083893"));
        Assert.False(InnValidator.IsValid("7707083894"));
        Assert.True(InnValidator.IsValid("500100732259"));
        Assert.True(SnilsValidator.IsValid("112-233-445 95"));
        Assert.False(SnilsValidator.IsValid("112-233-445 96"));

        var pipeline = new SanitizationPipeline();

        // По умолчанию выключено
        SanitizeResult defaultResult = pipeline.Sanitize(input, new SanitizeOptions());
        Assert.Equal(input, defaultResult.SanitizedText);

        // При включении маскируются только прошедшие контрольные суммы ФНС и ПФР
        var enabledOptions = new SanitizeOptions { EnablePiiRuDocuments = true };
        SanitizeResult enabledResult = pipeline.Sanitize(input, enabledOptions);

        Assert.Contains("<INN_1>", enabledResult.SanitizedText);
        Assert.Contains("<INN_2>", enabledResult.SanitizedText);
        Assert.Contains("<SNILS_1>", enabledResult.SanitizedText);
        Assert.Contains("7707083894", enabledResult.SanitizedText);
        Assert.Contains("112-233-445 96", enabledResult.SanitizedText);
    }

    [Fact]
    public void EntropyLayer_IgnoresFilePaths_CamelCase_And_KebabCaseIdentifiers()
    {
        const string input = """
            ExecStart=/usr/local/sbin/sing-box-service
            ConfigPath=C:\ProgramData\MyService\Configuration\settings.json
            FeatureFlag=enableUltraHighThroughputPipelineMode
            Package=linux-headers-6-1-0-18-amd64
            RandomPayloadId=K8vP2mQ9xL4nR7wT1zY5bC3fH6jD0sA8
            """;

        var pipeline = new SanitizationPipeline();
        var options = new SanitizeOptions { EnableEntropy = true };

        SanitizeResult result = pipeline.Sanitize(input, options);

        Assert.Contains("/usr/local/sbin/sing-box-service", result.SanitizedText);
        Assert.Contains(@"C:\ProgramData\MyService\Configuration\settings.json", result.SanitizedText);
        Assert.Contains("enableUltraHighThroughputPipelineMode", result.SanitizedText);
        Assert.Contains("linux-headers-6-1-0-18-amd64", result.SanitizedText);
        Assert.DoesNotContain("K8vP2mQ9xL4nR7wT1zY5bC3fH6jD0sA8", result.SanitizedText);
        Assert.Contains("RandomPayloadId=<HASH_1>", result.SanitizedText);
    }
}