using System.Diagnostics;
using System.Text;
using LLMSanitizer.Core.Engine;
using LLMSanitizer.Core.Models;
using Xunit;

namespace LLMSanitizer.Tests;

/// <summary>
/// Интеграционные и нагрузочные тесты wildcard-правил («*») в Белом списке, SessionExcludedValues,
/// Чёрном списке и ManualSecrets, включая приоритеты, обратимость и производительность на 10 000 строках.
/// </summary>
public sealed class WildcardPipelineTests
{
    private const string VlessSample = """
        vless://1665d2a4-637a-45d4-9b3f-b88063f940a5@eu113.example.net:443?encryption=none
        vless://1665d2a4-637a-45d4-9b3f-b88063f940a6@eu114.example.net:443?encryption=none
        vless://1665d2a4-637a-45d4-9b3f-b88063f940a7@eu115.example.net:443?encryption=none
        vless://1665d2a4-637a-45d4-9b3f-b88063f940a8@eu116.example.net:443?encryption=none
        vless://1665d2a4-637a-45d4-9b3f-b88063f940a9@eu117.example.net:443?encryption=none
        """;

    [Fact]
    public void VlessUri_AllowlistWildcard_ExcludesAllFiveTokens_WhileStillMaskingDomains()
    {
        var pipeline = new SanitizationPipeline();
        var options = new SanitizeOptions();
        options.AllowlistItems.Add("1665d2a4-637a-45d4-9b3f-b88063f940a*");

        SanitizeResult result = pipeline.Sanitize(VlessSample, options);
        string output = result.SanitizedText;

        for (int i = 5; i <= 9; i++)
            Assert.Contains($"1665d2a4-637a-45d4-9b3f-b88063f940a{i}", output);

        for (int i = 3; i <= 7; i++)
            Assert.DoesNotContain($"eu11{i}.example.net", output);

        Assert.Contains("<DOMAIN_1>", output);
        Assert.Contains("<DOMAIN_5>", output);
        Assert.DoesNotContain("<TOKEN_", output);
    }

    [Fact]
    public void VlessUri_SessionExcludedWildcard_ExcludesAllFiveTokens_WhileStillMaskingDomains()
    {
        var pipeline = new SanitizationPipeline();
        var options = new SanitizeOptions();
        options.SessionExcludedValues.Add("1665d2a4-637a-45d4-9b3f-b88063f940a*");

        SanitizeResult result = pipeline.Sanitize(VlessSample, options);
        string output = result.SanitizedText;

        for (int i = 5; i <= 9; i++)
            Assert.Contains($"1665d2a4-637a-45d4-9b3f-b88063f940a{i}", output);

        for (int i = 3; i <= 7; i++)
            Assert.DoesNotContain($"eu11{i}.example.net", output);

        Assert.Contains("<DOMAIN_1>", output);
        Assert.DoesNotContain("<TOKEN_", output);
    }

    [Fact]
    public void VlessUri_DomainAllowlistWildcard_ExcludesAllFiveDomains_WhileStillMaskingTokens()
    {
        var pipeline = new SanitizationPipeline();
        var options = new SanitizeOptions();
        options.AllowlistItems.Add("eu*.example.net");

        SanitizeResult result = pipeline.Sanitize(VlessSample, options);
        string output = result.SanitizedText;

        for (int i = 3; i <= 7; i++)
            Assert.Contains($"eu11{i}.example.net", output);

        for (int i = 5; i <= 9; i++)
            Assert.DoesNotContain($"1665d2a4-637a-45d4-9b3f-b88063f940a{i}", output);

        Assert.Contains("<TOKEN_1>", output);
        Assert.Contains("<TOKEN_5>", output);
        Assert.DoesNotContain("<DOMAIN_", output);
    }

    [Fact]
    public void AllowlistWildcard_MatchesOnlySecretOriginalValue_NotWholeLine()
    {
        var pipeline = new SanitizationPipeline();
        var options = new SanitizeOptions();
        // Этот шаблон подошёл бы ко всей строке, но НЕ совпадает с OriginalValue самого токена или домена
        options.AllowlistItems.Add("vless://*");

        SanitizeResult result = pipeline.Sanitize(VlessSample, options);
        string output = result.SanitizedText;

        Assert.DoesNotContain("1665d2a4-637a-45d4-9b3f-b88063f940a5", output);
        Assert.DoesNotContain("eu113.example.net", output);
        Assert.Contains("<TOKEN_1>", output);
        Assert.Contains("<DOMAIN_1>", output);
    }

    [Fact]
    public void BlacklistAndManualSecretsWildcards_RespectTokenBoundariesAndColons_AndAreReversible()
    {
        const string input = """
            cfg="srv_secret_alpha" next=srv_secret_beta;
            vless://1665d2a4-637a-45d4-9b3f-b88063f940a9@eu123.example.net:443?encryption=none
            ipv6=2001:db8::ab12:cd34; mac=00:1a:2b:3c:4d:5e
            """;

        var pipeline = new SanitizationPipeline();
        var options = new SanitizeOptions
        {
            EnableNetwork = false,
            EnableTokens = false,
            EnablePasswords = false,
            EnableDomains = false,
            EnablePii = false,
            EnableEntropy = false,
            EnableCustomRules = true
        };

        options.Blacklist.Add("srv_secret_*");
        options.ManualSecrets.Add("*40a9");
        options.Blacklist.Add("2001:db8::*");
        options.Blacklist.Add("00:1a:2b:*");

        SanitizeResult result = pipeline.Sanitize(input, options);
        string output = result.SanitizedText;

        // Границы токена сохранены: кавычки, vless://, @host:443, пробелы и ; не захвачены
        Assert.Contains("cfg=\"<CUSTOM_1>\" next=<CUSTOM_2>;", output);
        Assert.Contains("vless://<CUSTOM_3>@eu123.example.net:443?encryption=none", output);
        Assert.Contains("ipv6=<CUSTOM_4>; mac=<CUSTOM_5>", output);

        Assert.DoesNotContain("srv_secret_alpha", output);
        Assert.DoesNotContain("srv_secret_beta", output);
        Assert.DoesNotContain("1665d2a4-637a-45d4-9b3f-b88063f940a9", output);
        Assert.DoesNotContain("2001:db8::ab12:cd34", output);
        Assert.DoesNotContain("00:1a:2b:3c:4d:5e", output);

        string restored = DeSanitizer.Restore(output, pipeline.Vault);
        Assert.Equal(input, restored);
    }

    [Fact]
    public void ConflictBetweenAllowlistWildcardAndBlacklistWildcard_ManualRuleWins()
    {
        const string input = "vless://1665d2a4-637a-45d4-9b3f-b88063f940a9@eu117.example.net:443?encryption=none";

        var pipeline = new SanitizationPipeline();
        var options = new SanitizeOptions();
        options.AllowlistItems.Add("1665d2a4-637a-45d4-9b3f-b88063f940a*");
        options.SessionExcludedValues.Add("eu*.example.net");

        options.Blacklist.Add("1665d2a4-637a-45d4-9b3f-b88063f940a*");
        options.ManualSecrets.Add("eu*.example.net");

        SanitizeResult result = pipeline.Sanitize(input, options);
        string output = result.SanitizedText;

        Assert.DoesNotContain("1665d2a4-637a-45d4-9b3f-b88063f940a9", output);
        Assert.DoesNotContain("eu117.example.net", output);
        Assert.Contains("vless://<CUSTOM_1>@<CUSTOM_2>:443?encryption=none", output);

        string restored = DeSanitizer.Restore(output, pipeline.Vault);
        Assert.Equal(input, restored);
    }

    [Fact]
    public void Performance_10000LinesWithActiveWildcardAllowlistAndBlacklist_StaysFast()
    {
        var sb = new StringBuilder(10_000 * 96);
        for (int i = 0; i < 10_000; i++)
        {
            if (i > 0)
                sb.Append('\n');

            if (i % 5 == 0)
                sb.Append($"2026-12-26 10:00:{i % 60:D2} [INFO] vless://1665d2a4-637a-45d4-9b3f-b88063f940a{(i / 5) % 10}@eu11{(i / 5) % 5}.example.net:443?ok=1");
            else if (i % 5 == 1)
                sb.Append($"2026-12-26 10:00:{i % 60:D2} [WARN] tag=srv_secret_{i % 25} client=10.20.30.{(i % 200) + 1}");
            else
                sb.Append($"2026-12-26 10:00:{i % 60:D2} [TRACE] worker tick={i} state=ok latency=2ms");
        }

        string syntheticLog = sb.ToString();

        var options = new SanitizeOptions
        {
            EnableNetwork = true,
            EnableTokens = true,
            EnablePasswords = true,
            EnableDomains = true,
            EnablePii = true,
            EnableEntropy = true,
            EnableCustomRules = true
        };

        options.AllowlistItems.Add("eu*.example.net");
        options.AllowlistItems.Add("10.20.30.*");
        options.Blacklist.Add("srv_secret_*");
        options.Blacklist.Add("nonexistent_prefix_*");

        // Прогрев
        var warmup = new SanitizationPipeline();
        _ = warmup.Sanitize("vless://1665d2a4-637a-45d4-9b3f-b88063f940a5@eu113.example.net:443 tag=srv_secret_1", options);

        var pipeline = new SanitizationPipeline();
        var sw = Stopwatch.StartNew();
        SanitizeResult result = pipeline.Sanitize(syntheticLog, options);
        sw.Stop();

        Assert.Equal(10_000, result.LineCount);
        Assert.DoesNotContain("srv_secret_", result.SanitizedText);
        Assert.Contains("eu113.example.net", result.SanitizedText);
        Assert.Contains("10.20.30.2", result.SanitizedText);
        Assert.True(
            sw.Elapsed.TotalMilliseconds < 2000.0,
            $"Ожидалось < 2000 мс на 10 000 строках с wildcard-правилами, фактически: {sw.Elapsed.TotalMilliseconds:F2} мс.");
    }
}
