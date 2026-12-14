using LLMSanitizer.Core.Engine;
using LLMSanitizer.Core.Models;
using Xunit;

namespace LLMSanitizer.Tests;

/// <summary>
/// Комплексные тесты всех 3 слоёв конвейера, OverlapResolver, регистрозависимости,
/// кастомных правил, ручной маскировки (Ctrl+M), снятия чекбоксов в Карте замен и режима «Только отличия».
/// </summary>
public sealed class PipelineAndLayersTests
{
    [Fact]
    public void Layer1_HttpHeaders_UriCredentials_And_QueryParameters_MaskValuesOnly()
    {
        const string input = """
            GET https://api.service.org/v1/items?api_key=myQuerySecret999&limit=50 HTTP/1.1
            Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U
            Cookie: session_id=xyz987secretCookie; theme=dark; Path=/; HttpOnly
            DSN=postgres://dbuser:SuperStrongPass!@db01.prod.internal:5432/appdb
            """;

        var pipeline = new SanitizationPipeline();
        SanitizeResult result = pipeline.Sanitize(input, new SanitizeOptions());
        string output = result.SanitizedText;

        Assert.Contains("?api_key=<TOKEN_1>&limit=50", output);
        Assert.Contains("Authorization: Bearer <TOKEN_2>", output);
        Assert.Contains("session_id=<TOKEN_3>", output);
        Assert.Contains("Path=/; HttpOnly", output);
        Assert.Contains("postgres://<PASSWORD_1>@<DOMAIN_1>:5432/appdb", output);
    }

    [Fact]
    public void CaseSensitivity_FollowsSpec_CaseInsensitiveForDomainsIpv6Mac_CaseSensitiveForTokens()
    {
        const string input = """
            Host1=Server.LAN Host2=server.lan
            Mac1=AA:BB:CC:11:22:33 Mac2=aa:bb:cc:11:22:33
            IPv6_1=2001:DB8::ABCD IPv6_2=2001:db8::abcd
            key1="SecretTokenAAA" key2="secrettokenaaa"
            """;

        // key1/key2 проверим через чувствительные имена ключей token1 / token2
        string adjusted = input.Replace("key1=", "token_a=").Replace("key2=", "token_b=");

        var pipeline = new SanitizationPipeline();
        SanitizeResult result = pipeline.Sanitize(adjusted, new SanitizeOptions());
        string output = result.SanitizedText;

        Assert.Contains("Host1=<DOMAIN_1> Host2=<DOMAIN_1>", output);
        Assert.Contains("Mac1=<MAC_1> Mac2=<MAC_1>", output);
        Assert.Contains("IPv6_1=<IPV6_1> IPv6_2=<IPV6_1>", output);
        Assert.Contains("token_a=\"<TOKEN_1>\" token_b=\"<TOKEN_2>\"", output);
    }

    [Fact]
    public void OverlapResolver_PrioritizesManualRule_Over_AllOtherDetectors()
    {
        const string input = "Connect to my-special-node-42 at 192.168.1.100 and my-special-node-42 again";

        var pipeline = new SanitizationPipeline();
        var options = new SanitizeOptions();
        options.ManualSecrets.Add("my-special-node-42 at 192.168.1.100");
        options.CustomRules.Add(new CustomRule
        {
            Name = "Node ID",
            Pattern = @"my-special-node-\d+",
            PlaceholderPrefix = "NODE",
            IsEnabled = true
        });

        SanitizeResult result = pipeline.Sanitize(input, options);

        // Первое вхождение целиком перекрыто ручным правилом (ManualRule > CustomRegex > Network),
        // а второе вхождение поймано кастомным Regex-правилом (<NODE_1>)
        Assert.Equal("Connect to <CUSTOM_1> and <NODE_1> again", result.SanitizedText);
    }

    [Fact]
    public void DisablingVaultEntryCheckbox_UnmasksSpecificValue_WithoutRemovingFromVaultEntries()
    {
        const string input = "ip1=192.168.1.10 ip2=192.168.1.20";
        var pipeline = new SanitizationPipeline();
        var options = new SanitizeOptions();

        SanitizeResult first = pipeline.Sanitize(input, options);
        Assert.Equal("ip1=<IP_LOCAL_1> ip2=<IP_LOCAL_2>", first.SanitizedText);
        Assert.Equal(2, first.VaultEntries.Count);

        // Снимаем галочку с первого IP
        string disabledKey = first.VaultEntries[0].VaultKey;
        options.DisabledVaultKeys.Add(disabledKey);

        SanitizeResult second = pipeline.Sanitize(input, options);
        Assert.Equal("ip1=192.168.1.10 ip2=<IP_LOCAL_2>", second.SanitizedText);
        Assert.Equal(2, second.VaultEntries.Count);
        Assert.False(second.VaultEntries[0].IsEnabled);
        Assert.True(second.VaultEntries[1].IsEnabled);
        Assert.Equal(1, second.TotalReplacementsCount);
    }

    [Fact]
    public void DiffViewBuilder_ShowsOnlyChangedLinesWithContextAndSkippedMarkers()
    {
        var lines = new List<string>();
        for (int i = 1; i <= 20; i++)
        {
            lines.Add(i == 10 ? "Line 10: secret ip 192.168.0.55" : $"Line {i}: normal log output");
        }

        string text = string.Join("\n", lines);
        var pipeline = new SanitizationPipeline();
        SanitizeResult result = pipeline.Sanitize(text, new SanitizeOptions());

        DiffViewBuilder.DiffView diff = DiffViewBuilder.Build(result, contextLines: 2);

        Assert.Contains("--- пропущено 7 строк ---", diff.LeftFilteredText);
        Assert.Contains("Line 8: normal log output", diff.LeftFilteredText);
        Assert.Contains("Line 10: secret ip 192.168.0.55", diff.LeftFilteredText);
        Assert.Contains("Line 10: secret ip <IP_LOCAL_1>", diff.RightFilteredText);
        Assert.Contains("Line 12: normal log output", diff.RightFilteredText);
        Assert.Contains("--- пропущено 8 строк ---", diff.RightFilteredText);
    }
}