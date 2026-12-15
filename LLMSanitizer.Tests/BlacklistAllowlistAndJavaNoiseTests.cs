using LLMSanitizer.Core.Engine;
using LLMSanitizer.Core.Models;
using Xunit;

namespace LLMSanitizer.Tests;

/// <summary>
/// Тесты пользовательского Чёрного списка (Blacklist), защищённых диапазонов Белого списка (ProtectedSpans)
/// и фильтрации шума Java / CI / ANSI логов.
/// </summary>
public sealed class BlacklistAllowlistAndJavaNoiseTests
{
    [Fact]
    public void Blacklist_MasksArbitraryStringWithSpecialCharsEverywhere_WithoutWordBoundaryRequirement()
    {
        const string input = """
            Payload=[MyCustom[Secret]$1]; inline:prefix_MyCustom[Secret]$1_suffix; case:mycustom[secret]$1!
            """;

        var pipeline = new SanitizationPipeline();
        var options = new SanitizeOptions();
        options.Blacklist.Add("MyCustom[Secret]$1");

        SanitizeResult result = pipeline.Sanitize(input, options);
        string output = result.SanitizedText;

        Assert.DoesNotContain("MyCustom[Secret]$1", output, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Payload=[<CUSTOM_1>]; inline:prefix_<CUSTOM_1>_suffix; case:<CUSTOM_2>!", output);

        string restored = DeSanitizer.Restore(output, pipeline.Vault);
        Assert.Equal(input, restored);
    }

    [Fact]
    public void Allowlist_ProtectedSpans_GuaranteeProtectionAgainstAllThreeLayers()
    {
        // Проверяем, что любая строка, добавленная в Allowlist, защищена от Слоя 1 (KeyValue), Слоя 2 (Regex/Domain/Password) и Слоя 3 (Entropy)
        const string input = """
            Field="trace.id"
            JvmArg="-Djira.home=/opt/jira"
            Dump=BaseNotificationInputData{tokenValues=[]
            PasswordLine="password=AllowedSpecialToken999!@#"
            HighEntropyAllowed="1833727a69d4e7cfa2c5f2aa79ce778d"
            BackendEndpointIp=192.168.77.10
            """;

        var pipeline = new SanitizationPipeline();
        var options = new SanitizeOptions
        {
            EnableEntropy = true
        };

        options.AllowlistItems.Add("trace.id");
        options.AllowlistItems.Add("Djira.home");
        options.AllowlistItems.Add("BaseNotificationInputData{tokenValues=[]");
        options.AllowlistItems.Add("AllowedSpecialToken999!@#");
        options.AllowlistItems.Add("1833727a69d4e7cfa2c5f2aa79ce778d");

        SanitizeResult result = pipeline.Sanitize(input, options);
        string output = result.SanitizedText;

        Assert.Contains("Field=\"trace.id\"", output);
        Assert.Contains("JvmArg=\"-Djira.home=/opt/jira\"", output);
        Assert.Contains("Dump=BaseNotificationInputData{tokenValues=[]", output);
        Assert.Contains("PasswordLine=\"password=AllowedSpecialToken999!@#\"", output);
        Assert.Contains("HighEntropyAllowed=\"1833727a69d4e7cfa2c5f2aa79ce778d\"", output);

        // При этом настоящий IP рядом замаскировался штатно
        Assert.Contains("BackendEndpointIp=<IP_LOCAL_1>", output);
        Assert.Equal(1, result.TotalReplacementsCount);
    }

    [Fact]
    public void JavaCiAndAnsiLogNoise_IsIgnoredOutOfTheBox()
    {
        const string noisyLog = """
            ESC[1;31mERRORESC[0;39m [ch.qos.logback.core.joran.action.AppenderAction] Init PropertySetter@71104a4
            \u001B[32mINFO\u001B[0m Using token=$CI_JOB_TOKEN and home=$JIRA_HOME with -Djira.home=/var/atlassian/jira
            Telemetry correlation: {"trace.id": "none", "agent.id": "local", "node.id": "1"}
            Checksum pattern: migrations-db-*.tar.gz.md5
            DtoState: BaseNotificationInputData{tokenValues=[]
            """;

        var pipeline = new SanitizationPipeline();
        var options = new SanitizeOptions
        {
            EnableEntropy = true
        };

        SanitizeResult result = pipeline.Sanitize(noisyLog, options);

        Assert.Equal(0, result.TotalReplacementsCount);
        Assert.Equal(noisyLog, result.SanitizedText);
    }
}