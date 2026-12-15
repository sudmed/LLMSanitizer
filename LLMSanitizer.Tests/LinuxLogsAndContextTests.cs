using LLMSanitizer.Core.Engine;
using LLMSanitizer.Core.Models;
using Xunit;

namespace LLMSanitizer.Tests;

/// <summary>
/// Тесты санитизации Linux-логов и балансировщиков: /etc/resolv.conf, HAProxy/L4/L7 списки доменов,
/// RFC 1123 домены с цифрами/дефисами/средними сегментами (.js., 1ks, d-ks), домашние каталоги и shell-промпты.
/// </summary>
public sealed class LinuxLogsAndContextTests
{
    private const string ResolvAndPingSessionLog = """
        # cat /etc/resolv.conf
        search int.d-ks.domain.ru d-ksint.domain.local
        nameserver 39.137.186.68
        nameserver 51.128.49.252
        root@front01:/home/ivanov# ping int.d-ks.domain.ru
        PING int.d-ks.domain.ru (172.19.145.2) 56(84) bytes of data.
        """;

    private const string HaProxyBalancerSnippet = """
        105.26.183.232 L4-балансировщик
        gitlab.d-ks.domain.ru
        registry.d-ks.domain.ru
        **************
        105.26.183.232 L7 SSL терминация
        myacademy.domain.ru
        anketa.js.domain.ru
        transport.1ks.domain.ru
        """;

    [Fact]
    public void ResolvConf_And_ShellPrompt_MasksIpsDomainsHostAndUser_PreservingRootAndEtcPath()
    {
        var pipeline = new SanitizationPipeline();
        SanitizeResult result = pipeline.Sanitize(ResolvAndPingSessionLog, new SanitizeOptions());
        string output = result.SanitizedText;

        Assert.DoesNotContain("int.d-ks.domain.ru", output);
        Assert.DoesNotContain("d-ksint.domain.local", output);
        Assert.DoesNotContain("39.137.186.68", output);
        Assert.DoesNotContain("51.128.49.252", output);
        Assert.DoesNotContain("172.19.145.2", output);
        Assert.DoesNotContain("front01", output);
        Assert.DoesNotContain("ivanov", output);

        Assert.Contains("# cat /etc/resolv.conf", output);
        Assert.Contains("nameserver <IP_PUBLIC_1>", output);
        Assert.Contains("nameserver <IP_PUBLIC_2>", output);
        Assert.Contains("search <DOMAIN_1> <DOMAIN_2>", output);
        Assert.Contains("root@<HOST_1>:/home/<USER_1># ping <DOMAIN_1>", output);
        Assert.Contains("PING <DOMAIN_1> (<IP_LOCAL_1>) 56(84) bytes of data.", output);

        string restored = DeSanitizer.Restore(output, pipeline.Vault);
        Assert.Equal(ResolvAndPingSessionLog, restored);
    }

    [Fact]
    public void ResolvConf_And_ShellPrompt_ValidSyntaxMode_ProducesValidTokensAndRestoresCleanly()
    {
        var pipeline = new SanitizationPipeline();
        var options = new SanitizeOptions
        {
            ReplacementStyle = ReplacementStyle.ValidSyntax
        };

        SanitizeResult result = pipeline.Sanitize(ResolvAndPingSessionLog, options);
        string output = result.SanitizedText;

        Assert.Contains("# cat /etc/resolv.conf", output);
        Assert.Contains("search host1.example.invalid host2.example.invalid", output);
        Assert.Contains("nameserver 192.0.2.1", output);
        Assert.Contains("nameserver 192.0.2.2", output);
        Assert.Contains("root@host1:/home/user1# ping host1.example.invalid", output);
        Assert.Contains("PING host1.example.invalid (10.255.0.1) 56(84) bytes of data.", output);

        string restored = DeSanitizer.Restore(output, pipeline.Vault);
        Assert.Equal(ResolvAndPingSessionLog, restored);
    }

    [Fact]
    public void HaProxyDomains_DefaultAllowlistFirstPolicy_MasksAllCorporateAndPublicDomains_IgnoringFilesAndCode()
    {
        string combinedInput = HaProxyBalancerSnippet + "\n" +
            "Files: resolv.conf, /etc/resolv.conf, MainWindow.xaml, sub_nullcore.txt, script.sh\n" +
            "Code: System.IO, Console.WriteLine\n" +
            "Allowlisted: captive.apple.com";

        var pipeline = new SanitizationPipeline();
        SanitizeResult result = pipeline.Sanitize(combinedInput, new SanitizeOptions());
        string output = result.SanitizedText;

        // Публичный IP и все 5 доменов замаскированы по умолчанию
        Assert.DoesNotContain("105.26.183.232", output);
        Assert.DoesNotContain("gitlab.d-ks.domain.ru", output);
        Assert.DoesNotContain("registry.d-ks.domain.ru", output);
        Assert.DoesNotContain("myacademy.domain.ru", output);
        Assert.DoesNotContain("anketa.js.domain.ru", output);
        Assert.DoesNotContain("transport.1ks.domain.ru", output);

        Assert.Contains("<IP_PUBLIC_1> L4-балансировщик", output);
        Assert.Contains("<IP_PUBLIC_1> L7 SSL терминация", output);
        Assert.Contains("<DOMAIN_1>", output);
        Assert.Contains("<DOMAIN_2>", output);
        Assert.Contains("<DOMAIN_3>", output);
        Assert.Contains("<DOMAIN_4>", output);
        Assert.Contains("<DOMAIN_5>", output);

        // Имена файлов, идентификаторы кода и домены из белого списка остались нетронутыми
        Assert.Contains("Files: resolv.conf, /etc/resolv.conf, MainWindow.xaml, sub_nullcore.txt, script.sh", output);
        Assert.Contains("Code: System.IO, Console.WriteLine", output);
        Assert.Contains("Allowlisted: captive.apple.com", output);

        string restored = DeSanitizer.Restore(output, pipeline.Vault);
        Assert.Equal(combinedInput, restored);
    }

    [Fact]
    public void HomeDirectories_WindowsAndUnix_PropagateUsername_And_IgnoreSystemAccounts()
    {
        const string log = """
            Loading profile from C:\Users\petrov\AppData\Local\App\config.ini
            Shared assets in C:\Users\Public\Documents and /home/root/.bashrc
            Audit: user petrov authenticated on dc01.company.org
            petrov@app-node02$ whoami
            """;

        var pipeline = new SanitizationPipeline();
        SanitizeResult result = pipeline.Sanitize(log, new SanitizeOptions());
        string output = result.SanitizedText;

        Assert.DoesNotContain("petrov", output);
        Assert.DoesNotContain("dc01.company.org", output);
        Assert.DoesNotContain("app-node02", output);

        Assert.Contains(@"C:\Users\<USER_1>\AppData\Local\App\config.ini", output);
        Assert.Contains(@"C:\Users\Public\Documents and /home/root/.bashrc", output);
        Assert.Contains("Audit: user <USER_1> authenticated on <DOMAIN_1>", output);
        Assert.Contains("<USER_1>@<HOST_1>$ whoami", output);
    }
}