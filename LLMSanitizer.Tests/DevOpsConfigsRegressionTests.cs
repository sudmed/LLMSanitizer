using LLMSanitizer.Core.Engine;
using LLMSanitizer.Core.Models;
using Xunit;

namespace LLMSanitizer.Tests;

/// <summary>
/// Регрессионные тесты на реальные DevOps-конфиги:
/// 1. Nginx proxy_cookie_flags ~ SameSite=Lax Secure; и shell/CI переменные ${VAR:-default}
/// 2. GitLab CI сервисные имена (- deploy, /home/deploy, deploy@...)
/// 3. Словарный синтаксис gitlab.rb (gitlab_rails['db_password'] = '...')
/// 4. MikroTik RouterOS inline-параметры (user=tp6tza4a5z, # serial number, # software id)
/// 5. PostgreSQL дампы (CREATE TABLE public.org, 13-значный Unix-таймстемп 1758147215059)
/// 6. Прокси-ссылки VLESS / Hysteria2 (vless://uuid@host:443?encryption=none...)
/// </summary>
public sealed class DevOpsConfigsRegressionTests
{
    [Fact]
    public void NginxCookieFlags_And_GitLabCiVariables_And_DeployStage_AreNotFalselyMasked()
    {
        const string input = """
            proxy_cookie_flags ~ SameSite=Lax Secure;
            proxy_cookie_path / "/; HttpOnly; Secure";

            # deploy@runner01:/home/deploy$
            stages:
              - build
              - test
              - deploy

            script:
              - echo "Status is ${CI_JOB_STATUS:-running} and tag ${CI_COMMIT_TAG:-none}"
            """;

        var pipeline = new SanitizationPipeline();
        var options = new SanitizeOptions { EnableEntropy = true };

        SanitizeResult result = pipeline.Sanitize(input, options);
        string output = result.SanitizedText;

        Assert.Contains("proxy_cookie_flags ~ SameSite=Lax Secure;", output);
        Assert.Contains("proxy_cookie_path / \"/; HttpOnly; Secure\";", output);
        Assert.Contains("  - build", output);
        Assert.Contains("  - test", output);
        Assert.Contains("  - deploy", output);
        Assert.Contains("${CI_JOB_STATUS:-running}", output);
        Assert.Contains("${CI_COMMIT_TAG:-none}", output);

        // Хост runner01 в промпте скрыт, но сервисный пользователь deploy НЕ превратился в <USER_1>
        Assert.Contains("deploy@<HOST_1>:/home/deploy$", output);
        Assert.DoesNotContain("<USER_", output);
    }

    [Fact]
    public void GitLabRb_DictionaryBracketSyntax_MasksPasswordsInsideQuotes()
    {
        const string gitlabRb = """
            external_url 'https://git.my-enterprise.ru'
            gitlab_rails['db_adapter'] = "postgresql"
            gitlab_rails['db_password'] = '*@4<x(<h:@Mf8yN'
            gitlab_rails['smtp_password'] = "HymNMnaDhs5r91zEoQ3AU"
            """;

        var pipeline = new SanitizationPipeline();
        SanitizeResult result = pipeline.Sanitize(gitlabRb, new SanitizeOptions());
        string output = result.SanitizedText;

        Assert.Contains("gitlab_rails['db_adapter'] = \"postgresql\"", output);
        Assert.DoesNotContain("*@4<x(<h:@Mf8yN", output);
        Assert.DoesNotContain("HymNMnaDhs5r91zEoQ3AU", output);
        Assert.Contains("gitlab_rails['db_password'] = '<PASSWORD_1>'", output);
        Assert.Contains("gitlab_rails['smtp_password'] = \"<PASSWORD_2>\"", output);

        string restored = DeSanitizer.Restore(output, pipeline.Vault);
        Assert.Equal(gitlabRb, restored);
    }

    [Fact]
    public void MikroTikRouterOs_MasksSerialNumberSoftwareId_And_InlineUserAndPreSharedKey()
    {
        const string routerOsExport = """
            # 2026-12-14 14:32:10 by RouterOS 7.14.3
            # software id = BXWF-QP16
            # model = RB750Gr3
            # serial number = 6CBA06AB8429
            /interface l2tp-client
            add connect-to=198.51.100.77 disabled=no name=l2tp-out1 use-peer-dns=yes user=tp6tza4a5z password=MyL2tpSecret99
            /interface wireless security-profiles
            add wpa2-pre-shared-key=WifiCorpKey2026!
            """;

        var pipeline = new SanitizationPipeline();
        SanitizeResult result = pipeline.Sanitize(routerOsExport, new SanitizeOptions());
        string output = result.SanitizedText;

        Assert.DoesNotContain("BXWF-QP16", output);
        Assert.DoesNotContain("6CBA06AB8429", output);
        Assert.DoesNotContain("tp6tza4a5z", output);
        Assert.DoesNotContain("MyL2tpSecret99", output);
        Assert.DoesNotContain("WifiCorpKey2026!", output);
        Assert.DoesNotContain("198.51.100.77", output);

        Assert.Contains("# software id = <TOKEN_1>", output);
        Assert.Contains("# model = RB750Gr3", output);
        Assert.Contains("# serial number = <TOKEN_2>", output);
        Assert.Contains("use-peer-dns=yes user=<USER_1> password=<PASSWORD_1>", output);
        Assert.Contains("wpa2-pre-shared-key=<PASSWORD_2>", output);

        string restored = DeSanitizer.Restore(output, pipeline.Vault);
        Assert.Equal(routerOsExport, restored);
    }

    [Fact]
    public void PostgreSqlDump_DoesNotMaskSchemaTableIdentifiers_Or_13DigitTimestampsAsCards()
    {
        const string pgDump = """
            CREATE TABLE public.org (
                id bigint NOT NULL,
                created_at_ms bigint DEFAULT 1758147215059
            );
            ALTER TABLE ONLY public.org OWNER TO postgres;
            SELECT * FROM public.org JOIN public.info ON public.org.id = public.info.org_id;
            """;

        var pipeline = new SanitizationPipeline();
        SanitizeResult result = pipeline.Sanitize(pgDump, new SanitizeOptions());

        Assert.Equal(0, result.TotalReplacementsCount);
        Assert.Equal(pgDump, result.SanitizedText);
    }

    [Fact]
    public void VlessAndHysteriaProxyUris_MaskUserinfoAndHost_PreservingPortAndQueryParameters()
    {
        const string proxyLinks = """
            vless://c34af43b-70a4-485e-8d30-6ccaab327949@edge01.my-tunnel.ru:443?encryption=none&flow=xtls-rprx-vision&security=reality&fp=chrome#Edge-NL
            vless://c34af43b-70a4-485e-8d30-6ccaab327949@194.55.239.150:443?encryption=none&security=tls&type=ws#Direct-IP
            hysteria2://Hy2SuperAuthToken99@194.55.239.150:8443/?insecure=0&sni=microsoft.com
            """;

        var pipeline = new SanitizationPipeline();
        SanitizeResult result = pipeline.Sanitize(proxyLinks, new SanitizeOptions());
        string output = result.SanitizedText;

        Assert.DoesNotContain("c34af43b-70a4-485e-8d30-6ccaab327949", output);
        Assert.DoesNotContain("edge01.my-tunnel.ru", output);
        Assert.DoesNotContain("194.55.239.150", output);
        Assert.DoesNotContain("Hy2SuperAuthToken99", output);
        Assert.DoesNotContain("<EMAIL_", output);

        Assert.Contains("vless://<TOKEN_1>@<DOMAIN_1>:443?encryption=none&flow=xtls-rprx-vision&security=reality&fp=chrome#Edge-NL", output);
        Assert.Contains("vless://<TOKEN_1>@<IP_PUBLIC_1>:443?encryption=none&security=tls&type=ws#Direct-IP", output);
        Assert.Contains("hysteria2://<TOKEN_2>@<IP_PUBLIC_1>:8443/?insecure=0&sni=microsoft.com", output);

        string restored = DeSanitizer.Restore(output, pipeline.Vault);
        Assert.Equal(proxyLinks, restored);
    }
}