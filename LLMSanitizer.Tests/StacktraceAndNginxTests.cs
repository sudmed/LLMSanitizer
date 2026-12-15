using LLMSanitizer.Core.Engine;
using LLMSanitizer.Core.Models;
using Xunit;

namespace LLMSanitizer.Tests;

/// <summary>
/// Тесты защиты от ложных срабатываний на Java/Python/C# стектрейсах (номера строк .java:46, .java:82)
/// и конфигах Nginx (HSTS "max-age=63072000; includeSubDomains" и 9 CSP-хэшей 'sha256-...' со слэшем '/' и без него).
/// </summary>
public sealed class StacktraceAndNginxTests
{
    private const string JavaStackTraceSnippet = """
        2026-12-14 14:32:10,415 ERROR [http-nio-8080-exec-12] SMTP connection failed: 172.19.0.2:53032->79.137.186.238:25
        java.net.ConnectException: Connection timed out
        	at com.atlassian.jira.security.xsrf.XsrfTokenAdditionRequestFilter.doFilter(XsrfTokenAdditionRequestFilter.java:46)
        	at com.atlassian.oauth2.provider.core.web.AccessTokenFilter.doFilter(AccessTokenFilter.java:82)
        Caused by: java.security.KeyException: SecretKeyValidator failed (SecretKeyValidator.java:105)
          File "/opt/app/auth_token_service.py", line 91, in verify_token
        """;

    private static readonly string[] NineCspHashes =
    [
        "sha256-miQLUSMeyNrSzHUXigoiPBVCicDQvHCRNPop+QMZUus=",
        "sha256-eJT5a+dkFYZ5lm4ULUi7yggPSaPKEoR/SW7Lww7oVCg=",
        "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
        "sha256-B2yPHKaXnvFWtRChIbabYmUBFZdVfKKXHbWtWidDVF8=",
        "sha256-k9L2mP4qR7tW1zY5bC8fH3jD6sA0vN9xM2cV5gK8pL1=",
        "sha256-pQ7rS9tU2vW4xY6zA8bC1dE3fG5hI7jK9lM/nO2pQ4r=",
        "sha256-xK8vP2mQ9xL4nR7wT1zY5bC3fH6jD0sA8uI/oP3aS6d=",
        "sha256-mN4bV7cX1zL9kJ6hG3fD8sA2pO5iU0yT7rE4wQ1aZ8x=",
        "sha256-zX9cV6bN3mL8kJ5hG2fD7sA4pO1iU8yT/rE3wQ6aS9d="
    ];

    private static string BuildNginxConfigSnippet() => $$"""
        include /etc/nginx/conf.d/*.conf;

        server {
            listen 443 ssl http2;
            server_name iraohrdev.irao.local;

            allow 127.0.0.1;
            allow 192.168.149.4;
            deny all;

            add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;
            add_header Content-Security-Policy "script-src 'self'
                '{{NineCspHashes[0]}}'
                '{{NineCspHashes[1]}}'
                '{{NineCspHashes[2]}}'
                '{{NineCspHashes[3]}}'
                '{{NineCspHashes[4]}}'
                '{{NineCspHashes[5]}}'
                '{{NineCspHashes[6]}}'
                '{{NineCspHashes[7]}}'
                '{{NineCspHashes[8]}}';" always;

            location /auth/realms/master {
                proxy_pass http://192.168.149.2:8080;
            }
        }
        """;

    [Fact]
    public void JavaStackTrace_MasksIps_And_DoesNotMaskSourceFileLineNumbers()
    {
        var pipeline = new SanitizationPipeline();
        SanitizeResult result = pipeline.Sanitize(JavaStackTraceSnippet, new SanitizeOptions());
        string output = result.SanitizedText;

        // Локальный и публичный IP в "172.19.0.2:53032->79.137.186.238:25" скрыты с сохранением портов и стрелки
        Assert.DoesNotContain("172.19.0.2", output);
        Assert.DoesNotContain("79.137.186.238", output);
        Assert.Contains("<IP_LOCAL_1>:53032-><IP_PUBLIC_1>:25", output);

        // Номера строк кода и имена классов с "Token" / "SecretKey" в стектрейсе НЕ затронуты
        Assert.Contains("(XsrfTokenAdditionRequestFilter.java:46)", output);
        Assert.Contains("(AccessTokenFilter.java:82)", output);
        Assert.Contains("(SecretKeyValidator.java:105)", output);
        Assert.Contains("File \"/opt/app/auth_token_service.py\", line 91", output);
    }

    [Fact]
    public void NginxConfig_WithEntropyDisabled_PreservesHstsAndAllNineSha256Hashes_WhileMaskingIpsAndLocalDomain()
    {
        string nginxConfig = BuildNginxConfigSnippet();
        var pipeline = new SanitizationPipeline();
        var options = new SanitizeOptions
        {
            ReplacementStyle = ReplacementStyle.ValidSyntax,
            EnableEntropy = false
        };

        SanitizeResult result = pipeline.Sanitize(nginxConfig, options);
        string output = result.SanitizedText;

        // HSTS заголовок и кавычки полностью сохранены
        Assert.Contains("add_header Strict-Transport-Security \"max-age=63072000; includeSubDomains\" always;", output);

        // Все 9 из 9 строк sha256-... (как со слэшем '/', так и без него) НЕ затронуты при выключенной Энтропии
        foreach (string hash in NineCspHashes)
        {
            Assert.Contains($"'{hash}'", output);
        }

        // IP и внутренний домен скрыты, 127.0.0.1 и пути сохранены
        Assert.DoesNotContain("192.168.149.2", output);
        Assert.DoesNotContain("192.168.149.4", output);
        Assert.DoesNotContain("iraohrdev.irao.local", output);
        Assert.Contains("allow 127.0.0.1;", output);
        Assert.Contains("location /auth/realms/master {", output);
        Assert.Contains("include /etc/nginx/conf.d/*.conf;", output);
    }

    [Fact]
    public void NginxConfig_WithEntropyEnabled_MasksAllNineSha256HashesConsistentlyAsHash_PreservingQuotesAndPaths()
    {
        string nginxConfig = BuildNginxConfigSnippet();
        var pipeline = new SanitizationPipeline();
        var options = new SanitizeOptions
        {
            ReplacementStyle = ReplacementStyle.Placeholders,
            EnableEntropy = true
        };

        SanitizeResult result = pipeline.Sanitize(nginxConfig, options);
        string output = result.SanitizedText;

        // Все 9 из 9 строк sha256-... (включая содержащие '/') последовательно скрыты как <HASH_1>..<HASH_9> с сохранением кавычек '...'
        foreach (string hash in NineCspHashes)
        {
            Assert.DoesNotContain(hash, output);
        }

        for (int i = 1; i <= 9; i++)
        {
            Assert.Contains($"'<HASH_{i}>'", output);
        }

        // HSTS и пути Nginx по-прежнему не испорчены
        Assert.Contains("add_header Strict-Transport-Security \"max-age=63072000; includeSubDomains\" always;", output);
        Assert.Contains("location /auth/realms/master {", output);
        Assert.Contains("include /etc/nginx/conf.d/*.conf;", output);
        Assert.Contains("allow 127.0.0.1;", output);
    }
}