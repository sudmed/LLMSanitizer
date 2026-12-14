using System.Net;
using System.Text.Json;
using LLMSanitizer.Core.Engine;
using LLMSanitizer.Core.Models;
using Xunit;

namespace LLMSanitizer.Tests;

/// <summary>
/// Пункт 7.3 ТЗ: Проверка режима «Валидный синтаксис» (RFC-фейки) на сохранение валидности JSON, YAML и UCI.
/// </summary>
public sealed class ValidSyntaxTests
{
    [Fact]
    public void ValidSyntaxMode_ProducesStrictlyParseableJson_WithValidRfcAddresses()
    {
        const string rawJson = """
            {
              "service": "payment-gateway",
              "listen_ip": "192.168.50.12",
              "upstream_ip": "89.208.104.25",
              "ipv6_endpoint": "2a00:1450:4010:c08::8a",
              "mac_address": "a4:83:e7:2b:91:0c",
              "internal_host": "vault.prod.internal",
              "admin_email": "secops@company.ru",
              "db_password": "MyS3cr3t\"Qu0t3d!Pass",
              "api_token": "ghp_1234567890abcdefghijklmnopqrstuvwxyz",
              "webhook_url": "https://hooks.myservice.io/992837465_SecretHook_X9Y8Z7",
              "max_tokens": 4096,
              "enabled": true
            }
            """;

        var pipeline = new SanitizationPipeline();
        var options = new SanitizeOptions
        {
            ReplacementStyle = ReplacementStyle.ValidSyntax,
            EnableEntropy = true
        };

        SanitizeResult result = pipeline.Sanitize(rawJson, options);

        // Должен парситься стандартным System.Text.Json без ошибок
        using JsonDocument doc = JsonDocument.Parse(result.SanitizedText);
        JsonElement root = doc.RootElement;

        Assert.Equal("payment-gateway", root.GetProperty("service").GetString());
        Assert.Equal("10.255.0.1", root.GetProperty("listen_ip").GetString());
        Assert.Equal("192.0.2.1", root.GetProperty("upstream_ip").GetString());

        string? ipv6 = root.GetProperty("ipv6_endpoint").GetString();
        Assert.Equal("2001:db8::1", ipv6);
        Assert.True(IPAddress.TryParse(ipv6, out _));

        Assert.Equal("02:00:00:00:00:01", root.GetProperty("mac_address").GetString());
        Assert.Equal("host1.example.invalid", root.GetProperty("internal_host").GetString());
        Assert.Equal("user1@example.invalid", root.GetProperty("admin_email").GetString());
        Assert.Equal("REDACTED_PASS_1", root.GetProperty("db_password").GetString());
        Assert.Equal("REDACTED_TOKEN_1", root.GetProperty("api_token").GetString());

        string? webhook = root.GetProperty("webhook_url").GetString();
        Assert.Equal("https://sanitized1.example.invalid/redacted", webhook);
        Assert.True(Uri.TryCreate(webhook, UriKind.Absolute, out _));

        // Метрика LLM max_tokens и булевый флаг не должны быть испорчены
        Assert.Equal(4096, root.GetProperty("max_tokens").GetInt32());
        Assert.True(root.GetProperty("enabled").GetBoolean());
    }

    [Fact]
    public void ValidSyntaxMode_PreservesYamlStructure_IncludingBlockScalarPem()
    {
        const string rawYaml = """
            server:
              host: gateway.lan
              subnet: 192.168.10.0/24
              password: super_secret_yaml_pass
              tls_private_key: |
                -----BEGIN RSA PRIVATE KEY-----
                MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MhgHcTz6sE2I2yPB
                vD8K9N2L4mP7qR1tW5yZ8bC3fH6jD0sA8K8vP2mQ9xL4nR7wT1zY5bC3fH6jD0sA
                -----END RSA PRIVATE KEY-----
            """;

        var pipeline = new SanitizationPipeline();
        var options = new SanitizeOptions
        {
            ReplacementStyle = ReplacementStyle.ValidSyntax
        };

        SanitizeResult result = pipeline.Sanitize(rawYaml, options);
        string yaml = result.SanitizedText;

        Assert.Contains("  host: host1.example.invalid", yaml);
        Assert.Contains("  subnet: 10.255.0.1/24", yaml);
        Assert.Contains("  password: REDACTED_PASS_1", yaml);
        // Индикатор блочного скаляра YAML '|' обязан остаться нетронутым
        Assert.Contains("  tls_private_key: |", yaml);
        Assert.Contains("    REDACTED_TOKEN_1", yaml);
        Assert.DoesNotContain("<", yaml);
        Assert.DoesNotContain(">", yaml);
        Assert.DoesNotContain("BEGIN RSA PRIVATE KEY", yaml);
    }

    [Fact]
    public void ValidSyntaxMode_PreservesOpenWrtUciSyntax()
    {
        const string rawUci = """
            config interface 'wg0'
            	option proto 'wireguard'
            	option private_key 'cGFzc3dvcmRfbase64_wireguard_secret_key_123='
            	list addresses '10.10.0.2/24'
            """;

        var pipeline = new SanitizationPipeline();
        var options = new SanitizeOptions
        {
            ReplacementStyle = ReplacementStyle.ValidSyntax
        };

        SanitizeResult result = pipeline.Sanitize(rawUci, options);

        Assert.Contains("config interface 'wg0'", result.SanitizedText);
        Assert.Contains("option proto 'wireguard'", result.SanitizedText);
        Assert.Contains("option private_key 'REDACTED_TOKEN_1'", result.SanitizedText);
        Assert.Contains("list addresses '10.255.0.1/24'", result.SanitizedText);
    }
}