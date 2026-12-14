using LLMSanitizer.Core.Engine;
using LLMSanitizer.Core.Models;
using Xunit;

namespace LLMSanitizer.Tests;

/// <summary>
/// Пункт 7.1 ТЗ: Тестирование на реальном конфиге OpenWrt (homeproxy).
/// </summary>
public sealed class OpenWrtHomeproxyTests
{
    private const string SampleHomeproxyConfig = """
        config homeproxy 'infra'
        	option __warning 'DO NOT EDIT THIS SECTION, OR YOU ARE ON YOUR OWN!'
        	option common_port '22,53,80,143,443,465,853,873,993,995,8080,8443,9418'
        	option ntp_server 'time.apple.com'

        config homeproxy 'config'
        	option routing_mode 'custom'
        	option routing_port 'common'
        	option proxy_mode 'redirect_tproxy'
        	option ipv6_support '0'

        config homeproxy 'control'
        	option lan_proxy_mode 'listed'
        	list lan_gaming_mode_ips '192.168.10.241'
        	list wan_proxy_ipv4_ips '192.168.10.160'
        	list lan_direct_ipv4_ips '192.168.10.241'

        config homeproxy 'subscription'
        	option auto_update '1'
        	option allow_insecure '0'
        	option packet_encoding 'xudp'
        	list subscription_url 'https://sub.example-vpn.test/123456789_DemoBot_FAKEKEY'
        	list subscription_url 'http://127.0.0.1/sub_nullvpn.txt'

        config homeproxy 'routing'
        	option sniff_override '1'
        	option default_outbound 'routing_node_main'
        	option bypass_cn_traffic '0'

        config routing_node 'routing_node_main'
        	option label 'Main VLESS'
        	option enabled '1'
        	option node '1833727a69d4e7cfa2c5f2aa79ce778d'
        	option url_test_url 'http://captive.apple.com/hotspot-detect.html'

        config node '1833727a69d4e7cfa2c5f2aa79ce778d'
        	option label 'NL Reality'
        	option type 'vless'
        	option address '192.168.10.160'
        	option auth '0'
        """;

    [Fact]
    public void HomeproxyConfig_DefaultOptions_MasksSecretsAndPreservesAllowlistAndFlags()
    {
        var pipeline = new SanitizationPipeline();
        var options = new SanitizeOptions
        {
            EnableEntropy = false
        };

        SanitizeResult result = pipeline.Sanitize(SampleHomeproxyConfig, options);
        string output = result.SanitizedText;

        // 1. 192.168.10.241 и 192.168.10.160 -> разные детерминированные <IP_LOCAL_1>, <IP_LOCAL_2>
        Assert.DoesNotContain("192.168.10.241", output);
        Assert.DoesNotContain("192.168.10.160", output);
        Assert.Contains("list lan_gaming_mode_ips '<IP_LOCAL_1>'", output);
        Assert.Contains("list wan_proxy_ipv4_ips '<IP_LOCAL_2>'", output);
        Assert.Contains("list lan_direct_ipv4_ips '<IP_LOCAL_1>'", output);
        Assert.Contains("option address '<IP_LOCAL_2>'", output);

        // 2. Секретный subscription_url замаскирован целиком с сохранением list subscription_url '...'
        Assert.DoesNotContain("https://sub.example-vpn.test/123456789_DemoBot_FAKEKEY", output);
        Assert.DoesNotContain("StressKVN_bot", output);
        Assert.Contains("list subscription_url '<SECRET_URL_1>'", output);

        // 3. Белый список: http://127.0.0.1/sub_nullvpn.txt и http://captive.apple.com/hotspot-detect.html НЕ замаскированы
        Assert.Contains("list subscription_url 'http://127.0.0.1/sub_nullvpn.txt'", output);
        Assert.Contains("option url_test_url 'http://captive.apple.com/hotspot-detect.html'", output);

        // 4. Булевые флаги '0' и '1' НЕ замаскированы (даже в option auth '0')
        Assert.Contains("option ipv6_support '0'", output);
        Assert.Contains("option auth '0'", output);
        Assert.Contains("option auto_update '1'", output);

        // 5. Hex-нода НЕ маскируется при выключенной энтропии
        Assert.Contains("option node '1833727a69d4e7cfa2c5f2aa79ce778d'", output);
        Assert.Contains("config node '1833727a69d4e7cfa2c5f2aa79ce778d'", output);
    }

    [Fact]
    public void HomeproxyConfig_WithEntropyEnabled_MasksHexNodeDeterministically()
    {
        var pipeline = new SanitizationPipeline();
        var options = new SanitizeOptions
        {
            EnableEntropy = true
        };

        SanitizeResult result = pipeline.Sanitize(SampleHomeproxyConfig, options);
        string output = result.SanitizedText;

        // Hex-нода замаскирована одинаковым плейсхолдером в обоих местах
        Assert.DoesNotContain("1833727a69d4e7cfa2c5f2aa79ce778d", output);
        Assert.Contains("option node '<HASH_1>'", output);
        Assert.Contains("config node '<HASH_1>'", output);

        // При этом белый список URL и булевые флаги по-прежнему НЕ затронуты даже при включённой энтропии
        Assert.Contains("list subscription_url 'http://127.0.0.1/sub_nullvpn.txt'", output);
        Assert.Contains("option url_test_url 'http://captive.apple.com/hotspot-detect.html'", output);
        Assert.Contains("option ipv6_support '0'", output);
    }
}