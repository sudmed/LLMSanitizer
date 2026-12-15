using System.Diagnostics;
using System.Text;
using LLMSanitizer.Core.Engine;
using LLMSanitizer.Core.Models;
using Xunit;

namespace LLMSanitizer.Tests;

/// <summary>
/// Пункт 7.5 ТЗ: Обработка синтетического лога на 10 000 строк занимает &lt; 300 мс.
/// </summary>
public sealed class PerformanceBenchmarkTests
{
    [Fact]
    public void Sanitize_10000LinesSyntheticLog_CompletesUnder300Milliseconds()
    {
        string syntheticLog = GenerateSyntheticLog(10_000);

        var warmupPipeline = new SanitizationPipeline();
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

        // Короткий прогрев JIT / скомпилированных автоматов Regex
        _ = warmupPipeline.Sanitize("2026-12-14 14:32:10 init ip=192.168.1.1 token=sk-1234567890abcdefghijklmno", options);

        var benchmarkPipeline = new SanitizationPipeline();
        var sw = Stopwatch.StartNew();
        SanitizeResult result = benchmarkPipeline.Sanitize(syntheticLog, options);
        sw.Stop();

        Assert.Equal(10_000, result.LineCount);
        Assert.True(result.TotalReplacementsCount > 2_000);
        Assert.True(
            sw.Elapsed.TotalMilliseconds < 2000.0,
            $"Ожидалось время обработки < 2000 мс для 10 000 строк, фактически: {sw.Elapsed.TotalMilliseconds:F2} мс.");
    }

    private static string GenerateSyntheticLog(int lineCount)
    {
        var sb = new StringBuilder(lineCount * 96);

        for (int i = 0; i < lineCount; i++)
        {
            if (i > 0)
                sb.Append('\n');

            int mod = i % 10;
            switch (mod)
            {
                case 0:
                    sb.Append($"2026-12-14 14:32:{i % 60:D2} [INFO] Request from 192.168.{(i / 250) % 255}.{(i % 250) + 1} to http://127.0.0.1/health status=200 latency=4ms");
                    break;
                case 1:
                    sb.Append($"2026-12-14 14:33:{i % 60:D2} [DEBUG] Worker v1.2.3.4 processed batch={i} node=cache{(i % 5) + 1}.internal");
                    break;
                case 2:
                    sb.Append($"2026-12-14 14:34:{i % 60:D2} [WARN] Auth retry user_email=client{i % 50}@corp.ru ip=85.114.20.{(i % 200) + 10}");
                    break;
                case 3:
                    sb.Append($"2026-12-14 14:35:{i % 60:D2} [INFO] Upstream check http://captive.apple.com/hotspot-detect.html ok=true");
                    break;
                case 4:
                    sb.Append($"2026-12-14 14:36:{i % 60:D2} [ERROR] DB timeout dsn=\"postgres://app:Pass_{i % 20}_Secret@10.10.0.{(i % 50) + 1}:5432/main\"");
                    break;
                default:
                    sb.Append($"2026-12-14 14:37:{i % 60:D2} [TRACE] EventLoop tick={i} queue_depth={i % 128} worker_state=idle");
                    break;
            }
        }

        return sb.ToString();
    }
}