using System.Text.RegularExpressions;
using LLMSanitizer.Core.Detectors.Validators;
using LLMSanitizer.Core.Models;

namespace LLMSanitizer.Core.Detectors;

/// <summary>
/// Слой 2 (Категория «Токены, ключи и сертификаты»):
/// - Многострочные PEM-блоки приватных ключей.
/// - JWT, AWS, GitHub, GitLab, OpenAI/Anthropic, Slack, Stripe, Telegram Bot Token, Google, HuggingFace.
/// - Hex-отпечатки сертификатов (12 и более hex-байт через пробел или двоеточие).
/// - URL с подозрительными/токенными путями (SECRET_URL).
/// </summary>
public sealed class TokenDetector : ISecretDetector
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(200);

    private static readonly Regex PemPrivateKeyRegex = new(
        @"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]{16,32768}?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        RegexTimeout);

    // Провайдерные токены с высокоселективными буквенными префиксами (SIMD SearchValues в .NET 8)
    private static readonly Regex ProviderTokensRegex = new(
        @"\b(?:" +
        @"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}|" +
        @"(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}|" +
        @"gh[pousr]_[A-Za-z0-9]{36,255}|" +
        @"github_pat_[A-Za-z0-9_]{22,255}|" +
        @"glpat-[A-Za-z0-9\-_]{20,255}|" +
        @"sk-(?:ant-|proj-|svcacct-)?[A-Za-z0-9\-_]{20,255}|" +
        @"xox[baprs]-[A-Za-z0-9\-]{10,255}|" +
        @"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,255}|" +
        @"AIza[0-9A-Za-z\-_]{35}|" +
        @"hf_[A-Za-z0-9]{30,255}" +
        @")\b",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        RegexTimeout);

    // Компактный NonBacktracking DFA (~47 узлов) для Telegram Bot Token (XXXXXXXXX:35_chars)
    private static readonly Regex TelegramBotTokenRegex = new(
        @"[0-9]{8,10}:[A-Za-z0-9_\-]{35}",
        RegexOptions.Compiled | RegexOptions.NonBacktracking | RegexOptions.CultureInvariant,
        RegexTimeout);

    // Hex-отпечатки сертификатов (MD5/SHA-1/SHA-256/серийные номера ЭЦП): 12+ hex-байт через одиночный пробел или двоеточие
    private static readonly Regex CertificateHexThumbprintRegex = new(
        @"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{2}(?: [0-9A-Fa-f]{2}){11,63}|[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){11,63})(?![0-9A-Fa-f:])",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        RegexTimeout);

    public void Detect(DetectionContext context, List<SecretMatch> results)
    {
        if (!context.Options.EnableTokens)
            return;

        string input = context.Input;
        if (string.IsNullOrEmpty(input))
            return;

        if (input.Contains("-----BEGIN ", StringComparison.Ordinal))
        {
            context.CancellationToken.ThrowIfCancellationRequested();
            DetectPemBlocks(context, results);
        }

        context.CancellationToken.ThrowIfCancellationRequested();
        DetectProviderTokens(context, results);

        if (input.Contains(':'))
        {
            context.CancellationToken.ThrowIfCancellationRequested();
            DetectTelegramTokens(context, results);
        }

        if (input.Length >= 35 && (input.Contains(' ') || input.Contains(':')))
        {
            context.CancellationToken.ThrowIfCancellationRequested();
            DetectCertificateThumbprints(context, results);
        }

        if (input.Contains("://", StringComparison.Ordinal))
        {
            context.CancellationToken.ThrowIfCancellationRequested();
            DetectSuspiciousUrls(context, results);
        }
    }

    private static void DetectPemBlocks(DetectionContext context, List<SecretMatch> results)
    {
        try
        {
            foreach (Match m in PemPrivateKeyRegex.Matches(context.Input))
            {
                string pem = m.Value;
                if (context.ShouldSkipValue(pem))
                    continue;

                results.Add(new SecretMatch(m.Index, m.Length, pem, SecretCategory.Token, MatchPriority.PemBlock));
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }
    }

    private static void DetectProviderTokens(DetectionContext context, List<SecretMatch> results)
    {
        try
        {
            foreach (Match m in ProviderTokensRegex.Matches(context.Input))
            {
                string token = m.Value;
                if (context.ShouldSkipValue(token))
                    continue;

                results.Add(new SecretMatch(m.Index, m.Length, token, SecretCategory.Token, MatchPriority.SpecificToken));
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }
    }

    private static void DetectTelegramTokens(DetectionContext context, List<SecretMatch> results)
    {
        string input = context.Input;

        try
        {
            foreach (Match m in TelegramBotTokenRegex.Matches(input))
            {
                int start = m.Index;
                int end = start + m.Length;

                if (start > 0 && IsWordChar(input[start - 1]))
                    continue;

                if (end < input.Length && IsWordChar(input[end]))
                    continue;

                string token = m.Value;
                if (context.ShouldSkipValue(token))
                    continue;

                results.Add(new SecretMatch(start, m.Length, token, SecretCategory.Token, MatchPriority.SpecificToken));
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }
    }

    private static void DetectCertificateThumbprints(DetectionContext context, List<SecretMatch> results)
    {
        string input = context.Input;

        try
        {
            foreach (Match m in CertificateHexThumbprintRegex.Matches(input))
            {
                int start = m.Index;
                int end = start + m.Length;

                // Не вырезаем часть внутри более длинного слова
                if (start > 0 && char.IsAsciiLetterOrDigit(input[start - 1]))
                    continue;

                if (end < input.Length && char.IsAsciiLetterOrDigit(input[end]))
                    continue;

                string thumbprint = m.Value;
                if (context.ShouldSkipValue(thumbprint))
                    continue;

                results.Add(new SecretMatch(start, m.Length, thumbprint, SecretCategory.Token, MatchPriority.SpecificToken));
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }
    }

    private static void DetectSuspiciousUrls(DetectionContext context, List<SecretMatch> results)
    {
        try
        {
            foreach (Match m in UrlSafetyHelper.HttpUrlRegex.Matches(context.Input))
            {
                if (context.IsInsideSafeAllowlistedUrl(m.Index, m.Index + m.Length))
                    continue;

                string urlText = UrlSafetyHelper.TrimTrailingPunctuation(m.Value);
                if (urlText.Length == 0 || context.ShouldSkipValue(urlText))
                    continue;

                if (!Uri.TryCreate(urlText, UriKind.Absolute, out Uri? uri))
                    continue;

                if (context.Allowlist.IsAllowedHost(uri.Host))
                    continue;

                if (UrlSafetyHelper.HasSuspiciousTokenPath(uri))
                {
                    results.Add(new SecretMatch(
                        m.Index,
                        urlText.Length,
                        urlText,
                        SecretCategory.SecretUrl,
                        MatchPriority.SpecificToken));
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }
    }

    private static bool IsWordChar(char c) =>
        char.IsAsciiLetterOrDigit(c) || c is '_' or '-';
}