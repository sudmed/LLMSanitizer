using System.Text.RegularExpressions;
using LLMSanitizer.Core.Engine;

namespace LLMSanitizer.Core.Detectors.Validators;

/// <summary>
/// Вспомогательный анализатор URL для проверки вхождения хоста в белый список,
/// фильтрации безопасных статических путей и обнаружения токенных URL-сегментов.
/// </summary>
public static class UrlSafetyHelper
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(200);

    public static readonly Regex HttpUrlRegex = new(
        @"\bhttps?://[^\s""'<>)\]]+",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly HashSet<string> SafeStaticExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".html", ".htm", ".txt", ".json", ".xml", ".yaml", ".yml",
        ".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif",
        ".svg", ".ico", ".woff", ".woff2", ".ttf", ".pdf", ".zip",
        ".gz", ".tgz", ".xz", ".bz2", ".tar", ".ipk", ".apk",
        ".deb", ".rpm", ".exe", ".msi", ".dll", ".so", ".conf",
        ".log", ".md", ".ini", ".uci"
    };

    private static readonly string[] SecretQueryKeys =
    [
        "token", "api_key", "apikey", "secret", "sig", "signature",
        "auth", "password", "passwd", "pwd", "key", "access_token",
        "refresh_token", "client_secret", "session_id"
    ];

    public static string TrimTrailingPunctuation(string rawUrl)
    {
        int end = rawUrl.Length;
        while (end > 0 && rawUrl[end - 1] is '.' or ',' or ';' or ':')
            end--;

        return end == rawUrl.Length ? rawUrl : rawUrl[..end];
    }

    /// <summary>
    /// Проверяет, является ли строка безопасным HTTP/HTTPS URL с хостом из белого списка
    /// (без встроенных user:pass@ кредов и без секретных query-параметров).
    /// </summary>
    public static bool IsSafeAllowlistedUrl(string value, Allowlist allowlist)
    {
        if (!value.StartsWith("http://", StringComparison.OrdinalIgnoreCase) &&
            !value.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!Uri.TryCreate(value, UriKind.Absolute, out Uri? uri))
            return false;

        if (!string.IsNullOrEmpty(uri.UserInfo))
            return false;

        if (!allowlist.IsAllowedHost(uri.Host))
            return false;

        if (!string.IsNullOrEmpty(uri.Query) && HasSensitiveQueryParameter(uri.Query))
            return false;

        return true;
    }

    /// <summary>
    /// Находит в исходном тексте все диапазоны безопасных URL, чьи хосты входят в Allowlist.
    /// Это гарантирует, что ни один слой (включая Энтропию) не повредит разрешённые URL.
    /// </summary>
    public static List<(int Start, int End)> FindSafeAllowlistedUrlSpans(string input, Allowlist allowlist)
    {
        var spans = new List<(int Start, int End)>();
        if (!input.Contains("://", StringComparison.Ordinal))
            return spans;

        try
        {
            foreach (Match m in HttpUrlRegex.Matches(input))
            {
                string trimmed = TrimTrailingPunctuation(m.Value);
                if (trimmed.Length > 0 && IsSafeAllowlistedUrl(trimmed, allowlist))
                    spans.Add((m.Index, m.Index + trimmed.Length));
            }
        }
        catch (RegexMatchTimeoutException)
        {
            // Защита от ReDoS: возвращаем уже собранные безопасные диапазоны
        }

        return spans;
    }

    /// <summary>
    /// Определяет, содержит ли путь URL подозрительный токенный сегмент
    /// (длина &gt;= 16, смешение букв/цифр/подчёркиваний, не имя обычного статического файла).
    /// </summary>
    public static bool HasSuspiciousTokenPath(Uri uri)
    {
        string path = uri.AbsolutePath;
        if (string.IsNullOrEmpty(path) || path.Length < 17)
            return false;

        string[] segments = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        foreach (string seg in segments)
        {
            if (IsSuspiciousPathSegment(seg))
                return true;
        }

        return false;
    }

    public static bool IsSuspiciousPathSegment(string segment)
    {
        if (segment.Length < 16)
            return false;

        foreach (string ext in SafeStaticExtensions)
        {
            if (segment.EndsWith(ext, StringComparison.OrdinalIgnoreCase))
                return false;
        }

        if (segment.Contains('.'))
            return false;

        bool hasLower = false;
        bool hasUpper = false;
        bool hasDigit = false;
        bool hasUnderscore = false;
        int digitCount = 0;

        foreach (char c in segment)
        {
            if (char.IsAsciiLetterLower(c))
            {
                hasLower = true;
            }
            else if (char.IsAsciiLetterUpper(c))
            {
                hasUpper = true;
            }
            else if (char.IsAsciiDigit(c))
            {
                hasDigit = true;
                digitCount++;
            }
            else if (c == '_')
            {
                hasUnderscore = true;
            }
            else if (c is not ('-' or '~' or '+' or '='))
            {
                return false;
            }
        }

        bool hasLetter = hasLower || hasUpper;
        if (!hasLetter || !hasDigit)
            return false;

        // Если это обычный kebab-case без заглавных букв и без подчёркиваний (например "release-notes-2024"),
        // проверяем на hex/UUID с дефисами, чтобы не ловить человекочитаемые URL статей
        if (!hasUpper && !hasUnderscore && segment.Contains('-'))
        {
            bool isHexWithDashes = true;
            foreach (char c in segment)
            {
                if (!char.IsAsciiHexDigit(c) && c != '-')
                {
                    isHexWithDashes = false;
                    break;
                }
            }

            if (isHexWithDashes && digitCount >= 6)
                return true;

            return false;
        }

        return ComputeAsciiEntropy(segment) >= 3.1;
    }

    public static double ComputeAsciiEntropy(ReadOnlySpan<char> span)
    {
        if (span.IsEmpty)
            return 0.0;

        Span<int> counts = stackalloc int[128];
        int otherCount = 0;

        for (int i = 0; i < span.Length; i++)
        {
            char c = span[i];
            if (c < 128)
                counts[c]++;
            else
                otherCount++;
        }

        double len = span.Length;
        double entropy = 0.0;

        for (int i = 0; i < 128; i++)
        {
            int count = counts[i];
            if (count > 0)
            {
                double p = count / len;
                entropy -= p * Math.Log2(p);
            }
        }

        if (otherCount > 0)
        {
            double p = otherCount / len;
            entropy -= p * Math.Log2(p);
        }

        return entropy;
    }

    private static bool HasSensitiveQueryParameter(string query)
    {
        ReadOnlySpan<char> remaining = query.AsSpan().TrimStart('?');

        while (!remaining.IsEmpty)
        {
            int ampIdx = remaining.IndexOf('&');
            ReadOnlySpan<char> part = ampIdx >= 0 ? remaining[..ampIdx] : remaining;
            remaining = ampIdx >= 0 ? remaining[(ampIdx + 1)..] : ReadOnlySpan<char>.Empty;

            int eq = part.IndexOf('=');
            if (eq <= 0 || eq == part.Length - 1)
                continue;

            string key = part[..eq].ToString();
            string normalizedKey = key.Replace('-', '_').Replace('.', '_');

            foreach (string secretKey in SecretQueryKeys)
            {
                if (normalizedKey.Contains(secretKey, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
        }

        return false;
    }
}