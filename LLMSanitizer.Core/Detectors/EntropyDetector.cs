using LLMSanitizer.Core.Detectors.Validators;
using LLMSanitizer.Core.Models;

namespace LLMSanitizer.Core.Detectors;

/// <summary>
/// Слой 3 — Энтропия Шеннона (отключаемый чекбокс на главной панели).
/// Высокопроизводительный без-аллокационный сканер токенов длиной от 16 до 256 символов:
/// - Hex-строки (^[0-9a-fA-F]{24,}$): H &gt;= HexEntropyThreshold (по умолчанию 3.3).
/// - Base64 / Mixed (^[A-Za-z0-9+/=_\-]{16,}$, минимум буквы + цифры): H &gt;= Base64EntropyThreshold (по умолчанию 4.2).
/// Содержит анти-шум защиту для путей файловой системы, URL и обычных идентификаторов без цифр.
/// </summary>
public sealed class EntropyDetector : ISecretDetector
{
    private static readonly string[] UnixPathPrefixes =
    [
        "/usr/", "/etc/", "/var/", "/opt/", "/home/", "/root/", "/tmp/",
        "/bin/", "/sbin/", "/lib/", "/lib64/", "/dev/", "/proc/", "/sys/",
        "/run/", "/mnt/", "/srv/", "/boot/", "/overlay/", "/rom/"
    ];

    public void Detect(DetectionContext context, List<SecretMatch> results)
    {
        if (!context.Options.EnableEntropy)
            return;

        string input = context.Input;
        int totalLen = input.Length;
        if (totalLen < 16)
            return;

        double hexThreshold = context.Options.HexEntropyThreshold;
        double base64Threshold = context.Options.Base64EntropyThreshold;

        int i = 0;
        while (i < totalLen)
        {
            char ch = input[i];
            if (!IsTokenBodyChar(ch))
            {
                i++;
                continue;
            }

            int tokenStart = i;
            i++;
            while (i < totalLen && IsTokenBodyChar(input[i]))
                i++;

            // Символ '=' в Base64 допускается ТОЛЬКО как завершающий padding (1 или 2 символа),
            // за которым НЕ следует продолжение идентификатора/значения (иначе это разделитель Key=Value!)
            int tokenEnd = i;
            if (tokenEnd < totalLen && input[tokenEnd] == '=')
            {
                int eqEnd = tokenEnd + 1;
                if (eqEnd < totalLen && input[eqEnd] == '=')
                    eqEnd++;

                bool followedByValue = eqEnd < totalLen && (IsTokenBodyChar(input[eqEnd]) || input[eqEnd] == '=');
                if (!followedByValue)
                {
                    tokenEnd = eqEnd;
                    i = eqEnd;
                }
            }

            // Отсекаем замыкающие слэши (ведущий слэш сохраняем для распознавания Unix-путей)
            int cleanEnd = tokenEnd;
            while (cleanEnd > tokenStart && input[cleanEnd - 1] == '/')
                cleanEnd--;

            int cleanLen = cleanEnd - tokenStart;
            if (cleanLen is < 16 or > 256)
                continue;

            ReadOnlySpan<char> span = input.AsSpan(tokenStart, cleanLen);

            if (IsFileSystemOrUrlNoise(input, tokenStart, cleanEnd, span))
                continue;

            if (context.IsInsideSafeAllowlistedUrl(tokenStart, cleanEnd))
                continue;

            // Профиль 1: Hex-строки (^[0-9a-fA-F]{24,}$)
            if (cleanLen >= 24 && IsPureHex(span))
            {
                double h = UrlSafetyHelper.ComputeAsciiEntropy(span);
                if (h >= hexThreshold)
                {
                    string cleanValue = input.Substring(tokenStart, cleanLen);
                    if (!context.ShouldSkipValue(cleanValue))
                    {
                        results.Add(new SecretMatch(
                            tokenStart,
                            cleanLen,
                            cleanValue,
                            SecretCategory.Hash,
                            MatchPriority.Entropy));
                    }
                }

                continue;
            }

            // Профиль 2: Base64 / Mixed (^[A-Za-z0-9+/=_\-]{16,}$, минимум буквы + цифры)
            if (MeetsBase64MixedCriteria(span))
            {
                double h = UrlSafetyHelper.ComputeAsciiEntropy(span);
                if (h >= base64Threshold)
                {
                    string cleanValue = input.Substring(tokenStart, cleanLen);
                    if (!context.ShouldSkipValue(cleanValue))
                    {
                        results.Add(new SecretMatch(
                            tokenStart,
                            cleanLen,
                            cleanValue,
                            SecretCategory.Hash,
                            MatchPriority.Entropy));
                    }
                }
            }
        }
    }

    private static bool IsTokenBodyChar(char c) =>
        char.IsAsciiLetterOrDigit(c) || c is '+' or '/' or '_' or '-';

    private static bool IsFileSystemOrUrlNoise(string input, int start, int end, ReadOnlySpan<char> span)
    {
        // Windows-пути: перед токеном "C:\" или "\\" либо после него "\"
        if (start >= 1 && input[start - 1] == '\\')
            return true;

        if (start >= 3 && char.IsAsciiLetter(input[start - 3]) && input[start - 2] == ':' && input[start - 1] is '\\' or '/')
            return true;

        if (end < input.Length && input[end] == '\\')
            return true;

        // Примыкание к точке имени файла/домена (например "sub_nullcore.txt")
        if (start > 0 && input[start - 1] == '.')
            return true;

        if (end < input.Length && input[end] == '.' && end + 1 < input.Length && char.IsAsciiLetterOrDigit(input[end + 1]))
            return true;

        // URL-схема непосредственно перед токеном ("http://" или "https://")
        if (start >= 3 && input[start - 3] == ':' && input[start - 2] == '/' && input[start - 1] == '/')
            return true;

        // Если внутри есть '/', проверяем на Unix-путь и смешение RFC 4648 алфавитов
        if (span.Contains('/'))
        {
            if (span[0] == '/')
                return true;

            if (start > 0 && input[start - 1] == '/')
                return true;

            foreach (string prefix in UnixPathPrefixes)
            {
                if (span.IndexOf(prefix.AsSpan(), StringComparison.OrdinalIgnoreCase) >= 0)
                    return true;
            }

            // Стандартный Base64 (+, /) никогда не содержит одновременно '-' или '_' (URL-safe Base64)
            if (span.Contains('-') || span.Contains('_'))
                return true;
        }

        return false;
    }

    private static bool IsPureHex(ReadOnlySpan<char> span)
    {
        for (int i = 0; i < span.Length; i++)
        {
            if (!char.IsAsciiHexDigit(span[i]))
                return false;
        }

        return true;
    }

    private static bool MeetsBase64MixedCriteria(ReadOnlySpan<char> span)
    {
        bool hasLower = false;
        bool hasUpper = false;
        bool hasDigit = false;
        int dashCount = 0;

        for (int i = 0; i < span.Length; i++)
        {
            char c = span[i];
            if (char.IsAsciiLetterLower(c))
                hasLower = true;
            else if (char.IsAsciiLetterUpper(c))
                hasUpper = true;
            else if (char.IsAsciiDigit(c))
                hasDigit = true;
            else if (c == '-')
                dashCount++;
        }

        bool hasLetter = hasLower || hasUpper;
        if (!hasLetter || !hasDigit)
            return false;

        // Исключаем kebab-case идентификаторы пакетов/сервисов без заглавных букв (например "linux-headers-6-1-0-18-amd64")
        if (dashCount >= 2 && !hasUpper)
            return false;

        return true;
    }
}