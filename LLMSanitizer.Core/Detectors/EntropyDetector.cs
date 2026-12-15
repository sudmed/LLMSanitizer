using System.Buffers;
using LLMSanitizer.Core.Detectors.Validators;
using LLMSanitizer.Core.Models;

namespace LLMSanitizer.Core.Detectors;

/// <summary>
/// Слой 3 — Энтропия Шеннона (отключаемый чекбокс на главной панели).
/// Высокопроизводительный без-аллокационный сканер токенов длиной от 16 до 256 символов:
/// - Hex-строки (^[0-9a-fA-F]{24,}$): H &gt;= HexEntropyThreshold (по умолчанию 3.3).
/// - Base64 / CSP-хэши (включая sha256-... со слэшем '/' или без цифр в теле Base64) / смешанные токены:
///   H &gt;= Base64EntropyThreshold (по умолчанию 4.2).
/// Содержит анти-шум защиту для путей файловой системы, shell-переменных (${VAR}, $CI_JOB_TOKEN), ANSI escape, URL и идентификаторов кода.
/// </summary>
public sealed class EntropyDetector : ISecretDetector
{
    private static readonly SearchValues<char> AllowedEntropySpecialChars =
        SearchValues.Create("+/_-!@#$%^&*{}[]|~?<>");

    private static readonly string[] HashDigestPrefixes =
    [
        "sha256-",
        "sha384-",
        "sha512-",
        "sha1-",
        "md5-"
    ];

    public void Detect(DetectionContext context, List<SecretMatch> results)
    {
        if (!context.Options.EnableEntropy)
            return;

        string input = context.Input;
        int totalLen = input.Length;
        if (totalLen < 16)
            return;

        ReadOnlySpan<char> fullSpan = input.AsSpan();
        bool hasShellBraces = input.Contains("${", StringComparison.Ordinal);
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

            if (tokenEnd - tokenStart < 16)
                continue;

            ReadOnlySpan<char> rawTokenSpan = fullSpan.Slice(tokenStart, tokenEnd - tokenStart);
            if (SystemAccountsHelper.ContainsShellVariableExpansion(rawTokenSpan) ||
                (hasShellBraces && SystemAccountsHelper.IsOffsetInsideShellVariable(fullSpan, tokenStart)) ||
                SystemAccountsHelper.ContainsAnsiEscapeSequence(rawTokenSpan))
            {
                continue;
            }

            int cleanStart = tokenStart;
            int cleanEnd = tokenEnd;

            if (cleanEnd - cleanStart >= 2 &&
                ((input[cleanStart] == '[' && input[cleanEnd - 1] == ']') ||
                 (input[cleanStart] == '<' && input[cleanEnd - 1] == '>') ||
                 (input[cleanStart] == '{' && input[cleanEnd - 1] == '}')))
            {
                if (input[cleanStart] == '<' && input[cleanEnd - 1] == '>')
                    continue;

                cleanStart++;
                cleanEnd--;
            }

            while (cleanEnd > cleanStart && input[cleanEnd - 1] == '/')
                cleanEnd--;

            int cleanLen = cleanEnd - cleanStart;
            if (cleanLen is < 16 or > 256)
                continue;

            ReadOnlySpan<char> span = fullSpan.Slice(cleanStart, cleanLen);

            if (SystemAccountsHelper.ContainsShellVariableExpansion(span) ||
                SystemAccountsHelper.ContainsAnsiEscapeSequence(span))
            {
                continue;
            }

            if (IsFileSystemOrUrlNoise(input, cleanStart, cleanEnd, span, base64Threshold))
                continue;

            if (context.IsInsideSafeAllowlistedUrl(cleanStart, cleanEnd))
                continue;

            // Профиль 1: Hex-строки (^[0-9a-fA-F]{24,}$)
            if (cleanLen >= 24 && IsPureHex(span))
            {
                double h = UrlSafetyHelper.ComputeAsciiEntropy(span);
                if (h >= hexThreshold)
                {
                    string cleanValue = input.Substring(cleanStart, cleanLen);
                    if (!context.ShouldSkipValue(cleanValue))
                    {
                        results.Add(new SecretMatch(
                            cleanStart,
                            cleanLen,
                            cleanValue,
                            SecretCategory.Hash,
                            MatchPriority.Entropy));
                    }
                }

                continue;
            }

            // Профиль 2: Base64 (включая sha256-... с '/' и '+') / Mixed / Парольные токены
            if (MeetsMixedEntropyCriteria(span))
            {
                double h = UrlSafetyHelper.ComputeAsciiEntropy(span);
                if (h >= base64Threshold)
                {
                    string cleanValue = input.Substring(cleanStart, cleanLen);
                    if (!context.ShouldSkipValue(cleanValue))
                    {
                        results.Add(new SecretMatch(
                            cleanStart,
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
        char.IsAsciiLetterOrDigit(c) || AllowedEntropySpecialChars.Contains(c);

    private static bool IsFileSystemOrUrlNoise(
        string input,
        int start,
        int end,
        ReadOnlySpan<char> span,
        double base64Threshold)
    {
        if (start >= 1 && input[start - 1] == '\\')
            return true;

        if (start >= 3 && char.IsAsciiLetter(input[start - 3]) && input[start - 2] == ':' && input[start - 1] is '\\' or '/')
            return true;

        if (end < input.Length && input[end] == '\\')
            return true;

        if (start > 0 && input[start - 1] == '.')
            return true;

        if (end < input.Length && input[end] == '.' && end + 1 < input.Length && char.IsAsciiLetterOrDigit(input[end + 1]))
            return true;

        if (start >= 3 && input[start - 3] == ':' && input[start - 2] == '/' && input[start - 1] == '/')
            return true;

        if (span.Contains('/'))
        {
            if (span[0] == '/' || (start > 0 && input[start - 1] == '/'))
                return true;

            ReadOnlySpan<char> base64Body = ExtractHashDigestBody(span);
            if (!base64Body.IsEmpty)
            {
                return !IsValidPrefixedBase64DigestBody(base64Body);
            }

            if (span.Length < 24 || !IsHighEntropyStandardBase64(span, base64Threshold))
                return true;
        }

        return false;
    }

    private static ReadOnlySpan<char> ExtractHashDigestBody(ReadOnlySpan<char> span)
    {
        for (int i = 0; i < HashDigestPrefixes.Length; i++)
        {
            ReadOnlySpan<char> prefix = HashDigestPrefixes[i].AsSpan();
            if (span.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) && span.Length > prefix.Length)
                return span[prefix.Length..];
        }

        return ReadOnlySpan<char>.Empty;
    }

    private static bool IsValidPrefixedBase64DigestBody(ReadOnlySpan<char> body)
    {
        if (body.Length < 16)
            return false;

        bool hasUpper = false;
        bool hasLower = false;

        for (int i = 0; i < body.Length; i++)
        {
            char c = body[i];
            if (char.IsAsciiLetterUpper(c))
                hasUpper = true;
            else if (char.IsAsciiLetterLower(c))
                hasLower = true;
            else if (!char.IsAsciiDigit(c) && c is not ('+' or '/' or '=' or '_' or '-'))
                return false;
        }

        return hasUpper && hasLower;
    }

    private static bool IsHighEntropyStandardBase64(ReadOnlySpan<char> body, double minEntropy)
    {
        if (body.Length < 16)
            return false;

        bool hasUpper = false;
        bool hasLower = false;
        bool hasDigit = false;

        for (int i = 0; i < body.Length; i++)
        {
            char c = body[i];
            if (char.IsAsciiLetterUpper(c))
                hasUpper = true;
            else if (char.IsAsciiLetterLower(c))
                hasLower = true;
            else if (char.IsAsciiDigit(c))
                hasDigit = true;
            else if (c is not ('+' or '/' or '='))
                return false;
        }

        if (!hasUpper || !hasLower || !hasDigit)
            return false;

        return UrlSafetyHelper.ComputeAsciiEntropy(body) >= minEntropy;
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

    private static bool MeetsMixedEntropyCriteria(ReadOnlySpan<char> span)
    {
        ReadOnlySpan<char> digestBody = ExtractHashDigestBody(span);
        if (!digestBody.IsEmpty)
        {
            return IsValidPrefixedBase64DigestBody(digestBody);
        }

        bool hasLower = false;
        bool hasUpper = false;
        bool hasDigit = false;
        bool hasSpecial = false;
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
            else if (c is not ('_' or '+' or '/' or '='))
                hasSpecial = true;
        }

        bool hasLetter = hasLower || hasUpper;
        if (!hasLetter || (!hasDigit && !hasSpecial))
            return false;

        if (dashCount >= 2 && !hasUpper && !hasSpecial)
            return false;

        return true;
    }
}