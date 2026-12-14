using System.Buffers;
using System.Text.RegularExpressions;
using LLMSanitizer.Core.Detectors.Validators;
using LLMSanitizer.Core.Models;

namespace LLMSanitizer.Core.Detectors;

/// <summary>
/// Слой 1 — Контекстный / Key-Value парсер (Structure-Aware).
/// Маскирует только значения в UCI (OpenWrt), JSON, YAML, INI, .env, HTTP-заголовках,
/// URI-кредах (scheme://user:password@host) и URL query-параметрах (?token=...).
/// </summary>
public sealed class KeyValueDetector : ISecretDetector
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(200);
    private static readonly SearchValues<char> KeyValueSeparators = SearchValues.Create(":=");

    // OpenWrt / UCI: option <key> '<value>' | list <key> '<value>' (также "..." и без кавычек)
    private static readonly Regex UciOptionRegex = new(
        @"^[ \t]*(?:option|list)[ \t]+([A-Za-z0-9_.\-]+)[ \t]+(?:'([^'\r\n]*)'|""([^""\r\n]*)""|([^\s#'""\r\n]+))",
        RegexOptions.Compiled | RegexOptions.Multiline | RegexOptions.CultureInvariant,
        RegexTimeout);

    // HTTP Authorization / Proxy-Authorization
    private static readonly Regex HttpAuthHeaderRegex = new(
        @"(?:^|[\r\n])[ \t]*(?:Proxy-)?Authorization[ \t]*:[ \t]*(?:(Bearer|Basic|Token|ApiKey|Bot)[ \t]+)?([^\r\n""']+)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    // HTTP Cookie / Set-Cookie
    private static readonly Regex HttpCookieHeaderRegex = new(
        @"(?:^|[\r\n])[ \t]*(Set-Cookie|Cookie)[ \t]*:[ \t]*([^\r\n]+)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    // URL query-параметры: ?token=... &api_key=... &sig=...
    private static readonly Regex UrlQueryParamRegex = new(
        @"[?&]([A-Za-z0-9_.\-]+)=([^&#\s""'<>]+)",
        RegexOptions.Compiled | RegexOptions.NonBacktracking | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly HashSet<string> IgnoredBooleanAndTrivialValues = new(StringComparer.OrdinalIgnoreCase)
    {
        "0", "1", "true", "false", "yes", "no", "none", "null", "nil", "undefined",
        "auto", "enabled", "disabled", "on", "off",
        "|", "|-", "|+", ">", ">-", ">+", "[]", "{}", "[", "{"
    };

    private static readonly HashSet<string> NonSecretCookieAttributes = new(StringComparer.OrdinalIgnoreCase)
    {
        "Path", "Domain", "Expires", "Max-Age", "SameSite", "Secure", "HttpOnly", "Priority", "Partitioned"
    };

    private static readonly string[] LlmTokenCounterSubstrings =
    [
        "max_tokens", "min_tokens", "num_tokens", "total_tokens",
        "prompt_tokens", "completion_tokens", "token_count",
        "token_limit", "tokens_per_", "input_tokens", "output_tokens", "cached_tokens"
    ];

    private static readonly string[] ExtraQuerySensitiveExactKeys =
    [
        "sig", "signature", "auth", "key", "jwt", "access_token", "refresh_token", "id_token"
    ];

    public void Detect(DetectionContext context, List<SecretMatch> results)
    {
        if (!context.Options.EnablePasswords)
            return;

        string input = context.Input;
        if (string.IsNullOrEmpty(input))
            return;

        string[] normalizedSensitiveKeys = BuildNormalizedSensitiveKeys(context.Options.SensitiveKeys);
        if (normalizedSensitiveKeys.Length > 0)
        {
            if (input.Contains("option ", StringComparison.Ordinal) ||
                input.Contains("option\t", StringComparison.Ordinal) ||
                input.Contains("list ", StringComparison.Ordinal) ||
                input.Contains("list\t", StringComparison.Ordinal))
            {
                context.CancellationToken.ThrowIfCancellationRequested();
                DetectUciOptions(context, results, normalizedSensitiveKeys);
            }

            context.CancellationToken.ThrowIfCancellationRequested();
            DetectGenericKeyValuesFast(context, results, normalizedSensitiveKeys);
        }

        if (input.Contains("Authorization", StringComparison.OrdinalIgnoreCase) ||
            input.Contains("Cookie", StringComparison.OrdinalIgnoreCase))
        {
            context.CancellationToken.ThrowIfCancellationRequested();
            DetectHttpHeaders(context, results);
        }

        if (input.Contains("://", StringComparison.Ordinal) && input.Contains('@'))
        {
            context.CancellationToken.ThrowIfCancellationRequested();
            DetectUriCredentialsFast(context, results);
        }

        if ((input.Contains('?') || input.Contains('&')) && input.Contains('='))
        {
            context.CancellationToken.ThrowIfCancellationRequested();
            DetectUrlQueryParameters(context, results, normalizedSensitiveKeys);
        }
    }

    private static void DetectUciOptions(
        DetectionContext context,
        List<SecretMatch> results,
        string[] sensitiveKeys)
    {
        try
        {
            foreach (Match m in UciOptionRegex.Matches(context.Input))
            {
                string key = m.Groups[1].Value;
                if (!IsSensitiveKeySpan(key.AsSpan(), sensitiveKeys, out string? matchedKey))
                    continue;

                Group valGroup = m.Groups[2].Success
                    ? m.Groups[2]
                    : (m.Groups[3].Success ? m.Groups[3] : m.Groups[4]);

                TryAddKeyValueSecret(context, results, matchedKey!, valGroup.Index, valGroup.Length, valGroup.Value);
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }
    }

    /// <summary>
    /// Однопроходный SIMD-парсер пар «ключ : значение» и «ключ = значение» без Regex backtracking и лишних аллокаций.
    /// </summary>
    private static void DetectGenericKeyValuesFast(
        DetectionContext context,
        List<SecretMatch> results,
        string[] normalizedSensitiveKeys)
    {
        string input = context.Input;
        ReadOnlySpan<char> fullSpan = input.AsSpan();
        int totalLen = fullSpan.Length;
        int searchPos = 0;

        while (searchPos < totalLen)
        {
            int relIdx = fullSpan[searchPos..].IndexOfAny(KeyValueSeparators);
            if (relIdx < 0)
                break;

            int sepIdx = searchPos + relIdx;
            char separator = fullSpan[sepIdx];
            searchPos = sepIdx + 1;

            // 1. Двигаемся влево от ':' или '=', пропуская пробелы и табы
            int keyRight = sepIdx - 1;
            while (keyRight >= 0 && fullSpan[keyRight] is ' ' or '\t')
                keyRight--;

            if (keyRight < 1)
                continue;

            bool isQuotedKey = false;
            char keyQuoteChar = '\0';
            if (fullSpan[keyRight] is '"' or '\'')
            {
                isQuotedKey = true;
                keyQuoteChar = fullSpan[keyRight];
                keyRight--;
            }

            int keyEnd = keyRight + 1;
            int keyStart = keyEnd;
            bool hasLetter = false;

            while (keyStart > 0 && IsKeyChar(fullSpan[keyStart - 1]))
            {
                keyStart--;
                if (char.IsAsciiLetter(fullSpan[keyStart]))
                    hasLetter = true;
            }

            int keyLen = keyEnd - keyStart;
            // Быстрый отсев таймстемпов 14:32:10 и числовых индексов (нет букв или слишком короткий ключ)
            if (!hasLetter || keyLen is < 3 or > 128)
                continue;

            if (isQuotedKey)
            {
                if (keyStart == 0 || fullSpan[keyStart - 1] != keyQuoteChar)
                    continue;
            }
            else
            {
                // Некавычечный ключ не должен начинаться сразу после '?', '&', '/' (URL query и пути)
                if (keyStart > 0 && IsUnquotedKeyPrecedingDisallowed(fullSpan[keyStart - 1]))
                    continue;
            }

            ReadOnlySpan<char> rawKeySpan = fullSpan.Slice(keyStart, keyLen);
            if (!IsSensitiveKeySpan(rawKeySpan, normalizedSensitiveKeys, out string? normalizedKey))
                continue;

            // 2. Читаем значение справа от ':' или '=', пропуская горизонтальные пробелы и табы
            int valPos = sepIdx + 1;
            while (valPos < totalLen && fullSpan[valPos] is ' ' or '\t')
                valPos++;

            if (valPos >= totalLen || fullSpan[valPos] is '\r' or '\n')
                continue;

            char firstValChar = fullSpan[valPos];
            int valStart;
            int valEnd;

            if (firstValChar == '"')
            {
                valStart = valPos + 1;
                int p = valStart;
                bool closed = false;
                while (p < totalLen)
                {
                    char c = fullSpan[p];
                    if (c is '\r' or '\n')
                        break;
                    if (c == '\\')
                    {
                        p += 2;
                        continue;
                    }
                    if (c == '"')
                    {
                        closed = true;
                        break;
                    }
                    p++;
                }

                if (!closed)
                    continue;

                valEnd = p;
                searchPos = p + 1;
            }
            else if (firstValChar == '\'')
            {
                valStart = valPos + 1;
                int p = valStart;
                bool closed = false;
                while (p < totalLen)
                {
                    char c = fullSpan[p];
                    if (c is '\r' or '\n')
                        break;
                    if (c == '\'')
                    {
                        closed = true;
                        break;
                    }
                    p++;
                }

                if (!closed)
                    continue;

                valEnd = p;
                searchPos = p + 1;
            }
            else
            {
                // Не ловим схему URI вида "secret_scheme://..."
                if (valPos + 1 < totalLen &&
                    ((firstValChar == '/' && fullSpan[valPos + 1] == '/') ||
                     (firstValChar == '\\' && fullSpan[valPos + 1] == '\\')))
                {
                    continue;
                }

                valStart = valPos;
                int p = valStart;
                while (p < totalLen && !IsUnquotedValueTerminator(fullSpan[p]))
                    p++;

                valEnd = p;

                // Если это HTTP-заголовок "Cookie: name=val; ..." или "Set-Cookie: name=val; ...",
                // уступаем его специализированному парсеру HTTP-кук (чтобы сохранить имена кук и флаги)
                if (!isQuotedKey && separator == ':' &&
                    (rawKeySpan.Equals("Cookie", StringComparison.OrdinalIgnoreCase) ||
                     rawKeySpan.Equals("Set-Cookie", StringComparison.OrdinalIgnoreCase)) &&
                    fullSpan.Slice(valStart, valEnd - valStart).Contains('='))
                {
                    continue;
                }
            }

            int valLen = valEnd - valStart;
            if (valLen <= 0)
                continue;

            string rawValue = input.Substring(valStart, valLen);
            TryAddKeyValueSecret(context, results, normalizedKey!, valStart, valLen, rawValue);
        }
    }

    private static bool IsKeyChar(char c) =>
        char.IsAsciiLetterOrDigit(c) || c is '_' or '.' or '-';

    private static bool IsUnquotedKeyPrecedingDisallowed(char prev) =>
        char.IsAsciiLetterOrDigit(prev) || prev is '_' or '.' or '/' or '?' or '&';

    private static bool IsUnquotedValueTerminator(char c) =>
        char.IsWhiteSpace(c) || c is '"' or '\'' or '#' or ';' or ',' or '}' or ']';

    private static void DetectHttpHeaders(DetectionContext context, List<SecretMatch> results)
    {
        try
        {
            foreach (Match m in HttpAuthHeaderRegex.Matches(context.Input))
            {
                string scheme = m.Groups[1].Success ? m.Groups[1].Value : string.Empty;
                Group valGroup = m.Groups[2];

                (int start, int length, string trimmed) = TrimValueSpan(valGroup.Index, valGroup.Value);
                if (length <= 0 || ShouldIgnoreKeyValue(trimmed))
                    continue;

                if (context.ShouldSkipValue(trimmed))
                    continue;

                SecretCategory category = scheme.Equals("Basic", StringComparison.OrdinalIgnoreCase)
                    ? SecretCategory.Password
                    : SecretCategory.Token;

                results.Add(new SecretMatch(start, length, trimmed, category, MatchPriority.KeyValueContext));
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }

        try
        {
            foreach (Match m in HttpCookieHeaderRegex.Matches(context.Input))
            {
                Group lineGroup = m.Groups[2];
                ParseCookieHeaderValues(context, results, lineGroup.Index, lineGroup.Value);
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }
    }

    private static void ParseCookieHeaderValues(
        DetectionContext context,
        List<SecretMatch> results,
        int baseOffset,
        string cookieLine)
    {
        if (!cookieLine.Contains('='))
        {
            (int start, int len, string trimmed) = TrimValueSpan(baseOffset, cookieLine);
            if (len > 0 && !ShouldIgnoreKeyValue(trimmed) && !context.ShouldSkipValue(trimmed))
                results.Add(new SecretMatch(start, len, trimmed, SecretCategory.Password, MatchPriority.KeyValueContext));
            return;
        }

        int pos = 0;
        while (pos < cookieLine.Length)
        {
            int semi = cookieLine.IndexOf(';', pos);
            int partEnd = semi >= 0 ? semi : cookieLine.Length;
            int eq = cookieLine.IndexOf('=', pos, partEnd - pos);

            if (eq > pos)
            {
                string cookieName = cookieLine[pos..eq].Trim();
                if (!NonSecretCookieAttributes.Contains(cookieName))
                {
                    int valStartInLine = eq + 1;
                    string rawVal = cookieLine[valStartInLine..partEnd];
                    (int start, int len, string trimmed) = TrimQuotesAndSpaces(baseOffset + valStartInLine, rawVal);

                    if (len > 0 && !ShouldIgnoreKeyValue(trimmed) && !context.ShouldSkipValue(trimmed))
                    {
                        results.Add(new SecretMatch(
                            start,
                            len,
                            trimmed,
                            SecretCategory.Token,
                            MatchPriority.KeyValueContext));
                    }
                }
            }

            pos = semi >= 0 ? semi + 1 : cookieLine.Length;
        }
    }

    /// <summary>
    /// Быстрый поиск кредов scheme://user:password@host по индексу "://" без Regex DFA по всему тексту.
    /// </summary>
    private static void DetectUriCredentialsFast(DetectionContext context, List<SecretMatch> results)
    {
        string input = context.Input;
        int totalLen = input.Length;
        int searchFrom = 0;

        while (searchFrom < totalLen)
        {
            int schemeSep = input.IndexOf("://", searchFrom, StringComparison.Ordinal);
            if (schemeSep < 0)
                break;

            searchFrom = schemeSep + 3;

            // Проверяем наличие валидной схемы слева от "://"
            int schemeStart = schemeSep;
            while (schemeStart > 0 && IsSchemeChar(input[schemeStart - 1]))
                schemeStart--;

            if (schemeStart == schemeSep || !char.IsAsciiLetter(input[schemeStart]))
                continue;

            int authorityStart = schemeSep + 3;
            int authorityEnd = authorityStart;
            int colonInCreds = -1;
            int atInAuthority = -1;

            while (authorityEnd < totalLen && !IsAuthorityTerminator(input[authorityEnd]))
            {
                char c = input[authorityEnd];
                if (c == ':' && atInAuthority < 0 && colonInCreds < 0)
                    colonInCreds = authorityEnd;
                else if (c == '@')
                    atInAuthority = authorityEnd;

                authorityEnd++;
            }

            if (atInAuthority <= authorityStart || colonInCreds <= authorityStart || colonInCreds >= atInAuthority - 1)
                continue;

            // После '@' должен начинаться хост
            if (atInAuthority + 1 >= totalLen)
                continue;

            char hostChar = input[atInAuthority + 1];
            if (!char.IsAsciiLetterOrDigit(hostChar) && hostChar != '[')
                continue;

            int credLen = atInAuthority - authorityStart;
            string credValue = input.Substring(authorityStart, credLen);
            if (!context.ShouldSkipValue(credValue))
            {
                results.Add(new SecretMatch(
                    authorityStart,
                    credLen,
                    credValue,
                    SecretCategory.Password,
                    MatchPriority.KeyValueContext));
            }

            searchFrom = atInAuthority + 1;
        }
    }

    private static bool IsSchemeChar(char c) =>
        char.IsAsciiLetterOrDigit(c) || c is '+' or '-' or '.';

    private static bool IsAuthorityTerminator(char c) =>
        char.IsWhiteSpace(c) || c is '/' or '?' or '#' or '"' or '\'' or '<' or '>';

    private static void DetectUrlQueryParameters(
        DetectionContext context,
        List<SecretMatch> results,
        string[] sensitiveKeys)
    {
        try
        {
            foreach (Match m in UrlQueryParamRegex.Matches(context.Input))
            {
                string key = m.Groups[1].Value;
                bool isSensitive = IsSensitiveKeySpan(key.AsSpan(), sensitiveKeys, out string? normalizedKey);

                if (!isSensitive)
                {
                    string candidateNorm = NormalizeKeyName(key);
                    foreach (string extra in ExtraQuerySensitiveExactKeys)
                    {
                        if (candidateNorm.Equals(extra, StringComparison.OrdinalIgnoreCase))
                        {
                            isSensitive = true;
                            normalizedKey = candidateNorm;
                            break;
                        }
                    }
                }

                if (!isSensitive)
                    continue;

                Group valGroup = m.Groups[2];
                TryAddKeyValueSecret(context, results, normalizedKey!, valGroup.Index, valGroup.Length, valGroup.Value);
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }
    }

    private static void TryAddKeyValueSecret(
        DetectionContext context,
        List<SecretMatch> results,
        string normalizedKey,
        int rawStart,
        int rawLength,
        string rawValue)
    {
        if (rawLength <= 0 || string.IsNullOrWhiteSpace(rawValue))
            return;

        if (ShouldIgnoreKeyValue(rawValue))
            return;

        if (normalizedKey.Equals("pwd", StringComparison.OrdinalIgnoreCase) && LooksLikeFileSystemPath(rawValue))
            return;

        if (normalizedKey.Contains("token", StringComparison.OrdinalIgnoreCase) &&
            !normalizedKey.Contains("pass", StringComparison.OrdinalIgnoreCase) &&
            IsSmallInteger(rawValue))
        {
            return;
        }

        // Если значение является URI со встроенными user:password@host кредами (например postgres://user:pass@host:5432/db),
        // уступаем его детектору URI-кредов и детектору сети/доменов, чтобы сохранить схему, порт и имя БД
        if (IsUriWithEmbeddedCredentials(rawValue))
            return;

        if (context.ShouldSkipValue(rawValue))
            return;

        if (UrlSafetyHelper.IsSafeAllowlistedUrl(rawValue, context.Allowlist))
            return;

        if (context.IsInsideSafeAllowlistedUrl(rawStart, rawStart + rawLength))
            return;

        SecretCategory category = ClassifyKeyValueCategory(normalizedKey, rawValue);
        results.Add(new SecretMatch(rawStart, rawLength, rawValue, category, MatchPriority.KeyValueContext));
    }

    private static bool IsUriWithEmbeddedCredentials(string value)
    {
        int schemeIdx = value.IndexOf("://", StringComparison.Ordinal);
        if (schemeIdx <= 0)
            return false;

        int afterScheme = schemeIdx + 3;
        int slashIdx = value.IndexOf('/', afterScheme);
        int endAuth = slashIdx >= 0 ? slashIdx : value.Length;
        int atIdx = value.IndexOf('@', afterScheme, endAuth - afterScheme);
        if (atIdx <= afterScheme)
            return false;

        int colonIdx = value.IndexOf(':', afterScheme, atIdx - afterScheme);
        return colonIdx > afterScheme && colonIdx < atIdx - 1;
    }

    private static SecretCategory ClassifyKeyValueCategory(string normalizedKey, string value)
    {
        if (value.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
            value.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            return SecretCategory.SecretUrl;
        }

        if (normalizedKey.Contains("token", StringComparison.OrdinalIgnoreCase) ||
            normalizedKey.Contains("api_key", StringComparison.OrdinalIgnoreCase) ||
            normalizedKey.Contains("apikey", StringComparison.OrdinalIgnoreCase) ||
            normalizedKey.Contains("access_key", StringComparison.OrdinalIgnoreCase) ||
            normalizedKey.Contains("private_key", StringComparison.OrdinalIgnoreCase) ||
            normalizedKey.Contains("auth_key", StringComparison.OrdinalIgnoreCase) ||
            normalizedKey.Contains("session_id", StringComparison.OrdinalIgnoreCase) ||
            normalizedKey.Equals("sig", StringComparison.OrdinalIgnoreCase) ||
            normalizedKey.Equals("signature", StringComparison.OrdinalIgnoreCase) ||
            normalizedKey.Equals("jwt", StringComparison.OrdinalIgnoreCase))
        {
            return SecretCategory.Token;
        }

        return SecretCategory.Password;
    }

    private static string[] BuildNormalizedSensitiveKeys(IReadOnlyList<string> keys)
    {
        var list = new List<string>(keys.Count);
        foreach (string k in keys)
        {
            if (!string.IsNullOrWhiteSpace(k))
            {
                string norm = NormalizeKeyName(k);
                if (norm.Length > 0)
                    list.Add(norm);
            }
        }

        return list.ToArray();
    }

    private static string NormalizeKeyName(string key) =>
        key.Trim().TrimStart('-').Replace('-', '_').Replace('.', '_');

    /// <summary>
    /// Проверяет чувствительность ключа без аллокаций в куче (с использованием stackalloc).
    /// </summary>
    private static bool IsSensitiveKeySpan(
        ReadOnlySpan<char> rawKey,
        string[] normalizedSensitiveKeys,
        out string? normalizedKeyString)
    {
        normalizedKeyString = null;
        ReadOnlySpan<char> trimmed = rawKey.Trim().TrimStart('-');
        if (trimmed.IsEmpty || trimmed.Length > 128)
            return false;

        Span<char> normBuf = stackalloc char[trimmed.Length];
        for (int i = 0; i < trimmed.Length; i++)
        {
            char c = trimmed[i];
            normBuf[i] = c is '-' or '.' ? '_' : char.ToLowerInvariant(c);
        }

        ReadOnlySpan<char> normSpan = normBuf;

        if (normSpan.Equals("oldpwd", StringComparison.Ordinal))
            return false;

        string? matched = null;
        for (int i = 0; i < normalizedSensitiveKeys.Length; i++)
        {
            if (normSpan.IndexOf(normalizedSensitiveKeys[i].AsSpan(), StringComparison.OrdinalIgnoreCase) >= 0)
            {
                matched = normalizedSensitiveKeys[i];
                break;
            }
        }

        if (matched is null)
            return false;

        for (int i = 0; i < LlmTokenCounterSubstrings.Length; i++)
        {
            if (normSpan.IndexOf(LlmTokenCounterSubstrings[i].AsSpan(), StringComparison.Ordinal) >= 0)
                return false;
        }

        normalizedKeyString = normSpan.ToString();
        return true;
    }

    private static bool ShouldIgnoreKeyValue(string value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return true;

        if (value is "''" or "\"\"")
            return true;

        return IgnoredBooleanAndTrivialValues.Contains(value.Trim());
    }

    private static bool LooksLikeFileSystemPath(string value) =>
        value.StartsWith('/') ||
        (value.Length >= 3 && char.IsAsciiLetter(value[0]) && value[1] == ':' && value[2] is '\\' or '/');

    private static bool IsSmallInteger(string value)
    {
        if (value.Length is 0 or > 6)
            return false;

        foreach (char c in value)
        {
            if (!char.IsAsciiDigit(c))
                return false;
        }

        return true;
    }

    private static (int Start, int Length, string Trimmed) TrimValueSpan(int baseIndex, string raw)
    {
        int left = 0;
        int right = raw.Length;

        while (left < right && char.IsWhiteSpace(raw[left]))
            left++;

        while (right > left && (char.IsWhiteSpace(raw[right - 1]) || raw[right - 1] is ',' or ';'))
            right--;

        int len = right - left;
        return len <= 0 ? (baseIndex, 0, string.Empty) : (baseIndex + left, len, raw.Substring(left, len));
    }

    private static (int Start, int Length, string Trimmed) TrimQuotesAndSpaces(int baseIndex, string raw)
    {
        int left = 0;
        int right = raw.Length;

        while (left < right && char.IsWhiteSpace(raw[left]))
            left++;

        while (right > left && char.IsWhiteSpace(raw[right - 1]))
            right--;

        if (right - left >= 2 &&
            ((raw[left] == '"' && raw[right - 1] == '"') ||
             (raw[left] == '\'' && raw[right - 1] == '\'')))
        {
            left++;
            right--;
        }

        int len = right - left;
        return len <= 0 ? (baseIndex, 0, string.Empty) : (baseIndex + left, len, raw.Substring(left, len));
    }
}