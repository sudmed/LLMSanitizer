using System.Buffers;
using System.Text.RegularExpressions;
using LLMSanitizer.Core.Detectors.Validators;
using LLMSanitizer.Core.Models;

namespace LLMSanitizer.Core.Detectors;

/// <summary>
/// Слой 1 — Контекстный / Key-Value парсер (Structure-Aware) и детектор учётных связок:
/// - UCI (OpenWrt), JSON, YAML, INI, .env, inline CLI/MikroTik (user=..., pre-shared-key=...),
///   словарный/хэш-синтаксис (gitlab_rails['db_password'] = '...', PHP/Python/JS).
/// - HTTP-заголовки, URI-креды (включая прокси-ссылки VLESS / Hysteria2 / Trojan / SS / TUIC scheme://userinfo@host:port?query).
/// - Защита от Nginx proxy_cookie_flags, shell-переменных ${VAR}/$CI_JOB_TOKEN, ANSI escape, Java Class@hex / toString() и стектрейсов.
/// </summary>
public sealed class KeyValueDetector : ISecretDetector
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(200);
    private static readonly SearchValues<char> KeyValueSeparators = SearchValues.Create(":=");
    private static readonly SearchValues<char> DisallowedLabelChars = SearchValues.Create("@/\\\"'(){}[];~");

    private static readonly SearchValues<char> TruePasswordSpecialChars =
        SearchValues.Create("!@#$%^&*(){}[]|<>?~");

    private static readonly SearchValues<char> LoginPairSpecialChars =
        SearchValues.Create("!@#$%^&*_-+=[]{}|;:<>,.?/~()");

    private static readonly Regex RussianKeyWordRegex = new(
        @"(?<![А-Яа-яЁё])[Кк][Лл][Юю][Чч](?:[ИиАаУуЕеОоМм]|[Ее][Йй]|[Аа][Мм]|[Аа][Мм][Ии]|[Аа][Хх])?(?![А-Яа-яЁё])",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex PinWordRegex = new(
        @"(?<![A-Za-zА-Яа-яЁё])(?:[Пп][Ии][Нн]|[Pp][Ii][Nn])(?![A-Za-zА-Яа-яЁё])",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex FioWordRegex = new(
        @"(?<![А-Яа-яЁё])(?:[Фф][Ии][Оо]|[Фф]\.?\s*[Ии]\.?\s*[Оо]\.?)(?![А-Яа-яЁё])",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex IsoTimestampStartRegex = new(
        @"^\d{4}-\d{2}-\d{2}[Tt]",
        RegexOptions.Compiled | RegexOptions.NonBacktracking | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex StandardConfigAttributeRegex = new(
        @"^[A-Za-z][A-Za-z0-9_\-]*=[A-Za-z0-9._\-]+$",
        RegexOptions.Compiled | RegexOptions.NonBacktracking | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex PureEmailTokenRegex = new(
        @"^[A-Za-z0-9._%+\-]+@(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}$",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex JavaObjectHashRegex = new(
        @"^[A-Za-z_$][A-Za-z0-9_.$]*@[0-9A-Fa-f]{4,16}$",
        RegexOptions.Compiled | RegexOptions.NonBacktracking | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex PortWithQueryOrPathRegex = new(
        @"^\d{1,5}[/?#]",
        RegexOptions.Compiled | RegexOptions.NonBacktracking | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex UciOptionRegex = new(
        @"^[ \t]*(?:option|list)[ \t]+([A-Za-z0-9_.\-]+)[ \t]+(?:'([^'\r\n]*)'|""([^""\r\n]*)""|([^\s#'""\r\n]+))",
        RegexOptions.Compiled | RegexOptions.Multiline | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex HttpAuthHeaderRegex = new(
        @"(?:^|[\r\n])[ \t]*(?:Proxy-)?Authorization[ \t]*:[ \t]*(?:(Bearer|Basic|Token|ApiKey|Bot)[ \t]+)?([^\r\n""']+)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex HttpCookieHeaderRegex = new(
        @"(?:^|[\r\n])[ \t]*(Set-Cookie|Cookie)[ \t]*:[ \t]*([^\r\n]+)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex UrlQueryParamRegex = new(
        @"[?&]([A-Za-z0-9_.\-]+)=([^&#\s""'<>]+)",
        RegexOptions.Compiled | RegexOptions.NonBacktracking | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly string[] SourceCodeFileExtensions =
    [
        ".java", ".cs", ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
        ".go", ".rb", ".php", ".cpp", ".cc", ".cxx", ".c", ".h", ".hpp",
        ".kt", ".kts", ".scala", ".rs", ".xaml", ".vue", ".swift", ".lua"
    ];

    private static readonly string[] PublicHashPrefixes =
    [
        "sha256-", "sha384-", "sha512-", "sha1-", "md5-"
    ];

    private static readonly HashSet<string> ExactCookieKeyNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "cookie", "set_cookie", "session_cookie", "auth_cookie"
    };

    private static readonly HashSet<string> ExactInlinePasswordKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "pass", "psk", "pre_shared_key", "wpa_pre_shared_key", "wpa2_pre_shared_key"
    };

    private static readonly HashSet<string> ExactInlineUserKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "user", "username", "login"
    };

    private static readonly HashSet<string> SshLikeSchemes = new(StringComparer.OrdinalIgnoreCase)
    {
        "ssh", "sftp", "scp", "git"
    };

    private static readonly HashSet<string> IgnoredBooleanAndTrivialValues = new(StringComparer.OrdinalIgnoreCase)
    {
        "0", "1", "true", "false", "yes", "no", "none", "null", "nil", "undefined",
        "auto", "enabled", "disabled", "on", "off", "да", "нет",
        "|", "|-", "|+", ">", ">-", ">+", "[]", "{}", "[", "{"
    };

    private static readonly HashSet<string> NonSecretCookieAttributes = new(StringComparer.OrdinalIgnoreCase)
    {
        "Path", "Domain", "Expires", "Max-Age", "SameSite", "Secure", "HttpOnly", "Priority", "Partitioned"
    };

    private static readonly HashSet<string> KnownUrlSchemes = new(StringComparer.OrdinalIgnoreCase)
    {
        "http", "https", "ftp", "ftps", "sftp", "ssh", "git", "mailto", "urn",
        "tel", "data", "file", "ws", "wss", "tcp", "udp", "ldap", "ldaps",
        "redis", "rediss", "postgres", "postgresql", "mysql", "mongodb", "amqp", "amqps",
        "vless", "vmess", "trojan", "ss", "ssr", "hysteria", "hysteria2", "hy2", "tuic", "socks", "socks5", "socks5h"
    };

    private static readonly string[] LlmTokenCounterSubstrings =
    [
        "max_tokens", "min_tokens", "num_tokens", "total_tokens",
        "prompt_tokens", "completion_tokens", "token_count",
        "token_limit", "tokens_per_", "input_tokens", "output_tokens", "cached_tokens"
    ];

    private static readonly string[] NonSecretUserMetricSubstrings =
    [
        "timeout", "attempt", "count", "limit", "retr", "port", "delay", "interval", "url", "path", "page", "agent"
    ];

    private static readonly string[] ExtraQuerySensitiveExactKeys =
    [
        "sig", "signature", "auth", "key", "jwt", "access_token", "refresh_token", "id_token"
    ];

    private static readonly string[] MultilingualSecretSubstrings =
    [
        "парол", "токен", "секрет", "пин-код", "пин код", "pin-код", "pin код", "pin-code", "pincode",
        "код доступа", "код активации", "сертификат", "отпечаток", "thumbprint", "fingerprint",
        "serial number", "serial_number", "серийный номер", "software id", "software_id",
        "pre-shared-key", "pre_shared_key", "activation key", "access code",
        "api key", "private key", "secret key", "access key", "client secret"
    ];

    private static readonly string[] MultilingualUserPiiSubstrings =
    [
        "логин", "владелец", "пользователь", "учетк", "учётк", "сотрудник",
        "login", "username", "owner"
    ];

    public void Detect(DetectionContext context, List<SecretMatch> results)
    {
        bool enablePasswords = context.Options.EnablePasswords;
        bool enablePii = context.Options.EnablePii;

        if (!enablePasswords && !enablePii)
            return;

        string input = context.Input;
        if (string.IsNullOrEmpty(input))
            return;

        // Однократная SIMD-проверка наличия "${" во всём документе (экономит сотни тысяч сканов назад на логах без ${...})
        bool hasShellBraces = input.Contains("${", StringComparison.Ordinal);
        string[] normalizedSensitiveKeys = BuildNormalizedSensitiveKeys(context.Options.SensitiveKeys);

        if (enablePasswords && normalizedSensitiveKeys.Length > 0)
        {
            if (input.Contains("option ", StringComparison.Ordinal) ||
                input.Contains("option\t", StringComparison.Ordinal) ||
                input.Contains("list ", StringComparison.Ordinal) ||
                input.Contains("list\t", StringComparison.Ordinal))
            {
                context.CancellationToken.ThrowIfCancellationRequested();
                DetectUciOptions(context, results, normalizedSensitiveKeys);
            }
        }

        if (enablePasswords || enablePii)
        {
            context.CancellationToken.ThrowIfCancellationRequested();
            DetectGenericKeyValuesFast(context, results, normalizedSensitiveKeys, hasShellBraces);
        }

        if (input.Contains(':') || input.Contains('='))
        {
            context.CancellationToken.ThrowIfCancellationRequested();
            DetectLineBasedLabelsAndLoginPairs(context, results, normalizedSensitiveKeys, hasShellBraces);
        }

        if (enablePasswords)
        {
            if (input.Contains('@') && input.Contains(':'))
            {
                context.CancellationToken.ThrowIfCancellationRequested();
                DetectEmailPasswordPairs(context, results);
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

            context.CancellationToken.ThrowIfCancellationRequested();
            DetectStandaloneComplexPasswords(context, results, hasShellBraces);
        }
    }

    // ==================== ЗАЩИТА ОТ СТЕКТРЕЙСОВ И НОМЕРОВ СТРОК ИСХОДНИКОВ ====================

    private static bool IsStackTraceLine(ReadOnlySpan<char> trimmedLeftLine)
    {
        if (trimmedLeftLine.Length >= 4 &&
            trimmedLeftLine[0] == 'a' &&
            trimmedLeftLine[1] == 't' &&
            trimmedLeftLine[2] is ' ' or '\t')
        {
            return true;
        }

        if (trimmedLeftLine.StartsWith("File \"", StringComparison.Ordinal))
            return true;

        if (trimmedLeftLine.StartsWith("Caused by:", StringComparison.Ordinal))
            return true;

        return false;
    }

    private static bool IsOffsetOnStackTraceLine(ReadOnlySpan<char> fullSpan, int offset)
    {
        int lineStart = offset;
        while (lineStart > 0 && fullSpan[lineStart - 1] is not ('\r' or '\n'))
            lineStart--;

        while (lineStart < fullSpan.Length && fullSpan[lineStart] is ' ' or '\t')
            lineStart++;

        return IsStackTraceLine(fullSpan[lineStart..]);
    }

    private static bool HasTildeBeforeOffsetOnLine(ReadOnlySpan<char> fullSpan, int offset)
    {
        for (int i = offset - 1; i >= 0; i--)
        {
            char c = fullSpan[i];
            if (c is '\r' or '\n')
                return false;
            if (c == '~')
                return true;
        }

        return false;
    }

    private static bool EndsWithSourceCodeExtension(ReadOnlySpan<char> keySpan)
    {
        for (int i = 0; i < SourceCodeFileExtensions.Length; i++)
        {
            if (keySpan.EndsWith(SourceCodeFileExtensions[i].AsSpan(), StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    private static bool ExceedsMaxDotsOrHasArrow(ReadOnlySpan<char> keySpan)
    {
        int dotCount = 0;
        for (int i = 0; i < keySpan.Length; i++)
        {
            char c = keySpan[i];
            if (c == '.')
            {
                dotCount++;
                if (dotCount > 2)
                    return true;
            }
            else if (c == '>' && i > 0 && keySpan[i - 1] is '-' or '=')
            {
                return true;
            }
        }

        return false;
    }

    private static bool EndsWithUnmatchedClosingParen(ReadOnlySpan<char> valueSpan)
    {
        if (valueSpan.IsEmpty || valueSpan[^1] != ')')
            return false;

        int balance = 0;
        for (int i = 0; i < valueSpan.Length; i++)
        {
            if (valueSpan[i] == '(')
                balance++;
            else if (valueSpan[i] == ')')
                balance--;
        }

        return balance < 0;
    }

    private static bool MeetsMinimumValueLength(string normalizedOrRawKey, SecretCategory category, int valueLength)
    {
        if (category == SecretCategory.User)
            return valueLength >= 2;

        if (category is SecretCategory.Token or SecretCategory.SecretUrl)
            return valueLength >= 6;

        if (normalizedOrRawKey.Contains("password", StringComparison.OrdinalIgnoreCase) ||
            normalizedOrRawKey.Contains("passwd", StringComparison.OrdinalIgnoreCase) ||
            normalizedOrRawKey.Contains("pwd", StringComparison.OrdinalIgnoreCase) ||
            normalizedOrRawKey.Equals("pass", StringComparison.OrdinalIgnoreCase) ||
            normalizedOrRawKey.Contains("passphrase", StringComparison.OrdinalIgnoreCase) ||
            normalizedOrRawKey.Contains("shared_key", StringComparison.OrdinalIgnoreCase) ||
            normalizedOrRawKey.Contains("shared-key", StringComparison.OrdinalIgnoreCase) ||
            normalizedOrRawKey.Equals("psk", StringComparison.OrdinalIgnoreCase) ||
            normalizedOrRawKey.Contains("парол", StringComparison.OrdinalIgnoreCase) ||
            normalizedOrRawKey.Contains("пин", StringComparison.OrdinalIgnoreCase) ||
            normalizedOrRawKey.Contains("pin", StringComparison.OrdinalIgnoreCase))
        {
            return valueLength >= 4;
        }

        if (normalizedOrRawKey.Contains("secret", StringComparison.OrdinalIgnoreCase) ||
            normalizedOrRawKey.Contains("секрет", StringComparison.OrdinalIgnoreCase) ||
            normalizedOrRawKey.Contains("сертификат", StringComparison.OrdinalIgnoreCase) ||
            normalizedOrRawKey.Contains("ключ", StringComparison.OrdinalIgnoreCase) ||
            normalizedOrRawKey.Contains("токен", StringComparison.OrdinalIgnoreCase) ||
            normalizedOrRawKey.Contains("token", StringComparison.OrdinalIgnoreCase) ||
            normalizedOrRawKey.Contains("key", StringComparison.OrdinalIgnoreCase) ||
            normalizedOrRawKey.Contains("url", StringComparison.OrdinalIgnoreCase) ||
            normalizedOrRawKey.Contains("serial", StringComparison.OrdinalIgnoreCase) ||
            normalizedOrRawKey.Contains("software", StringComparison.OrdinalIgnoreCase))
        {
            return valueLength >= 6;
        }

        return valueLength >= 4;
    }

    // ==================== РУССКИЕ / МНОГОСЛОВНЫЕ МЕТКИ, ROUTEROS КОММЕНТАРИИ И ЛОГИН:ПАРОЛЬ ====================

    private static void DetectLineBasedLabelsAndLoginPairs(
        DetectionContext context,
        List<SecretMatch> results,
        string[] normalizedSensitiveKeys,
        bool hasShellBraces)
    {
        string input = context.Input;
        ReadOnlySpan<char> fullSpan = input.AsSpan();
        int totalLen = fullSpan.Length;
        int lineStart = 0;

        while (lineStart < totalLen)
        {
            int relNl = fullSpan[lineStart..].IndexOf('\n');
            int lineEnd = relNl >= 0 ? lineStart + relNl : totalLen;
            int cleanLineEnd = lineEnd;
            if (cleanLineEnd > lineStart && fullSpan[cleanLineEnd - 1] == '\r')
                cleanLineEnd--;

            ProcessSingleLineForLabelsAndLoginPair(
                context,
                results,
                input,
                fullSpan,
                lineStart,
                cleanLineEnd,
                normalizedSensitiveKeys,
                hasShellBraces);

            lineStart = lineEnd + 1;
        }
    }

    private static void ProcessSingleLineForLabelsAndLoginPair(
        DetectionContext context,
        List<SecretMatch> results,
        string input,
        ReadOnlySpan<char> fullSpan,
        int lineStart,
        int lineEnd,
        string[] normalizedSensitiveKeys,
        bool hasShellBraces)
    {
        int left = lineStart;
        while (left < lineEnd && fullSpan[left] is ' ' or '\t')
            left++;

        int right = lineEnd;
        while (right > left && fullSpan[right - 1] is ' ' or '\t')
            right--;

        int lineLen = right - left;
        if (lineLen < 5)
            return;

        char firstChar = fullSpan[left];
        if (firstChar is '/' or '{' or '}' or '[' or ']' or '<')
            return;

        ReadOnlySpan<char> lineSpan = fullSpan.Slice(left, lineLen);

        if (IsStackTraceLine(lineSpan))
            return;

        if (firstChar != '#' &&
            context.Options.EnablePasswords &&
            TryDetectLineLoginPasswordPair(context, results, input, left, lineSpan))
        {
            return;
        }

        if (char.IsAsciiDigit(firstChar) || firstChar is '"' or '\'')
            return;

        int labelStart = left;
        if (fullSpan[labelStart] == '#')
        {
            while (labelStart < right && fullSpan[labelStart] is '#' or ' ' or '\t')
                labelStart++;
        }
        else if (fullSpan[labelStart] is '-' or '*' or '•' && labelStart + 2 < right && fullSpan[labelStart + 1] is ' ' or '\t')
        {
            labelStart += 2;
            while (labelStart < right && fullSpan[labelStart] is ' ' or '\t')
                labelStart++;
        }

        if (labelStart >= right || char.IsAsciiDigit(fullSpan[labelStart]))
            return;

        ReadOnlySpan<char> trimmedLine = fullSpan.Slice(labelStart, right - labelStart);
        int sepRel = trimmedLine.IndexOfAny(KeyValueSeparators);
        if (sepRel is < 2 or > 60)
            return;

        int sepAbsOffset = labelStart + sepRel;
        if (hasShellBraces && SystemAccountsHelper.IsOffsetInsideShellVariable(fullSpan, sepAbsOffset))
            return;

        char separator = trimmedLine[sepRel];
        ReadOnlySpan<char> rawLabelSpan = trimmedLine[..sepRel].TrimEnd();
        if (rawLabelSpan.Length is < 2 or > 60)
            return;

        if (rawLabelSpan.IndexOfAny(DisallowedLabelChars) >= 0 || ExceedsMaxDotsOrHasArrow(rawLabelSpan))
            return;

        if (separator == ':' && EndsWithSourceCodeExtension(rawLabelSpan))
            return;

        if (rawLabelSpan.StartsWith("option ", StringComparison.Ordinal) ||
            rawLabelSpan.StartsWith("list ", StringComparison.Ordinal) ||
            rawLabelSpan.Equals("Authorization", StringComparison.OrdinalIgnoreCase) ||
            rawLabelSpan.Equals("Proxy-Authorization", StringComparison.OrdinalIgnoreCase) ||
            rawLabelSpan.Equals("Cookie", StringComparison.OrdinalIgnoreCase) ||
            rawLabelSpan.Equals("Set-Cookie", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        if (!TryClassifyMultilingualLabel(context.Options, rawLabelSpan, normalizedSensitiveKeys, out SecretCategory category, out string labelStr))
            return;

        int valStart = sepAbsOffset + 1;
        while (valStart < right && fullSpan[valStart] is ' ' or '\t')
            valStart++;

        if (valStart >= right)
            return;

        if (valStart + 1 < right && fullSpan[valStart] == '/' && fullSpan[valStart + 1] == '/')
            return;

        int valEnd = right;
        bool wasQuotedValue = false;

        if (fullSpan[valStart] is '"' or '\'')
        {
            char q = fullSpan[valStart];
            int p = valStart + 1;
            int closeIdx = -1;
            while (p < right)
            {
                if (q == '"' && fullSpan[p] == '\\')
                {
                    p += 2;
                    continue;
                }
                if (fullSpan[p] == q)
                {
                    closeIdx = p;
                    break;
                }
                p++;
            }

            if (closeIdx < 0)
                return;

            int afterClose = closeIdx + 1;
            while (afterClose < right && fullSpan[afterClose] is ' ' or '\t' or ',' or ';')
                afterClose++;

            if (afterClose < right && fullSpan[afterClose] != '#')
                return;

            valStart++;
            valEnd = closeIdx;
            wasQuotedValue = true;
        }
        else
        {
            for (int p = valStart + 1; p < valEnd; p++)
            {
                if (fullSpan[p] == '#' && fullSpan[p - 1] is ' ' or '\t')
                {
                    valEnd = p;
                    while (valEnd > valStart && fullSpan[valEnd - 1] is ' ' or '\t')
                        valEnd--;
                    break;
                }
            }
        }

        int valLen = valEnd - valStart;
        if (valLen <= 0)
            return;

        ReadOnlySpan<char> valSpan = fullSpan.Slice(valStart, valLen);

        if (SystemAccountsHelper.ContainsShellVariableExpansion(valSpan) ||
            SystemAccountsHelper.ContainsAnsiEscapeSequence(valSpan))
        {
            return;
        }

        if (!wasQuotedValue && EndsWithUnmatchedClosingParen(valSpan))
            return;

        if (!MeetsMinimumValueLength(labelStr, category, valLen))
            return;

        string valText = input.Substring(valStart, valLen);
        if (ShouldIgnoreKeyValue(valText) || context.ShouldSkipValue(valText))
            return;

        if (category == SecretCategory.User && SystemAccountsHelper.IsSystemOrServiceAccount(valText))
            return;

        if (IsUriWithEmbeddedCredentials(valText) || UrlSafetyHelper.IsSafeAllowlistedUrl(valText, context.Allowlist))
            return;

        if (context.IsInsideSafeAllowlistedUrl(valStart, valEnd))
            return;

        if (category != SecretCategory.User &&
            (valText.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
             valText.StartsWith("https://", StringComparison.OrdinalIgnoreCase)))
        {
            category = SecretCategory.SecretUrl;
        }

        results.Add(new SecretMatch(valStart, valLen, valText, category, MatchPriority.KeyValueContext));

        if (category == SecretCategory.User &&
            valLen >= 3 &&
            !valText.Contains(' ') &&
            !valText.Contains('\t') &&
            !valText.Contains('@') &&
            !SystemAccountsHelper.IsSystemOrServiceAccount(valText))
        {
            context.Vault.AddDiscoveredUsername(valText);
        }
    }

    private static bool TryClassifyMultilingualLabel(
        SanitizeOptions options,
        ReadOnlySpan<char> labelSpan,
        string[] normalizedSensitiveKeys,
        out SecretCategory category,
        out string labelStr)
    {
        category = SecretCategory.Password;
        labelStr = string.Empty;

        bool hasLetter = false;
        bool hasNonAsciiOrSpace = false;
        for (int i = 0; i < labelSpan.Length; i++)
        {
            char c = labelSpan[i];
            if (char.IsLetter(c))
                hasLetter = true;
            if (c > 127 || c is ' ' or '\t')
                hasNonAsciiOrSpace = true;
        }

        if (!hasLetter)
            return false;

        labelStr = labelSpan.ToString();

        if (options.EnablePii)
        {
            bool isUserLabel = FioWordRegex.IsMatch(labelStr);
            if (!isUserLabel)
            {
                for (int i = 0; i < MultilingualUserPiiSubstrings.Length; i++)
                {
                    if (labelStr.Contains(MultilingualUserPiiSubstrings[i], StringComparison.OrdinalIgnoreCase))
                    {
                        isUserLabel = true;
                        break;
                    }
                }
            }

            if (isUserLabel && !ContainsNonSecretUserMetric(labelStr))
            {
                category = SecretCategory.User;
                return true;
            }
        }

        if (!options.EnablePasswords)
            return false;

        for (int i = 0; i < LlmTokenCounterSubstrings.Length; i++)
        {
            if (labelStr.Contains(LlmTokenCounterSubstrings[i], StringComparison.OrdinalIgnoreCase))
                return false;
        }

        if (RussianKeyWordRegex.IsMatch(labelStr))
        {
            category = SecretCategory.Token;
            return true;
        }

        if (PinWordRegex.IsMatch(labelStr))
        {
            category = SecretCategory.Password;
            return true;
        }

        for (int i = 0; i < MultilingualSecretSubstrings.Length; i++)
        {
            string sub = MultilingualSecretSubstrings[i];
            if (labelStr.Contains(sub, StringComparison.OrdinalIgnoreCase))
            {
                category = ClassifyMultilingualSecretCategory(labelStr);
                return true;
            }
        }

        if (hasNonAsciiOrSpace)
        {
            string normalized = labelStr.Replace('-', '_').Replace('.', '_').Replace(' ', '_');
            for (int i = 0; i < normalizedSensitiveKeys.Length; i++)
            {
                string sensKey = normalizedSensitiveKeys[i];
                if (ExactCookieKeyNames.Contains(sensKey))
                {
                    if (!normalized.Equals(sensKey, StringComparison.OrdinalIgnoreCase))
                        continue;
                }
                else if (!normalized.Contains(sensKey, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (normalized.Equals("pwd", StringComparison.OrdinalIgnoreCase) ||
                    normalized.Equals("oldpwd", StringComparison.OrdinalIgnoreCase))
                {
                    break;
                }

                category = ClassifyMultilingualSecretCategory(normalized);
                return true;
            }
        }

        return false;
    }

    private static SecretCategory ClassifyMultilingualSecretCategory(string label)
    {
        if (label.Contains("токен", StringComparison.OrdinalIgnoreCase) ||
            label.Contains("сертификат", StringComparison.OrdinalIgnoreCase) ||
            label.Contains("отпечаток", StringComparison.OrdinalIgnoreCase) ||
            label.Contains("ключ", StringComparison.OrdinalIgnoreCase) ||
            label.Contains("thumbprint", StringComparison.OrdinalIgnoreCase) ||
            label.Contains("fingerprint", StringComparison.OrdinalIgnoreCase) ||
            label.Contains("serial", StringComparison.OrdinalIgnoreCase) ||
            label.Contains("серийный", StringComparison.OrdinalIgnoreCase) ||
            label.Contains("software id", StringComparison.OrdinalIgnoreCase) ||
            label.Contains("software_id", StringComparison.OrdinalIgnoreCase) ||
            label.Contains("token", StringComparison.OrdinalIgnoreCase))
        {
            return SecretCategory.Token;
        }

        if (label.Contains("key", StringComparison.OrdinalIgnoreCase) &&
            !label.Contains("shared", StringComparison.OrdinalIgnoreCase))
        {
            return SecretCategory.Token;
        }

        return SecretCategory.Password;
    }

    private static bool ContainsNonSecretUserMetric(string label)
    {
        for (int i = 0; i < NonSecretUserMetricSubstrings.Length; i++)
        {
            if (label.Contains(NonSecretUserMetricSubstrings[i], StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    private static bool TryDetectLineLoginPasswordPair(
        DetectionContext context,
        List<SecretMatch> results,
        string input,
        int lineOffset,
        ReadOnlySpan<char> lineSpan)
    {
        if (lineSpan.IndexOfAny(' ', '\t') >= 0)
            return false;

        if (SystemAccountsHelper.ContainsShellVariableExpansion(lineSpan) ||
            SystemAccountsHelper.ContainsAnsiEscapeSequence(lineSpan))
        {
            return false;
        }

        int colonIdx = lineSpan.IndexOf(':');
        if (colonIdx is < 2 or > 32)
            return false;

        ReadOnlySpan<char> loginSpan = lineSpan[..colonIdx];
        ReadOnlySpan<char> passSpan = lineSpan[(colonIdx + 1)..];

        if (passSpan.Length < 6 || passSpan[0] is '/' or '\\')
            return false;

        if (SystemAccountsHelper.ContainsShellVariableExpansion(passSpan))
            return false;

        if (PortWithQueryOrPathRegex.IsMatch(passSpan))
            return false;

        if (EndsWithSourceCodeExtension(loginSpan) || ExceedsMaxDotsOrHasArrow(loginSpan) || EndsWithUnmatchedClosingParen(passSpan))
            return false;

        bool loginHasLetter = false;
        for (int i = 0; i < loginSpan.Length; i++)
        {
            char c = loginSpan[i];
            if (char.IsAsciiLetter(c))
                loginHasLetter = true;
            else if (!char.IsAsciiDigit(c) && c is not ('.' or '_' or '-'))
                return false;
        }

        if (!loginHasLetter)
            return false;

        string loginText = loginSpan.ToString();
        if (KnownUrlSchemes.Contains(loginText) || IsAllHexAndColons(lineSpan))
            return false;

        if (IsAllAsciiDigits(passSpan) || CountLoginPairCharClasses(passSpan) < 2)
            return false;

        int passOffset = lineOffset + colonIdx + 1;
        string passText = input.Substring(passOffset, passSpan.Length);

        if (!context.ShouldSkipValue(passText))
        {
            results.Add(new SecretMatch(
                passOffset,
                passSpan.Length,
                passText,
                SecretCategory.Password,
                MatchPriority.KeyValueContext));
        }

        if (context.Options.EnablePii &&
            !SystemAccountsHelper.IsSystemOrServiceAccount(loginText) &&
            !context.ShouldSkipValue(loginText))
        {
            results.Add(new SecretMatch(
                lineOffset,
                loginSpan.Length,
                loginText,
                SecretCategory.User,
                MatchPriority.KeyValueContext));

            if (loginText.Length >= 3)
                context.Vault.AddDiscoveredUsername(loginText);
        }

        return true;
    }

    // ==================== СВЯЗКИ EMAIL:ПАРОЛЬ ====================

    private static void DetectEmailPasswordPairs(DetectionContext context, List<SecretMatch> results)
    {
        string input = context.Input;
        ReadOnlySpan<char> fullSpan = input.AsSpan();
        int totalLen = fullSpan.Length;
        int pos = 0;

        while (pos < totalLen)
        {
            int relAt = fullSpan[pos..].IndexOf('@');
            if (relAt < 0)
                break;

            int atIdx = pos + relAt;
            pos = atIdx + 1;

            int localStart = atIdx;
            while (localStart > 0 && IsEmailLocalChar(fullSpan[localStart - 1]))
                localStart--;

            if (localStart == atIdx || (localStart > 0 && fullSpan[localStart - 1] is ':' or '/'))
                continue;

            ReadOnlySpan<char> localSpan = fullSpan.Slice(localStart, atIdx - localStart);

            int domStart = atIdx + 1;
            int domEnd = domStart;
            while (domEnd < totalLen && (char.IsAsciiLetterOrDigit(fullSpan[domEnd]) || fullSpan[domEnd] is '.' or '-'))
                domEnd++;

            if (domEnd - domStart < 4 || domEnd >= totalLen || fullSpan[domEnd] != ':')
                continue;

            ReadOnlySpan<char> domSpan = fullSpan.Slice(domStart, domEnd - domStart);
            if (!DomainDetector.IsValidDomainLabels(domSpan))
                continue;

            int passStart = domEnd + 1;
            if (passStart >= totalLen || char.IsWhiteSpace(fullSpan[passStart]))
                continue;

            if (fullSpan[passStart] is '/' or '~')
                continue;

            int passEnd = passStart;
            while (passEnd < totalLen && !char.IsWhiteSpace(fullSpan[passEnd]))
                passEnd++;

            while (passEnd > passStart && fullSpan[passEnd - 1] is ',' or ';' or '"' or '\'' or '`')
                passEnd--;

            int passLen = passEnd - passStart;
            if (passLen < 4)
                continue;

            ReadOnlySpan<char> passSpan = fullSpan.Slice(passStart, passLen);

            if (IsAllAsciiDigits(passSpan) ||
                PortWithQueryOrPathRegex.IsMatch(passSpan) ||
                EndsWithUnmatchedClosingParen(passSpan) ||
                SystemAccountsHelper.ContainsShellVariableExpansion(passSpan) ||
                SystemAccountsHelper.ContainsAnsiEscapeSequence(passSpan))
            {
                continue;
            }

            if (localSpan.Equals("git", StringComparison.OrdinalIgnoreCase) &&
                passSpan.Contains('/') &&
                passSpan.EndsWith(".git", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            string passValue = input.Substring(passStart, passLen);
            if (!context.ShouldSkipValue(passValue))
            {
                results.Add(new SecretMatch(
                    passStart,
                    passLen,
                    passValue,
                    SecretCategory.Password,
                    MatchPriority.KeyValueContext));
            }

            pos = passEnd;
        }
    }

    private static bool IsEmailLocalChar(char c) =>
        char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '%' or '+' or '-';

    // ==================== ОТДЕЛЬНО СТОЯЩИЕ СЛОЖНЫЕ СЛУЧАЙНЫЕ ПАРОЛИ ====================

    private static void DetectStandaloneComplexPasswords(
        DetectionContext context,
        List<SecretMatch> results,
        bool hasShellBraces)
    {
        string input = context.Input;
        ReadOnlySpan<char> fullSpan = input.AsSpan();
        int totalLen = fullSpan.Length;
        int i = 0;

        while (i < totalLen)
        {
            while (i < totalLen && char.IsWhiteSpace(fullSpan[i]))
                i++;

            if (i >= totalLen)
                break;

            int rawStart = i;
            while (i < totalLen && !char.IsWhiteSpace(fullSpan[i]))
                i++;
            int rawEnd = i;

            if (fullSpan[rawEnd - 1] == ':')
                continue;

            ReadOnlySpan<char> rawSlice = fullSpan.Slice(rawStart, rawEnd - rawStart);
            if (SystemAccountsHelper.ContainsShellVariableExpansion(rawSlice) ||
                (hasShellBraces && SystemAccountsHelper.IsOffsetInsideShellVariable(fullSpan, rawStart)) ||
                SystemAccountsHelper.ContainsAnsiEscapeSequence(rawSlice))
            {
                continue;
            }

            int start = rawStart;
            int end = rawEnd;
            while (start < end && fullSpan[start] is '"' or '\'' or '`' or ',' or ';')
                start++;

            while (end > start && fullSpan[end - 1] is '"' or '\'' or '`' or ',' or ';')
                end--;

            int len = end - start;
            if (len is < 10 or > 128)
                continue;

            ReadOnlySpan<char> tok = fullSpan.Slice(start, len);

            if (!IsStandaloneComplexPasswordCandidate(input, start, tok))
                continue;

            if (context.IsInsideSafeAllowlistedUrl(start, end))
                continue;

            string candidate = input.Substring(start, len);
            if (context.ShouldSkipValue(candidate))
                continue;

            results.Add(new SecretMatch(start, len, candidate, SecretCategory.Password, MatchPriority.NetworkOrPii));
        }
    }

    private static bool IsStandaloneComplexPasswordCandidate(
        string fullInput,
        int tokenOffset,
        ReadOnlySpan<char> tok)
    {
        if (tok.IndexOfAny('/', '\\', '(') >= 0 || tok.IndexOfAny(')', '"', '\'') >= 0)
            return false;

        if ((tok[0] == '<' && tok[^1] == '>') || (tok[0] == '[' && tok[^1] == ']'))
            return false;

        if (SystemAccountsHelper.ContainsShellVariableExpansion(tok) ||
            SystemAccountsHelper.ContainsAnsiEscapeSequence(tok))
        {
            return false;
        }

        if (tok.Contains('*') && HasFileExtensionOrGlobPattern(tok))
            return false;

        int braceIdx = tok.IndexOf('{');
        if (braceIdx > 0 && IsJavaOrAsciiTypePrefix(tok[..braceIdx]) && tok[(braceIdx + 1)..].Contains('='))
            return false;

        for (int i = 0; i < PublicHashPrefixes.Length; i++)
        {
            if (tok.StartsWith(PublicHashPrefixes[i].AsSpan(), StringComparison.OrdinalIgnoreCase))
                return false;
        }

        if (StandardConfigAttributeRegex.IsMatch(tok))
            return false;

        int eqIdx = tok.IndexOf('=');
        if (eqIdx > 0 && IsAsciiIdentifier(tok[..eqIdx]))
            return false;

        int relAt = tok.IndexOf('@');
        if (relAt > 0)
        {
            if (tok.Contains(':'))
                return false;

            if (JavaObjectHashRegex.IsMatch(tok))
                return false;

            if (DomainDetector.TryParseShellUserAndHostAt(fullInput, tokenOffset + relAt, out _, out _, out _, out _, out _))
                return false;

            if (PureEmailTokenRegex.IsMatch(tok))
                return false;
        }

        int classCount = CountTruePasswordClasses(
            tok,
            out bool hasNonAscii,
            out int lowerCnt,
            out int upperCnt,
            out int digitCnt,
            out int trueSpecialCnt);

        if (hasNonAscii || trueSpecialCnt == 0)
            return false;

        if (classCount < 3 || (lowerCnt + upperCnt) == 0)
            return false;

        if (digitCnt == 0 && trueSpecialCnt < 2)
            return false;

        if (IsoTimestampStartRegex.IsMatch(tok) || IsAllHexAndColons(tok))
            return false;

        return UrlSafetyHelper.ComputeAsciiEntropy(tok) >= 3.3;
    }

    private static bool HasFileExtensionOrGlobPattern(ReadOnlySpan<char> tok)
    {
        if (tok.IndexOf("*.".AsSpan(), StringComparison.Ordinal) >= 0 ||
            tok.IndexOf(".*".AsSpan(), StringComparison.Ordinal) >= 0)
        {
            return true;
        }

        int lastDot = tok.LastIndexOf('.');
        if (lastDot > 0 && lastDot < tok.Length - 1)
        {
            ReadOnlySpan<char> ext = tok[(lastDot + 1)..];
            if (DomainDetector.FileExtensionStopList.Contains(ext.ToString()))
                return true;
        }

        return false;
    }

    private static bool IsJavaOrAsciiTypePrefix(ReadOnlySpan<char> span)
    {
        if (span.IsEmpty || (!char.IsAsciiLetter(span[0]) && span[0] is not ('_' or '$')))
            return false;

        for (int i = 1; i < span.Length; i++)
        {
            char c = span[i];
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('_' or '$' or '.'))
                return false;
        }

        return true;
    }

    private static bool IsAsciiIdentifier(ReadOnlySpan<char> span)
    {
        if (span.IsEmpty || (!char.IsAsciiLetter(span[0]) && span[0] != '_'))
            return false;

        for (int i = 1; i < span.Length; i++)
        {
            char c = span[i];
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('_' or '-' or '.'))
                return false;
        }

        return true;
    }

    private static int CountTruePasswordClasses(
        ReadOnlySpan<char> span,
        out bool hasNonAscii,
        out int lowerCount,
        out int upperCount,
        out int digitCount,
        out int trueSpecialCount)
    {
        hasNonAscii = false;
        lowerCount = 0;
        upperCount = 0;
        digitCount = 0;
        trueSpecialCount = 0;

        for (int i = 0; i < span.Length; i++)
        {
            char c = span[i];
            if (c > 127)
                hasNonAscii = true;
            else if (char.IsAsciiLetterLower(c))
                lowerCount++;
            else if (char.IsAsciiLetterUpper(c))
                upperCount++;
            else if (char.IsAsciiDigit(c))
                digitCount++;
            else if (TruePasswordSpecialChars.Contains(c))
                trueSpecialCount++;
        }

        int classes = 0;
        if (lowerCount > 0) classes++;
        if (upperCount > 0) classes++;
        if (digitCount > 0) classes++;
        if (trueSpecialCount > 0) classes++;
        return classes;
    }

    private static int CountLoginPairCharClasses(ReadOnlySpan<char> span)
    {
        bool lower = false;
        bool upper = false;
        bool digit = false;
        bool special = false;

        for (int i = 0; i < span.Length; i++)
        {
            char c = span[i];
            if (char.IsAsciiLetterLower(c))
                lower = true;
            else if (char.IsAsciiLetterUpper(c))
                upper = true;
            else if (char.IsAsciiDigit(c))
                digit = true;
            else if (LoginPairSpecialChars.Contains(c))
                special = true;
        }

        int classes = 0;
        if (lower) classes++;
        if (upper) classes++;
        if (digit) classes++;
        if (special) classes++;
        return classes;
    }

    private static bool IsAllAsciiDigits(ReadOnlySpan<char> span)
    {
        if (span.IsEmpty)
            return false;

        for (int i = 0; i < span.Length; i++)
        {
            if (!char.IsAsciiDigit(span[i]))
                return false;
        }

        return true;
    }

    private static bool IsAllHexAndColons(ReadOnlySpan<char> span)
    {
        bool hasColon = false;
        for (int i = 0; i < span.Length; i++)
        {
            char c = span[i];
            if (c == ':')
                hasColon = true;
            else if (!char.IsAsciiHexDigit(c) && c != '.')
                return false;
        }

        return hasColon;
    }

    // ==================== ПАРСЕРЫ СЛОЯ 1 (UCI, GENERIC KV + HASH['KEY'] + INLINE, HTTP, URI/PROXY, QUERY) ====================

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

                TryAddKeyValueSecret(
                    context,
                    results,
                    matchedKey!,
                    valGroup.Index,
                    valGroup.Length,
                    valGroup.Value,
                    isQuotedValue: m.Groups[2].Success || m.Groups[3].Success);
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }
    }

    private static void DetectGenericKeyValuesFast(
        DetectionContext context,
        List<SecretMatch> results,
        string[] normalizedSensitiveKeys,
        bool hasShellBraces)
    {
        string input = context.Input;
        ReadOnlySpan<char> fullSpan = input.AsSpan();
        int totalLen = fullSpan.Length;
        int searchPos = 0;

        bool enablePasswords = context.Options.EnablePasswords;
        bool enablePii = context.Options.EnablePii;

        while (searchPos < totalLen)
        {
            int relIdx = fullSpan[searchPos..].IndexOfAny(KeyValueSeparators);
            if (relIdx < 0)
                break;

            int sepIdx = searchPos + relIdx;
            char separator = fullSpan[sepIdx];
            searchPos = sepIdx + 1;

            if (hasShellBraces && SystemAccountsHelper.IsOffsetInsideShellVariable(fullSpan, sepIdx))
                continue;

            if (separator == '=' && HasTildeBeforeOffsetOnLine(fullSpan, sepIdx))
                continue;

            int keyRight = sepIdx - 1;
            while (keyRight >= 0 && fullSpan[keyRight] is ' ' or '\t')
                keyRight--;

            if (keyRight < 1)
                continue;

            bool isQuotedKey = false;
            bool isBracketHashKey = false;
            char keyQuoteChar = '\0';

            if (fullSpan[keyRight] == ']')
            {
                int innerRight = keyRight - 1;
                while (innerRight >= 0 && fullSpan[innerRight] is ' ' or '\t')
                    innerRight--;

                if (innerRight < 2 || fullSpan[innerRight] is not ('"' or '\''))
                    continue;

                isBracketHashKey = true;
                isQuotedKey = true;
                keyQuoteChar = fullSpan[innerRight];
                keyRight = innerRight - 1;
            }
            else if (fullSpan[keyRight] is '"' or '\'')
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
            if (!hasLetter || keyLen is < 3 or > 128)
                continue;

            if (isBracketHashKey)
            {
                if (keyStart == 0 || fullSpan[keyStart - 1] != keyQuoteChar)
                    continue;

                int beforeQuote = keyStart - 2;
                while (beforeQuote >= 0 && fullSpan[beforeQuote] is ' ' or '\t')
                    beforeQuote--;

                if (beforeQuote <= 0 || fullSpan[beforeQuote] != '[')
                    continue;

                char identChar = fullSpan[beforeQuote - 1];
                if (!char.IsAsciiLetterOrDigit(identChar) && identChar is not ('_' or ']' or '$'))
                    continue;
            }
            else if (isQuotedKey)
            {
                if (keyStart == 0 || fullSpan[keyStart - 1] != keyQuoteChar)
                    continue;
            }
            else
            {
                if (keyStart > 0 && IsUnquotedKeyPrecedingDisallowed(fullSpan[keyStart - 1]))
                    continue;
            }

            ReadOnlySpan<char> rawKeySpan = fullSpan.Slice(keyStart, keyLen);

            if (ExceedsMaxDotsOrHasArrow(rawKeySpan))
                continue;

            if (separator == ':' && (EndsWithSourceCodeExtension(rawKeySpan) || IsOffsetOnStackTraceLine(fullSpan, keyStart)))
                continue;

            bool isUserInlineKey = false;
            string? normalizedKey = null;

            if (enablePasswords && IsSensitiveKeySpan(rawKeySpan, normalizedSensitiveKeys, out normalizedKey))
            {
            }
            else if (enablePasswords && separator == '=' && IsExactNormalizedKey(rawKeySpan, ExactInlinePasswordKeys, out normalizedKey))
            {
            }
            else if (enablePii && separator == '=' && IsExactNormalizedKey(rawKeySpan, ExactInlineUserKeys, out normalizedKey))
            {
                isUserInlineKey = true;
            }
            else
            {
                continue;
            }

            int valPos = sepIdx + 1;
            while (valPos < totalLen && fullSpan[valPos] is ' ' or '\t')
                valPos++;

            if (valPos >= totalLen || fullSpan[valPos] is '\r' or '\n')
                continue;

            char firstValChar = fullSpan[valPos];
            int valStart;
            int valEnd;
            bool isQuotedVal = false;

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
                isQuotedVal = true;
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
                isQuotedVal = true;
            }
            else
            {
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

            ReadOnlySpan<char> valSpan = fullSpan.Slice(valStart, valLen);

            if (SystemAccountsHelper.ContainsShellVariableExpansion(valSpan) ||
                SystemAccountsHelper.ContainsAnsiEscapeSequence(valSpan))
            {
                continue;
            }

            if (!isQuotedVal && EndsWithUnmatchedClosingParen(valSpan))
                continue;

            string rawValue = input.Substring(valStart, valLen);

            if (isUserInlineKey)
            {
                TryAddInlineUserSecret(context, results, valStart, valLen, rawValue);
            }
            else
            {
                TryAddKeyValueSecret(context, results, normalizedKey!, valStart, valLen, rawValue, isQuotedVal);
            }
        }
    }

    private static void TryAddInlineUserSecret(
        DetectionContext context,
        List<SecretMatch> results,
        int start,
        int length,
        string rawValue)
    {
        if (length < 2 || ShouldIgnoreKeyValue(rawValue))
            return;

        if (SystemAccountsHelper.IsSystemOrServiceAccount(rawValue))
            return;

        if (rawValue.Contains('@') && PureEmailTokenRegex.IsMatch(rawValue))
            return;

        if (context.ShouldSkipValue(rawValue) || context.IsInsideSafeAllowlistedUrl(start, start + length))
            return;

        results.Add(new SecretMatch(start, length, rawValue, SecretCategory.User, MatchPriority.KeyValueContext));

        if (length >= 3 && !rawValue.Contains(' ') && !rawValue.Contains('@'))
        {
            context.Vault.AddDiscoveredUsername(rawValue);
        }
    }

    private static bool IsExactNormalizedKey(
        ReadOnlySpan<char> rawKey,
        HashSet<string> exactSet,
        out string? normalized)
    {
        normalized = null;
        ReadOnlySpan<char> trimmed = rawKey.Trim().TrimStart('-');
        if (trimmed.IsEmpty || trimmed.Length > 32)
            return false;

        Span<char> buf = stackalloc char[trimmed.Length];
        for (int i = 0; i < trimmed.Length; i++)
        {
            char c = trimmed[i];
            buf[i] = c is '-' or '.' ? '_' : char.ToLowerInvariant(c);
        }

        string candidate = new(buf);
        if (exactSet.Contains(candidate))
        {
            normalized = candidate;
            return true;
        }

        return false;
    }

    private static bool IsKeyChar(char c) =>
        char.IsAsciiLetterOrDigit(c) || c is '_' or '.' or '-';

    private static bool IsUnquotedKeyPrecedingDisallowed(char prev) =>
        char.IsAsciiLetterOrDigit(prev) || prev is '_' or '.' or '/' or '\\' or '?' or '&' or '(' or ')' or '{' or '}' or '[' or ']' or '>' or '$';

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
                if (length < 4 || ShouldIgnoreKeyValue(trimmed))
                    continue;

                if (SystemAccountsHelper.ContainsShellVariableExpansion(trimmed.AsSpan()) ||
                    SystemAccountsHelper.ContainsAnsiEscapeSequence(trimmed.AsSpan()))
                {
                    continue;
                }

                if (context.ShouldSkipValue(trimmed))
                    continue;

                SecretCategory category = scheme.Equals("Basic", StringComparison.OrdinalIgnoreCase)
                    ? SecretCategory.Password
                    : SecretCategory.Token;

                if (category == SecretCategory.Token && length < 6)
                    continue;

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
            if (len >= 4 && !ShouldIgnoreKeyValue(trimmed) && !context.ShouldSkipValue(trimmed))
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

                    if (len >= 4 &&
                        !ShouldIgnoreKeyValue(trimmed) &&
                        !SystemAccountsHelper.ContainsShellVariableExpansion(trimmed.AsSpan()) &&
                        !context.ShouldSkipValue(trimmed))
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

            int schemeStart = schemeSep;
            while (schemeStart > 0 && IsSchemeChar(input[schemeStart - 1]))
                schemeStart--;

            if (schemeStart == schemeSep || !char.IsAsciiLetter(input[schemeStart]))
                continue;

            string schemeName = input.Substring(schemeStart, schemeSep - schemeStart);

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

            if (atInAuthority <= authorityStart)
                continue;

            if (atInAuthority + 1 >= totalLen)
                continue;

            char hostChar = input[atInAuthority + 1];
            if (!char.IsAsciiLetterOrDigit(hostChar) && hostChar != '[')
                continue;

            int credLen = atInAuthority - authorityStart;
            ReadOnlySpan<char> credSpan = input.AsSpan(authorityStart, credLen);

            if (SystemAccountsHelper.ContainsShellVariableExpansion(credSpan))
            {
                searchFrom = atInAuthority + 1;
                continue;
            }

            bool hasUserColonPass = colonInCreds >= authorityStart && colonInCreds < atInAuthority - 1;
            string credValue = input.Substring(authorityStart, credLen);

            if (hasUserColonPass)
            {
                if (!context.ShouldSkipValue(credValue))
                {
                    results.Add(new SecretMatch(
                        authorityStart,
                        credLen,
                        credValue,
                        SecretCategory.Password,
                        MatchPriority.KeyValueContext));
                }
            }
            else
            {
                if (SshLikeSchemes.Contains(schemeName) && SystemAccountsHelper.IsSystemOrServiceAccount(credValue))
                {
                    searchFrom = atInAuthority + 1;
                    continue;
                }

                if (credLen >= 4 && !context.ShouldSkipValue(credValue))
                {
                    results.Add(new SecretMatch(
                        authorityStart,
                        credLen,
                        credValue,
                        SecretCategory.Token,
                        MatchPriority.KeyValueContext));
                }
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
                if (SystemAccountsHelper.ContainsShellVariableExpansion(valGroup.ValueSpan))
                    continue;

                TryAddKeyValueSecret(context, results, normalizedKey!, valGroup.Index, valGroup.Length, valGroup.Value, isQuotedValue: false);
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
        string rawValue,
        bool isQuotedValue)
    {
        if (rawLength <= 0 || string.IsNullOrWhiteSpace(rawValue))
            return;

        if (!isQuotedValue && EndsWithUnmatchedClosingParen(rawValue.AsSpan()))
            return;

        if (SystemAccountsHelper.ContainsShellVariableExpansion(rawValue.AsSpan()) ||
            SystemAccountsHelper.ContainsAnsiEscapeSequence(rawValue.AsSpan()))
        {
            return;
        }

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

        SecretCategory category = ClassifyKeyValueCategory(normalizedKey, rawValue);
        if (!MeetsMinimumValueLength(normalizedKey, category, rawLength))
            return;

        if (IsUriWithEmbeddedCredentials(rawValue))
            return;

        if (context.ShouldSkipValue(rawValue))
            return;

        if (UrlSafetyHelper.IsSafeAllowlistedUrl(rawValue, context.Allowlist))
            return;

        if (context.IsInsideSafeAllowlistedUrl(rawStart, rawStart + rawLength))
            return;

        results.Add(new SecretMatch(rawStart, rawLength, rawValue, category, MatchPriority.KeyValueContext));
    }

    private static bool IsUriWithEmbeddedCredentials(string value)
    {
        int schemeIdx = value.IndexOf("://", StringComparison.Ordinal);
        if (schemeIdx <= 0)
            return false;

        int afterScheme = schemeIdx + 3;
        int endAuth = value.Length;
        for (int i = afterScheme; i < value.Length; i++)
        {
            if (value[i] is '/' or '?' or '#')
            {
                endAuth = i;
                break;
            }
        }

        int atIdx = value.IndexOf('@', afterScheme, endAuth - afterScheme);
        return atIdx > afterScheme && atIdx + 1 < endAuth;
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
            normalizedKey.Contains("thumbprint", StringComparison.OrdinalIgnoreCase) ||
            normalizedKey.Contains("fingerprint", StringComparison.OrdinalIgnoreCase) ||
            normalizedKey.Contains("serial_number", StringComparison.OrdinalIgnoreCase) ||
            normalizedKey.Contains("software_id", StringComparison.OrdinalIgnoreCase) ||
            ExactCookieKeyNames.Contains(normalizedKey) ||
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
        key.Trim().TrimStart('-').Replace('-', '_').Replace('.', '_').Replace(' ', '_');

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
            string pattern = normalizedSensitiveKeys[i];

            if (ExactCookieKeyNames.Contains(pattern))
            {
                if (normSpan.Equals(pattern.AsSpan(), StringComparison.OrdinalIgnoreCase))
                {
                    matched = pattern;
                    break;
                }

                continue;
            }

            if (normSpan.IndexOf(pattern.AsSpan(), StringComparison.OrdinalIgnoreCase) >= 0)
            {
                matched = pattern;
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