namespace LLMSanitizer.Core.Detectors.Validators;

/// <summary>
/// Общий справочник системных/сервисных имён учётных записей (OS, CI/CD, контейнеры, БД),
/// а также быстрые проверки shell/CI-переменных (${VAR:-default}, $CI_JOB_TOKEN) и ANSI escape-последовательностей.
/// </summary>
public static class SystemAccountsHelper
{
    public static readonly HashSet<string> IgnoredAccounts = new(StringComparer.OrdinalIgnoreCase)
    {
        // Базовые системные аккаунты ОС (Linux / macOS / Windows)
        "root",
        "admin",
        "administrator",
        "public",
        "default",
        "all users",
        "default user",
        "guest",
        "nobody",
        "daemon",
        "ubuntu",
        "debian",
        "ec2-user",

        // Сервисные, инфраструктурные и CI/CD имена
        "deploy",
        "deployer",
        "ci",
        "gitlab",
        "gitlab-runner",
        "runner",
        "jenkins",
        "ansible",
        "docker",
        "k8s",
        "kubernetes",
        "app",
        "service",
        "build",
        "release",
        "test",
        "dev",
        "prod",
        "staging",
        "backup",
        "operator",
        "support",
        "monitor",
        "keycloak",
        "git",
        "ftp",
        "www",
        "www-data",
        "nginx",
        "apache",
        "tomcat",
        "postgres",
        "mysql",
        "redis",
        "mongo"
    };

    public static bool IsSystemOrServiceAccount(string? name) =>
        !string.IsNullOrWhiteSpace(name) && IgnoredAccounts.Contains(name.Trim());

    /// <summary>
    /// Проверяет, содержит ли срез shell/CI-подстановку вида ${...} или является ссылкой на переменную окружения $CI_JOB_TOKEN.
    /// </summary>
    public static bool ContainsShellVariableExpansion(ReadOnlySpan<char> span)
    {
        // Мгновенный SIMD-отсев за O(1), если в токене вообще нет '$'
        if (!span.Contains('$'))
            return false;

        if (IsShellEnvVarName(span))
            return true;

        int idx = span.IndexOf("${".AsSpan(), StringComparison.Ordinal);
        if (idx < 0)
            return false;

        int closeIdx = span[(idx + 2)..].IndexOf('}');
        return closeIdx > 0;
    }

    /// <summary>
    /// Проверяет имя переменной окружения вида $[A-Z][A-Z0-9_]{2,} (например $CI_JOB_TOKEN, $JIRA_HOME).
    /// </summary>
    public static bool IsShellEnvVarName(ReadOnlySpan<char> span)
    {
        ReadOnlySpan<char> s = span.Trim();
        if (s.Length < 4 || s[0] != '$' || !char.IsAsciiLetterUpper(s[1]))
            return false;

        for (int i = 2; i < s.Length; i++)
        {
            char c = s[i];
            if (!char.IsAsciiLetterUpper(c) && !char.IsAsciiDigit(c) && c != '_')
                return false;
        }

        return true;
    }

    /// <summary>
    /// Проверяет наличие ANSI escape-последовательностей раскраски терминала (\x1B[ или текстового дампа ESC[).
    /// </summary>
    public static bool ContainsAnsiEscapeSequence(ReadOnlySpan<char> span)
    {
        // Любая CSI ANSI-последовательность обязательно содержит '[' — мгновенный отсев 99.5% токенов
        if (!span.Contains('['))
            return false;

        if (span.Contains('\u001B'))
            return true;

        if (span.IndexOf("ESC[".AsSpan(), StringComparison.Ordinal) >= 0)
            return true;

        if (span.Contains('\\'))
        {
            if (span.IndexOf("\\x1b[".AsSpan(), StringComparison.OrdinalIgnoreCase) >= 0 ||
                span.IndexOf("\\u001b[".AsSpan(), StringComparison.OrdinalIgnoreCase) >= 0 ||
                span.IndexOf("\\e[".AsSpan(), StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Проверяет, находится ли указанная позиция символа в строке внутри подстановки ${...} на той же строке.
    /// </summary>
    public static bool IsOffsetInsideShellVariable(ReadOnlySpan<char> fullSpan, int offset)
    {
        int scanBack = offset - 1;
        int minBound = Math.Max(0, offset - 160);

        while (scanBack >= minBound)
        {
            char c = fullSpan[scanBack];
            if (c is '\r' or '\n' or '}')
                return false;

            if (c == '{' && scanBack > 0 && fullSpan[scanBack - 1] == '$')
            {
                int maxBound = Math.Min(fullSpan.Length, offset + 160);
                for (int fwd = offset + 1; fwd < maxBound; fwd++)
                {
                    char fc = fullSpan[fwd];
                    if (fc is '\r' or '\n')
                        return false;
                    if (fc == '}')
                        return true;
                }

                return false;
            }

            scanBack--;
        }

        return false;
    }
}