using System.Text.RegularExpressions;
using LLMSanitizer.Core.Engine;
using LLMSanitizer.Core.Models;

namespace LLMSanitizer.Core.Detectors;

/// <summary>
/// Слой 2 (Категория «Пользовательские правила»):
/// - Постоянный Чёрный список (Options.Blacklist) — точные литеральные подстроки без требования границ слова \b (IgnoreCase), наивысший приоритет ManualRule.
/// - Ручные маскировки текущей сессии (Options.ManualSecrets) — наивысший приоритет ManualRule.
/// - Пользовательские регулярные выражения (Options.CustomRules) — приоритет CustomRegex.
/// </summary>
public sealed class CustomRuleDetector : ISecretDetector
{
    public void Detect(DetectionContext context, List<SecretMatch> results)
    {
        if (!context.Options.EnableCustomRules)
            return;

        string input = context.Input;
        if (string.IsNullOrEmpty(input))
            return;

        DetectBlacklistLiterals(context, results);
        DetectManualSecrets(context, results);
        DetectCustomRegexRules(context, results);
    }

    private static void DetectBlacklistLiterals(DetectionContext context, List<SecretMatch> results)
    {
        List<string> blacklist = context.Options.Blacklist;
        if (blacklist.Count == 0)
            return;

        string input = context.Input;

        // Обрабатываем более длинные строки первыми
        foreach (string rawItem in blacklist.OrderByDescending(static s => s?.Length ?? 0))
        {
            context.CancellationToken.ThrowIfCancellationRequested();

            if (string.IsNullOrEmpty(rawItem))
                continue;

            if (WildcardMatcher.HasWildcard(rawItem))
            {
                DetectWildcardRule(context, rawItem, results);
                continue;
            }

            if (context.Options.SessionExcludedValues.Contains(rawItem))
                continue;

            int itemLen = rawItem.Length;
            if (itemLen > input.Length)
                continue;

            int searchFrom = 0;
            while (searchFrom <= input.Length - itemLen)
            {
                // Литеральный поиск без границ слова \b и без учёта регистра (эквивалент Regex.Escape + IgnoreCase)
                int idx = input.IndexOf(rawItem, searchFrom, StringComparison.OrdinalIgnoreCase);
                if (idx < 0)
                    break;

                string matchedSlice = input.Substring(idx, itemLen);
                if (!context.Options.SessionExcludedValues.Contains(matchedSlice))
                {
                    results.Add(new SecretMatch(
                        idx,
                        itemLen,
                        matchedSlice,
                        SecretCategory.Custom,
                        MatchPriority.ManualRule,
                        "CUSTOM"));
                }

                searchFrom = idx + itemLen;
            }
        }
    }

    private static void DetectManualSecrets(DetectionContext context, List<SecretMatch> results)
    {
        List<string> manualSecrets = context.Options.ManualSecrets;
        if (manualSecrets.Count == 0)
            return;

        string input = context.Input;

        foreach (string secret in manualSecrets)
        {
            context.CancellationToken.ThrowIfCancellationRequested();

            if (string.IsNullOrEmpty(secret))
                continue;

            if (WildcardMatcher.HasWildcard(secret))
            {
                DetectWildcardRule(context, secret, results);
                continue;
            }

            if (context.Options.SessionExcludedValues.Contains(secret))
                continue;

            int searchFrom = 0;
            while (searchFrom <= input.Length - secret.Length)
            {
                int idx = input.IndexOf(secret, searchFrom, StringComparison.Ordinal);
                if (idx < 0)
                    break;

                results.Add(new SecretMatch(
                    idx,
                    secret.Length,
                    secret,
                    SecretCategory.Custom,
                    MatchPriority.ManualRule,
                    "CUSTOM"));

                searchFrom = idx + secret.Length;
            }
        }
    }

    private static void DetectWildcardRule(DetectionContext context, string rawPattern, List<SecretMatch> results)
    {
        string normalized = WildcardMatcher.NormalizePattern(rawPattern);
        if (!WildcardMatcher.IsValidPattern(normalized))
            return;

        string input = context.Input;
        WildcardMatcher.FindTextMatches(
            input,
            normalized,
            (idx, len) =>
            {
                string matchedSlice = input.Substring(idx, len);
                results.Add(new SecretMatch(
                    idx,
                    len,
                    matchedSlice,
                    SecretCategory.Custom,
                    MatchPriority.ManualRule,
                    "CUSTOM"));
            },
            context.CancellationToken);
    }

    private static void DetectCustomRegexRules(DetectionContext context, List<SecretMatch> results)
    {
        List<CustomRule> rules = context.Options.CustomRules;
        if (rules.Count == 0)
            return;

        string input = context.Input;

        foreach (CustomRule rule in rules)
        {
            context.CancellationToken.ThrowIfCancellationRequested();

            if (!rule.IsEnabled)
                continue;

            Regex? regex = rule.GetCompiledRegex();
            if (regex is null)
                continue;

            string prefix = string.IsNullOrWhiteSpace(rule.PlaceholderPrefix)
                ? "CUSTOM"
                : rule.PlaceholderPrefix;

            try
            {
                foreach (Match m in regex.Matches(input))
                {
                    if (m.Length <= 0)
                        continue;

                    string val = m.Value;
                    if (context.ShouldSkipValue(val))
                        continue;

                    results.Add(new SecretMatch(
                        m.Index,
                        m.Length,
                        val,
                        SecretCategory.Custom,
                        MatchPriority.CustomRegex,
                        prefix));
                }
            }
            catch (RegexMatchTimeoutException)
            {
            }
        }
    }
}